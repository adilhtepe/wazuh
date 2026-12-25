"""Bridge between the Wazuh AI assistant and the q4asm server on this host.

Passes only the chat and model list requests on, to the unix socket of
wazuh-q4asm.socket. The assistant puts the current time, to the millisecond, at
the top of its system prompt, which would make q4asm read all the tool
definitions (some 19,000 tokens, minutes on a CPU) again for every question. The
time is moved to the end of the latest user message, so that part stays cached.
"""
import json
import re
import select
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SOCKET = "/run/q4asm/q4asm.sock"
MAX_BODY = 8 << 20
TIMEOUT = 900
CLOCK = re.compile(r"The current UTC time is (\S+Z)\.")


def move_clock(body):
    try:
        request = json.loads(body)
        system = request["messages"][0]
        user = next(m for m in reversed(request["messages"]) if m["role"] == "user")
        clock = CLOCK.search(system["content"])
        if system["role"] != "system" or not clock or not isinstance(user["content"], str):
            return body
    except (ValueError, KeyError, IndexError, TypeError, StopIteration):
        return body
    system["content"] = CLOCK.sub("The current UTC time is at the end of the latest user message.",
                                  system["content"], count=1)
    user["content"] += f"\n\n(Current UTC time: {clock[1]})"
    return json.dumps(request, ensure_ascii=False).encode()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.forward("/v1/models", b"")

    def do_POST(self):
        length = self.headers.get("Content-Length", "")
        if not length.isdigit() or int(length) > MAX_BODY:
            self.send_error(413 if length.isdigit() else 411)
            return
        self.forward("/v1/chat/completions", move_clock(self.rfile.read(int(length))))

    def forward(self, path, body):
        self.close_connection = True
        if self.path != path:
            self.send_error(404)
            return
        with socket.socket(socket.AF_UNIX) as server:
            try:
                server.connect(SOCKET)
                server.sendall((f"{self.command} {path} HTTP/1.1\r\nHost: 127.0.0.1:8189\r\n"
                                "Content-Type: application/json\r\nConnection: close\r\n"
                                f"Content-Length: {len(body)}\r\n\r\n").encode() + body)
            except OSError:
                self.send_error(502)
                return
            self.relay(server)

    def relay(self, server):
        """Copy the answer as it arrives; stop q4asm's work when the client leaves."""
        try:
            while True:
                ready, _, _ = select.select([server, self.connection], [], [], TIMEOUT)
                if self.connection in ready or not ready:
                    return
                data = server.recv(65536)
                if not data:
                    return
                self.connection.sendall(data)
        except OSError:
            return

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("", 8189), Handler).serve_forever()
