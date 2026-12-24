package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLogreadToSyslog(t *testing.T) {
	cases := map[string]string{
		"Thu Dec 24 17:36:21 2026 authpriv.info dropbear[14664]: Child connection from 192.168.2.100:45282": "Dec 24 17:36:21 OpenWrt dropbear[14664]: Child connection from 192.168.2.100:45282",
		"Sat Jan  2 03:04:05 2027 kern.warn kernel: [12.5] drop wan in: IN=wan OUT= SRC=1.2.3.4":            "Jan  2 03:04:05 OpenWrt kernel: [12.5] drop wan in: IN=wan OUT= SRC=1.2.3.4",
		// With the epoch of "logread -t" the local time (+03 here) becomes UTC.
		"Thu Dec 24 21:58:46 2026 [1798138726.255] authpriv.notice dropbear[25997]: Pubkey auth succeeded": "Dec 24 18:58:46 OpenWrt dropbear[25997]: Pubkey auth succeeded",
		"Sat Jan  2 01:30:00 2027 [1798842600.001] kern.warn kernel: [12.5] drop wan in: IN=wan":           "Jan  1 22:30:00 OpenWrt kernel: [12.5] drop wan in: IN=wan",
		"not a logread line": "not a logread line",
	}
	for in, want := range cases {
		if got := logreadToSyslog(in, "OpenWrt"); got != want {
			t.Errorf("logreadToSyslog(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestQueueDropsOldest(t *testing.T) {
	q := &queue{max: 100}
	for i := 0; i < 105; i++ {
		q.push("l", strings.Repeat("x", i))
	}
	if d := q.takeDropped(); d != 10 {
		t.Fatalf("dropped %d, want 10", d)
	}
	ev := q.take(1 << 30)
	if len(ev) != 95 || len(ev[0].line) != 10 {
		t.Fatalf("got %d events, first length %d", len(ev), len(ev[0].line))
	}
}

func TestBatchFormat(t *testing.T) {
	a := &agent{cfg: Config{Groups: "default"}, id: Identity{ID: "003", Name: "r"}}
	got := string(a.batch([]event{{"/var/log/a:b", "line\xff"}}))
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], `H {"wazuh":{"agent":{`) {
		t.Fatalf("unexpected batch: %q", got)
	}
	if lines[1] != "E 1:/var/log/a|:b:line?" {
		t.Fatalf("event line %q", lines[1])
	}
}

func TestTailFileFollowsAppendAndRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "eve.json")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	q := &queue{max: 100}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Input{Type: "file", Path: path}.run(ctx, q, "h")
	time.Sleep(200 * time.Millisecond)

	appendLine := func(s string) {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(s)
		f.Close()
	}
	appendLine("one\n")
	time.Sleep(time.Second)
	os.Rename(path, path+".1")
	appendLine("two\n")

	deadline := time.Now().Add(15 * time.Second)
	var got []string
	for time.Now().Before(deadline) && len(got) < 2 {
		for _, e := range q.take(1 << 20) {
			got = append(got, e.line)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if strings.Join(got, ",") != "one,two" {
		t.Fatalf("got %v, want [one two]", got)
	}
}
