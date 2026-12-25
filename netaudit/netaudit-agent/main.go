// wazuh-netaudit-agent is a small log-shipping agent for hosts the Wazuh agent
// does not support (OpenWrt routers, minimal sensor containers). It enrolls with
// a Wazuh 5.x manager over the agent HTTPS API, keeps the agent active,
// forwards log lines as logcollector events and applies active responses.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Config struct {
	// Manager is the base URL of the agent API, e.g. https://192.168.2.100:1517/wazuh-manager.
	Manager string `json:"manager"`
	// CAFile is the PEM file of the CA that issued the manager's certificate.
	CAFile string `json:"ca_file"`
	// EnrollPasswordFile holds the enrollment password (authd.pass). It is only
	// read when there is no identity yet.
	EnrollPasswordFile string `json:"enroll_password_file"`
	// StateFile stores the identity the manager issued.
	StateFile string `json:"state_file"`
	Name      string `json:"name"`
	Groups    string `json:"groups"`
	// OS description reported to the manager.
	OSName     string `json:"os_name"`
	OSVersion  string `json:"os_version"`
	OSPlatform string `json:"os_platform"`
	// HostIP is the address reported in the keepalive.
	HostIP string  `json:"host_ip"`
	Inputs []Input `json:"inputs"`
	// FlushSeconds and MaxQueue bound latency and memory.
	FlushSeconds int `json:"flush_seconds"`
	MaxQueue     int `json:"max_queue"`
	// ActiveResponse is off unless configured. See respond.go.
	ActiveResponse ResponseConfig `json:"active_response"`
}

type event struct{ location, line string }

// queue is a bounded buffer. When the manager is unreachable it drops the
// oldest events instead of growing: a router has little memory to spare.
type queue struct {
	mu      sync.Mutex
	events  []event
	max     int
	dropped uint64
}

func (q *queue) push(location, line string) {
	q.mu.Lock()
	if len(q.events) >= q.max {
		n := q.max / 10
		q.events = append(q.events[:0], q.events[n:]...)
		q.dropped += uint64(n)
	}
	q.events = append(q.events, event{location, line})
	q.mu.Unlock()
}

func (q *queue) take(maxBytes int) []event {
	q.mu.Lock()
	defer q.mu.Unlock()
	size, n := 0, 0
	for n < len(q.events) && size < maxBytes {
		size += len(q.events[n].line) + len(q.events[n].location) + 8
		n++
	}
	out := append([]event(nil), q.events[:n]...)
	q.events = append(q.events[:0], q.events[n:]...)
	return out
}

func (q *queue) putBack(ev []event) {
	q.mu.Lock()
	q.events = append(ev, q.events...)
	if over := len(q.events) - q.max; over > 0 {
		q.events = append(q.events[:0], q.events[over:]...)
		q.dropped += uint64(over)
	}
	q.mu.Unlock()
}

func (q *queue) takeDropped() uint64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	d := q.dropped
	q.dropped = 0
	return d
}

type hostInfo struct {
	Hostname     string `json:"hostname"`
	Architecture string `json:"architecture"`
	IP           string `json:"ip,omitempty"`
	OS           osInfo `json:"os"`
}
type osInfo struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Platform string `json:"platform"`
	Type     string `json:"type"`
}

type agent struct {
	cfg  Config
	c    *client
	id   Identity
	host hostInfo
	q    *queue
	ar   *responder
}

func loadConfig(path string) (Config, error) {
	cfg := Config{FlushSeconds: 5, MaxQueue: 20000, OSName: "Linux", OSPlatform: "linux", Groups: "default",
		ActiveResponse: ResponseConfig{WANInterface: "wan", MaxTimeout: 86400, MaxPerHour: 30}}
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	if cfg.Manager == "" || cfg.CAFile == "" || cfg.StateFile == "" {
		return cfg, errors.New("manager, ca_file and state_file are required")
	}
	if cfg.FlushSeconds < 1 || cfg.MaxQueue < 100 {
		return cfg, errors.New("flush_seconds must be >= 1 and max_queue >= 100")
	}
	for _, in := range cfg.Inputs {
		ok := in.Type == "file" && in.Path != "" || in.Type == "command" && len(in.Command) > 0
		if !ok {
			return cfg, fmt.Errorf("invalid input %+v", in)
		}
		if in.Format != "" && in.Format != "openwrt-logread" {
			return cfg, fmt.Errorf("unknown input format %q", in.Format)
		}
	}
	cfg.Manager = strings.TrimRight(cfg.Manager, "/")
	if cfg.Name == "" {
		cfg.Name, _ = os.Hostname()
	}
	return cfg, nil
}

func loadIdentity(path string) (Identity, bool) {
	var id Identity
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &id) != nil || id.ID == "" || id.Key == "" {
		return Identity{}, false
	}
	return id, true
}

func saveIdentity(path string, id Identity) error {
	raw, _ := json.Marshal(id)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (a *agent) enroll() error {
	pass, err := os.ReadFile(a.cfg.EnrollPasswordFile)
	if err != nil {
		return fmt.Errorf("no identity in %s and no enrollment password: %w", a.cfg.StateFile, err)
	}
	id, err := a.c.enroll(strings.TrimSpace(string(pass)), a.cfg.Name, a.cfg.Groups)
	if err != nil {
		return err
	}
	if err := saveIdentity(a.cfg.StateFile, id); err != nil {
		return fmt.Errorf("enrolled as %s but could not save the identity: %w", id.ID, err)
	}
	a.id = id
	log.Printf("enrolled as agent %s (%s)", id.ID, id.Name)
	return nil
}

func (a *agent) control(msg any) error {
	_, err := a.controlReply(msg)
	return err
}

func (a *agent) controlReply(msg any) ([]byte, error) {
	body, _ := json.Marshal(msg)
	return a.c.post(a.id, "/control", "application/json", body)
}

func (a *agent) notify() error {
	reply, err := a.controlReply(map[string]any{
		"type":  "notify",
		"agent": map[string]string{"version": agentVersion},
		"host":  a.host,
	})
	if err != nil {
		return err
	}
	a.ar.handle(reply)
	return nil
}

// escapeLocation applies the queue:location:message escaping: a colon inside
// the location is written "|:".
func escapeLocation(s string) string { return strings.ReplaceAll(s, ":", "|:") }

func (a *agent) batch(ev []event) []byte {
	header, _ := json.Marshal(map[string]any{"wazuh": map[string]any{"agent": map[string]any{
		"id": a.id.ID, "name": a.id.Name, "version": agentVersion,
		"groups": strings.Split(a.cfg.Groups, ","), "host": a.host,
	}}})
	var b bytes.Buffer
	b.WriteString("H ")
	b.Write(header)
	b.WriteByte('\n')
	for _, e := range ev {
		b.WriteString("E 1:")
		b.WriteString(escapeLocation(e.location))
		b.WriteByte(':')
		b.WriteString(strings.ToValidUTF8(e.line, "?"))
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// flush sends what is queued. On failure the events go back to the queue.
func (a *agent) flush() error {
	for {
		ev := a.q.take(512 * 1024)
		if len(ev) == 0 {
			return nil
		}
		if _, err := a.c.post(a.id, "/stateless", "", a.batch(ev)); err != nil {
			var apiErr *apiError
			// A batch the manager rejects as malformed or too large would be
			// rejected again: drop it rather than block the queue forever.
			if errors.As(err, &apiErr) && (apiErr.Status == http.StatusBadRequest || apiErr.Status == http.StatusRequestEntityTooLarge) {
				log.Printf("dropped %d events the manager rejected: %v", len(ev), err)
				continue
			}
			a.q.putBack(ev)
			return err
		}
	}
}

func (a *agent) run(ctx context.Context) {
	for _, in := range a.cfg.Inputs {
		go in.run(ctx, a.q, a.host.Hostname)
	}
	started := false
	flushT := time.NewTicker(time.Duration(a.cfg.FlushSeconds) * time.Second)
	notifyT := time.NewTicker(30 * time.Second)
	defer flushT.Stop()
	defer notifyT.Stop()
	keepalive := func() {
		if !started {
			if err := a.control(map[string]string{"type": "startup", "version": agentVersion}); err != nil {
				log.Printf("startup: %v", err)
				return
			}
			started = true
			log.Printf("connected to %s", a.cfg.Manager)
		}
		if err := a.notify(); err != nil {
			log.Printf("keepalive: %v", err)
			started = false
		}
	}
	keepalive()
	for {
		select {
		case <-ctx.Done():
			_ = a.flush()
			_ = a.control(map[string]string{"type": "shutdown"})
			return
		case <-notifyT.C:
			keepalive()
			if d := a.q.takeDropped(); d > 0 {
				log.Printf("queue full: dropped %d events", d)
			}
		case <-flushT.C:
			if !started {
				continue
			}
			if err := a.flush(); err != nil {
				log.Printf("send: %v", err)
			}
		}
	}
}

func main() {
	cfgPath := flag.String("config", "/etc/wazuh-netaudit/agent.json", "configuration file")
	enrollOnly := flag.Bool("enroll", false, "enroll if needed, then exit")
	flag.Parse()
	log.SetFlags(0)
	log.SetPrefix("wazuh-netaudit-agent: ")

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	c, err := newClient(cfg.Manager, cfg.CAFile)
	if err != nil {
		log.Fatal(err)
	}
	hostname, _ := os.Hostname()
	a := &agent{cfg: cfg, c: c, ar: newResponder(cfg), q: &queue{max: cfg.MaxQueue}, host: hostInfo{
		Hostname: hostname, Architecture: runtime.GOARCH, IP: cfg.HostIP,
		OS: osInfo{Name: cfg.OSName, Version: cfg.OSVersion, Platform: cfg.OSPlatform, Type: "linux"},
	}}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	id, ok := loadIdentity(cfg.StateFile)
	a.id = id
	for !ok {
		if err := a.enroll(); err == nil {
			break
		} else if *enrollOnly {
			log.Fatalf("enroll: %v", err)
		} else {
			log.Printf("enroll: %v (retrying in 30s)", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
	if *enrollOnly {
		fmt.Printf("agent %s (%s)\n", a.id.ID, a.id.Name)
		return
	}
	a.run(ctx)
}
