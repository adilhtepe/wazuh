package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var arNow = time.Date(2026, 12, 25, 6, 0, 0, 0, time.UTC)

// fakeRouter answers the commands of the responder and records nft input.
type fakeRouter struct {
	nft   []string
	table bool
}

func (f *fakeRouter) run(stdin string, argv ...string) (string, error) {
	switch cmd := strings.Join(argv, " "); {
	case cmd == "nft list table inet netaudit_ar":
		if !f.table {
			return "", errors.New("no such table")
		}
		return "", nil
	case cmd == "nft -f -":
		f.table = true
		f.nft = append(f.nft, stdin)
		return "", nil
	case strings.HasSuffix(cmd, "route show 198.51.100.1"):
		return "198.51.100.1 via 192.168.1.1 dev wan\n", nil
	case strings.Contains(cmd, "route show"):
		return "", nil
	case strings.HasSuffix(cmd, "route get 198.51.100.2"):
		return "198.51.100.2 via 10.8.0.1 dev tun0 src 10.8.0.2\n", nil
	case strings.Contains(cmd, "route get"):
		return argv[len(argv)-1] + " via 192.168.1.1 dev wan src 192.168.1.2\n", nil
	case strings.Contains(cmd, "neigh show"):
		return argv[len(argv)-1] + " dev br-iot lladdr 02:00:00:00:00:01 REACHABLE\n", nil
	default:
		return "", fmt.Errorf("unexpected command %q", cmd)
	}
}

func testResponder(t *testing.T) (*responder, *fakeRouter) {
	t.Helper()
	protect := filepath.Join(t.TempDir(), "protect.txt")
	if err := os.WriteFile(protect, []byte("# resolvers\n198.51.100.128/25\n192.168.3.9 # hub\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeRouter{}
	return &responder{
		cfg: ResponseConfig{Enabled: true, Enforce: []string{"live"}, WANInterface: "wan", ProtectFile: protect,
			IsolateNetworks: []netip.Prefix{netip.MustParsePrefix("192.168.3.0/24")}, MaxTimeout: 7200, MaxPerHour: 2},
		manager: "203.0.113.200", hostIP: "192.168.2.1", now: func() time.Time { return arNow }, run: f.run,
	}, f
}

func arEvent(executable, src, dst string) response {
	var r response
	r.Timestamp = arNow.Add(-time.Minute)
	r.Source.IP, r.Destination.IP = src, dst
	ar := &r.Wazuh.ActiveResponse
	ar.Name, ar.Executable, ar.Type, ar.Timeout = "live", executable, "stateful", 600
	return r
}

func TestPlanAccepts(t *testing.T) {
	cases := []struct {
		name, executable, src, dst string
		set, element               string
	}{
		{"block-ip", "block-ip", "203.0.113.7", "192.168.1.2", "host4", "203.0.113.7"},
		{"block-ip v6", "block-ip", "2a00:1450::1", "", "host6", "2a00:1450::1"},
		{"v4-mapped", "block-ip", "::ffff:203.0.113.7", "", "host4", "203.0.113.7"},
		{"outbound pair", "block-connection", "192.168.2.50", "203.0.113.7", "pair4", "192.168.2.50 . 203.0.113.7"},
		{"inbound pair is turned round", "block-connection", "203.0.113.7", "192.168.2.50", "pair4", "192.168.2.50 . 203.0.113.7"},
		{"isolate", "isolate-host", "192.168.3.20", "192.168.2.50", "isolated4", "192.168.3.20"},
	}
	for _, c := range cases {
		r, _ := testResponder(t)
		b, err := r.plan(arEvent(c.executable, c.src, c.dst))
		if err != nil || b.elements[c.set] != c.element || b.timeout != 600 {
			t.Errorf("%s: got %+v, %v", c.name, b, err)
		}
	}
}

func TestPlanRefuses(t *testing.T) {
	cases := []struct{ name, executable, src, dst, reason string }{
		{"private source", "block-ip", "192.168.2.50", "", "not an Internet address"},
		{"tailscale source", "block-ip", "100.100.1.1", "", "not an Internet address"},
		{"loopback", "block-ip", "127.0.0.1", "", "not an Internet address"},
		{"no source", "block-ip", "", "", "invalid address"},
		{"nft injection", "block-ip", "203.0.113.7 } ; flush ruleset", "", "invalid address"},
		{"manager", "block-ip", "203.0.113.200", "", "manager or this host"},
		{"protected network", "block-ip", "198.51.100.200", "", "protected"},
		{"own route", "block-ip", "198.51.100.1", "", "route of its own"},
		{"through the VPN", "block-connection", "192.168.2.50", "198.51.100.2", `through "tun0"`},
		{"DNS lookup at the router", "block-connection", "192.168.2.50", "192.168.2.1", "not an Internet address"},
		{"two remote ends", "block-connection", "203.0.113.7", "203.0.113.8", "neither end"},
		{"isolate a LAN host", "isolate-host", "192.168.2.50", "", "isolate_networks"},
		{"isolate a protected host", "isolate-host", "192.168.3.9", "", "protected"},
		{"unknown executable", "../bin/sh", "203.0.113.7", "", "unknown executable"},
	}
	for _, c := range cases {
		r, _ := testResponder(t)
		if b, err := r.plan(arEvent(c.executable, c.src, c.dst)); err == nil || !strings.Contains(err.Error(), c.reason) {
			t.Errorf("%s: got %+v, %v; want %q", c.name, b, err, c.reason)
		}
	}
}

func TestPlanTiming(t *testing.T) {
	r, _ := testResponder(t)
	ev := arEvent("block-ip", "203.0.113.7", "")
	ev.Wazuh.ActiveResponse.Timeout = 999999
	if b, err := r.plan(ev); err != nil || b.timeout != 7200 {
		t.Errorf("timeout not capped: %+v, %v", b, err)
	}
	ev.Wazuh.ActiveResponse.Type = "stateless"
	if _, err := r.plan(ev); err == nil {
		t.Error("a response without a timeout was accepted")
	}
	ev = arEvent("block-ip", "203.0.113.7", "")
	ev.Timestamp = arNow.Add(-time.Hour)
	if _, err := r.plan(ev); err == nil {
		t.Error("a stale response was accepted")
	}
	r.cfg.ProtectFile = "/nonexistent"
	if _, err := r.plan(arEvent("block-ip", "203.0.113.7", "")); err == nil {
		t.Error("blocked without the protect list")
	}
}

func TestDryRunAndLimit(t *testing.T) {
	r, f := testResponder(t)
	dry := arEvent("block-ip", "203.0.113.7", "")
	dry.Wazuh.ActiveResponse.Name = "not-enforced"
	r.respond(dry)
	if len(f.nft) != 0 {
		t.Fatalf("a dry run changed the firewall: %q", f.nft)
	}
	for i := 1; i <= 4; i++ {
		r.respond(arEvent("block-ip", fmt.Sprintf("203.0.113.%d", i), ""))
	}
	if len(f.nft) != 3 { // the table once, then MaxPerHour = 2 blocks
		t.Fatalf("got %d nft transactions: %q", len(f.nft), f.nft)
	}
	if !strings.Contains(f.nft[1], "add element inet netaudit_ar host4 { 203.0.113.1 timeout 600s }") {
		t.Errorf("unexpected transaction %q", f.nft[1])
	}
}

func TestHandleReply(t *testing.T) {
	r, f := testResponder(t)
	r.handle([]byte(`{"agent":{},"tasks":[
		{"task_id":"1","task_type":"agent_restart","payload":{}},
		{"task_id":"2","task_type":"active_response","payload":"garbage"},
		{"task_id":"3","task_type":"active_response","payload":{"@timestamp":"2026-12-25T05:59:00.123Z",
		 "source":{"ip":"203.0.113.7"},"wazuh":{"active_response":{"name":"live","executable":"block-ip",
		 "type":"stateful","stateful_timeout":60,"extra_arguments":null,"location":"defined-agent","agent_id":"002"}}}}]}`))
	if len(f.nft) != 2 {
		t.Fatalf("got %d nft transactions, want the table and one block", len(f.nft))
	}
}
