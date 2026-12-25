package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// The manager hands active responses over as tasks in the reply to a keepalive.
// On a host with the Wazuh agent wazuh-execd runs them; here the agent applies
// them itself, as nftables set elements that carry their own timeout: the kernel
// reverts a block on time even when the agent is stopped or killed.

const (
	arTable = "netaudit_ar"
	// maxResponseAge drops a response that waited in the manager while the
	// router was offline: its address may belong to somebody else by now.
	maxResponseAge = 15 * time.Minute
)

// ResponseConfig is the router's own policy. It limits what the manager can
// make this host do, so it is only read from the local configuration.
type ResponseConfig struct {
	Enabled bool `json:"enabled"`
	// Enforce names the responses that may change the firewall. Any other
	// response is a dry run: it is checked and logged, nothing is blocked.
	Enforce []string `json:"enforce"`
	// WANInterface is the Internet uplink. An address routed elsewhere (a VPN,
	// a tunnel) or through a route of its own is never blocked.
	WANInterface string `json:"wan_interface"`
	// IsolateNetworks lists the networks whose hosts isolate-host may cut off.
	IsolateNetworks []netip.Prefix `json:"isolate_networks"`
	// ProtectFile lists further addresses and networks, one per line, that no
	// response may target. "#" starts a comment.
	ProtectFile string `json:"protect_file"`
	// MaxTimeout caps the duration of a block, in seconds.
	MaxTimeout int `json:"max_timeout"`
	// MaxPerHour bounds the damage of a noisy rule.
	MaxPerHour int `json:"max_per_hour"`
}

type task struct {
	ID      string          `json:"task_id"`
	Type    string          `json:"task_type"`
	Payload json.RawMessage `json:"payload"`
}

type endpoint struct {
	IP string `json:"ip"`
}

type response struct {
	Timestamp   time.Time `json:"@timestamp"`
	Source      endpoint  `json:"source"`
	Destination endpoint  `json:"destination"`
	Wazuh       struct {
		Rule struct {
			Title string `json:"title"`
		} `json:"rule"`
		ActiveResponse struct {
			Name       string `json:"name"`
			Executable string `json:"executable"`
			Type       string `json:"type"`
			Timeout    int    `json:"stateful_timeout"`
		} `json:"active_response"`
	} `json:"wazuh"`
}

// block is a validated response: the elements to add to the sets of arTable.
type block struct {
	what     string
	elements map[string]string // set name -> element
	timeout  int
}

type responder struct {
	cfg     ResponseConfig
	manager string // host of the manager URL
	hostIP  string
	applied []time.Time
	now     func() time.Time
	run     func(stdin string, argv ...string) (string, error)
}

func newResponder(cfg Config) *responder {
	r := &responder{cfg: cfg.ActiveResponse, hostIP: cfg.HostIP, now: time.Now, run: runCommand}
	if u, err := url.Parse(cfg.Manager); err == nil {
		r.manager = u.Hostname()
	}
	return r
}

func runCommand(stdin string, argv ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = strings.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return string(out), fmt.Errorf("%s: %w: %s", argv[0], err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

// handle processes the tasks of one keepalive reply.
func (r *responder) handle(reply []byte) {
	var doc struct {
		Tasks []task `json:"tasks"`
	}
	if err := json.Unmarshal(reply, &doc); err != nil {
		log.Printf("active-response: unreadable keepalive reply: %v", err)
		return
	}
	for _, t := range doc.Tasks {
		if t.Type != "active_response" {
			continue
		}
		var resp response
		if err := json.Unmarshal(t.Payload, &resp); err != nil {
			log.Printf("active-response: result=refused task=%q reason=%q", t.ID, err)
			continue
		}
		r.respond(resp)
	}
}

func (r *responder) respond(resp response) {
	ar := resp.Wazuh.ActiveResponse
	// Names and titles carry text from the network: %q keeps them on one line.
	id := fmt.Sprintf("response=%q executable=%q src=%q dst=%q rule=%q",
		ar.Name, ar.Executable, resp.Source.IP, resp.Destination.IP, resp.Wazuh.Rule.Title)
	b, err := r.plan(resp)
	if err != nil {
		log.Printf("active-response: result=refused %s reason=%q", id, err)
		return
	}
	if !slices.Contains(r.cfg.Enforce, ar.Name) {
		log.Printf("active-response: result=dry-run %s would=%q timeout=%ds", id, b.what, b.timeout)
		return
	}
	if err := r.apply(b); err != nil {
		log.Printf("active-response: result=failed %s reason=%q", id, err)
		return
	}
	log.Printf("active-response: result=applied %s action=%q timeout=%ds", id, b.what, b.timeout)
}

// plan validates a response against the local policy and says what to block.
func (r *responder) plan(resp response) (block, error) {
	ar := resp.Wazuh.ActiveResponse
	if !r.cfg.Enabled {
		return block{}, errors.New("active response is disabled on this host")
	}
	if ar.Type != "stateful" || ar.Timeout <= 0 {
		return block{}, errors.New("a block needs a timeout: only stateful responses are accepted")
	}
	if resp.Timestamp.IsZero() {
		return block{}, errors.New("the event has no timestamp")
	}
	if age := r.now().Sub(resp.Timestamp); age > maxResponseAge {
		return block{}, fmt.Errorf("the event is %s old", age.Round(time.Second))
	}
	b := block{timeout: min(ar.Timeout, r.cfg.MaxTimeout)}

	switch ar.Executable {
	case "block-ip":
		ip, err := r.remote(resp.Source.IP)
		if err != nil {
			return block{}, fmt.Errorf("source: %w", err)
		}
		b.what = "drop all traffic with " + ip.String()
		b.elements = map[string]string{"host" + family(ip): ip.String()}
	case "block-connection":
		src, dst, err := r.pair(resp)
		if err != nil {
			return block{}, err
		}
		b.what = fmt.Sprintf("drop traffic between %s and %s", src, dst)
		b.elements = map[string]string{"pair" + family(src): src.String() + " . " + dst.String()}
	case "isolate-host":
		ip, err := parseAddr(resp.Source.IP)
		if err != nil {
			return block{}, fmt.Errorf("source: %w", err)
		}
		if !slices.ContainsFunc(r.cfg.IsolateNetworks, func(p netip.Prefix) bool { return p.Contains(ip) }) {
			return block{}, fmt.Errorf("%s is not in isolate_networks", ip)
		}
		if err := r.protected(ip); err != nil {
			return block{}, err
		}
		b.what = "stop forwarding for " + ip.String()
		b.elements = map[string]string{"isolated" + family(ip): ip.String()}
		// The MAC covers the host's other addresses, IPv6 included. It comes
		// from the router's own neighbour table, not from the event.
		if mac := r.neighbour(ip); mac != "" {
			b.elements["isolated_mac"] = mac
			b.what += " (" + mac + ")"
		}
	default:
		return block{}, errors.New("unknown executable")
	}
	return b, nil
}

// pair returns the local and the remote end of a connection, whichever of the
// two the event calls the source.
func (r *responder) pair(resp response) (local, remote netip.Addr, err error) {
	src, err := parseAddr(resp.Source.IP)
	if err != nil {
		return local, remote, fmt.Errorf("source: %w", err)
	}
	dst, err := parseAddr(resp.Destination.IP)
	if err != nil {
		return local, remote, fmt.Errorf("destination: %w", err)
	}
	if family(src) != family(dst) {
		return local, remote, errors.New("mixed address families")
	}
	if isPublic(src) && !isPublic(dst) {
		src, dst = dst, src
	}
	if isPublic(src) {
		return local, remote, errors.New("neither end is a local address")
	}
	dst, err = r.remote(dst.String())
	return src, dst, err
}

// remote accepts an address that is safe to block: on the Internet, reached
// through the uplink and not protected.
func (r *responder) remote(s string) (netip.Addr, error) {
	ip, err := parseAddr(s)
	if err != nil {
		return ip, err
	}
	if !isPublic(ip) {
		return ip, fmt.Errorf("%s is not an Internet address", ip)
	}
	if err := r.protected(ip); err != nil {
		return ip, err
	}
	fam := "-" + family(ip)
	own, err := r.run("", "ip", fam, "route", "show", ip.String())
	if err != nil {
		return ip, err
	}
	if strings.TrimSpace(own) != "" {
		return ip, fmt.Errorf("%s has a route of its own", ip)
	}
	route, err := r.run("", "ip", fam, "route", "get", ip.String())
	if err != nil {
		return ip, err
	}
	if dev := wordAfter(route, "dev"); dev != r.cfg.WANInterface {
		return ip, fmt.Errorf("%s is reached through %q, not %q", ip, dev, r.cfg.WANInterface)
	}
	return ip, nil
}

func (r *responder) protected(ip netip.Addr) error {
	if ip.String() == r.manager || ip.String() == r.hostIP {
		return fmt.Errorf("%s is the manager or this host", ip)
	}
	if r.cfg.ProtectFile == "" {
		return nil
	}
	raw, err := os.ReadFile(r.cfg.ProtectFile)
	if err != nil {
		return fmt.Errorf("protect_file: %w", err) // never block without the list
	}
	for line := range strings.Lines(string(raw)) {
		line, _, _ = strings.Cut(line, "#")
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		p, err := netip.ParsePrefix(line)
		if err != nil {
			a, aerr := netip.ParseAddr(line)
			if aerr != nil {
				return fmt.Errorf("protect_file: invalid entry %q", line)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Contains(ip) {
			return fmt.Errorf("%s is protected (%s)", ip, line)
		}
	}
	return nil
}

func (r *responder) neighbour(ip netip.Addr) string {
	out, err := r.run("", "ip", "neigh", "show", ip.String())
	if err != nil {
		return ""
	}
	return wordAfter(out, "lladdr")
}

// ruleset is a table of its own, so an fw4 reload leaves the blocks in place and
// "nft delete table inet netaudit_ar" lifts all of them. Its priority puts it
// before fw4, which accepts established connections first.
func ruleset() string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", arTable)
	for _, s := range [][2]string{
		{"host4", "ipv4_addr"}, {"host6", "ipv6_addr"},
		{"pair4", "ipv4_addr . ipv4_addr"}, {"pair6", "ipv6_addr . ipv6_addr"},
		{"isolated4", "ipv4_addr"}, {"isolated6", "ipv6_addr"}, {"isolated_mac", "ether_addr"},
	} {
		fmt.Fprintf(&b, "set %s { type %s; flags timeout; size 1024; }\n", s[0], s[1])
	}
	b.WriteString(`chain input {
type filter hook input priority filter - 10; policy accept;
ip saddr @host4 counter drop
ip6 saddr @host6 counter drop
}
chain forward {
type filter hook forward priority filter - 10; policy accept;
ip saddr @host4 counter drop
ip daddr @host4 counter drop
ip6 saddr @host6 counter drop
ip6 daddr @host6 counter drop
ip saddr . ip daddr @pair4 counter drop
ip daddr . ip saddr @pair4 counter drop
ip6 saddr . ip6 daddr @pair6 counter drop
ip6 daddr . ip6 saddr @pair6 counter drop
ip saddr @isolated4 counter drop
ip daddr @isolated4 counter drop
ip6 saddr @isolated6 counter drop
ip6 daddr @isolated6 counter drop
ether saddr @isolated_mac counter drop
}
}
`)
	return b.String()
}

func (r *responder) apply(b block) error {
	hourAgo := r.now().Add(-time.Hour)
	r.applied = slices.DeleteFunc(r.applied, func(t time.Time) bool { return t.Before(hourAgo) })
	if len(r.applied) >= r.cfg.MaxPerHour {
		return fmt.Errorf("limit of %d blocks per hour reached", r.cfg.MaxPerHour)
	}
	if _, err := r.run("", "nft", "list", "table", "inet", arTable); err != nil {
		if _, err := r.run(ruleset(), "nft", "-f", "-"); err != nil {
			return err
		}
	}
	// Add, delete, add in one transaction: a repeated block restarts its timeout.
	var tx strings.Builder
	for set, el := range b.elements {
		fmt.Fprintf(&tx, "add element inet %s %s { %s }\n", arTable, set, el)
		fmt.Fprintf(&tx, "delete element inet %s %s { %s }\n", arTable, set, el)
		fmt.Fprintf(&tx, "add element inet %s %s { %s timeout %ds }\n", arTable, set, el, b.timeout)
	}
	if _, err := r.run(tx.String(), "nft", "-f", "-"); err != nil {
		return err
	}
	r.applied = append(r.applied, r.now())
	return nil
}

func parseAddr(s string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return ip, fmt.Errorf("invalid address %q", s)
	}
	if ip.Zone() != "" {
		return ip, fmt.Errorf("address %q has a zone", s)
	}
	return ip.Unmap(), nil
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func isPublic(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !cgnat.Contains(ip)
}

func family(ip netip.Addr) string {
	if ip.Is4() {
		return "4"
	}
	return "6"
}

func wordAfter(s, word string) string {
	f := strings.Fields(s)
	if i := slices.Index(f, word); i >= 0 && i+1 < len(f) {
		return f[i+1]
	}
	return ""
}
