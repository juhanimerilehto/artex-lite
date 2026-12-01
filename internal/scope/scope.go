// Package scope is ARTEX Lite's hard scope gate.
//
// Every network-facing tool asks the Gate before it touches a target, and dials
// only the addresses the Gate approved (see DialContext). The gate is
// deny-by-default:
//
//   - a target must match an include rule and no exclude rule;
//   - every address the target resolves to must pass the address checks;
//   - cloud metadata, link-local, multicast and unspecified addresses are denied
//     unless a CIDR include rule names them;
//   - a hostname that resolves to a loopback or private address is denied unless
//     a CIDR include rule covers that address (stops DNS-based pivots inward);
//   - in lab mode every include rule must be loopback/private (or a hostname), and
//     every resolved address must be loopback or private.
//
// ARTEX's own target gate only detected declared targets and queued them for
// approval; this gate decides, and the answer is final.
package scope

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
)

// Mode is the engagement mode.
type Mode string

const (
	// ModeEngagement is testing of real, authorized targets.
	ModeEngagement Mode = "engagement"
	// ModeLab is testing of a local lab: loopback and private addresses only.
	ModeLab Mode = "lab"
)

// Spec is the scope as written in artex-lite.toml.
type Spec struct {
	Mode    Mode
	Include []string // CIDR, IP, host name, or *.domain (subdomains only)
	Exclude []string // same forms; exclude always wins
}

// Resolver looks up host addresses. *net.Resolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Decision is the gate's answer for one target.
type Decision struct {
	Target  string       // the target as given
	Host    string       // normalized host
	Allowed bool         // final answer
	Reason  string       // why, in one line
	Addrs   []netip.Addr // approved addresses; dial only these
}

func (d Decision) String() string {
	verdict := "DENY "
	if d.Allowed {
		verdict = "ALLOW"
	}
	if len(d.Addrs) == 0 {
		return fmt.Sprintf("%s %s: %s", verdict, d.Target, d.Reason)
	}
	addrs := make([]string, len(d.Addrs))
	for i, a := range d.Addrs {
		addrs[i] = a.String()
	}
	return fmt.Sprintf("%s %s: %s [%s]", verdict, d.Target, d.Reason, strings.Join(addrs, ", "))
}

type ruleSet struct {
	nets  []netip.Prefix
	hosts map[string]bool
	wild  []string // ".example.com" suffixes
}

func (r ruleSet) empty() bool { return len(r.nets) == 0 && len(r.hosts) == 0 && len(r.wild) == 0 }

func (r ruleSet) matchHost(h string) bool {
	if r.hosts[h] {
		return true
	}
	for _, suf := range r.wild {
		if strings.HasSuffix(h, suf) {
			return true
		}
	}
	return false
}

func (r ruleSet) matchAddr(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range r.nets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Gate enforces a Spec. It is safe for concurrent use.
type Gate struct {
	mode     Mode
	include  ruleSet
	exclude  ruleSet
	resolver Resolver
}

// ErrNoScope is returned when a Spec has no include rules.
var ErrNoScope = errors.New("scope has no include rules: nothing may be tested")

// New validates spec and returns a Gate. A nil resolver means net.DefaultResolver.
func New(spec Spec, resolver Resolver) (*Gate, error) {
	mode := spec.Mode
	if mode == "" {
		mode = ModeEngagement
	}
	if mode != ModeEngagement && mode != ModeLab {
		return nil, fmt.Errorf("unknown scope mode %q (want %q or %q)", mode, ModeEngagement, ModeLab)
	}
	inc, err := parseRules(spec.Include)
	if err != nil {
		return nil, fmt.Errorf("include: %w", err)
	}
	if inc.empty() {
		return nil, ErrNoScope
	}
	exc, err := parseRules(spec.Exclude)
	if err != nil {
		return nil, fmt.Errorf("exclude: %w", err)
	}
	if mode == ModeLab {
		for _, p := range inc.nets {
			if !labPrefix(p) {
				return nil, fmt.Errorf("lab mode allows only loopback and private ranges; %s is not one", p)
			}
		}
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return &Gate{mode: mode, include: inc, exclude: exc, resolver: resolver}, nil
}

// Mode returns the gate's mode.
func (g *Gate) Mode() Mode { return g.mode }

// Check decides whether target may be contacted. target is a host name, an IP
// address, or host:port; anything else (a URL, a path) is denied.
func (g *Gate) Check(ctx context.Context, target string) Decision {
	d := Decision{Target: target}
	host, err := normalizeHost(target)
	if err != nil {
		d.Reason = err.Error()
		return d
	}
	d.Host = host

	if ip, err := netip.ParseAddr(host); err == nil {
		return g.checkIP(d, ip.Unmap())
	}

	if g.exclude.matchHost(host) {
		d.Reason = "host matches an exclude rule"
		return d
	}
	byName := g.include.matchHost(host)

	addrs, err := g.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		d.Reason = "host does not resolve"
		return d
	}
	addrs = dedupe(addrs)
	for _, a := range addrs {
		if reason := g.addrDenied(a, byName); reason != "" {
			d.Reason = fmt.Sprintf("resolves to %s: %s", a, reason)
			return d
		}
	}
	d.Allowed = true
	d.Addrs = addrs
	if byName {
		d.Reason = "host matches an include rule"
	} else {
		d.Reason = "every address is inside an included range"
	}
	return d
}

func (g *Gate) checkIP(d Decision, ip netip.Addr) Decision {
	if reason := g.addrDenied(ip, false); reason != "" {
		d.Reason = reason
		return d
	}
	d.Allowed = true
	d.Addrs = []netip.Addr{ip}
	d.Reason = "address is inside an included range"
	return d
}

// addrDenied returns "" when a passes, otherwise the reason it is denied.
// byName says the host was included by a name rule, not by a range.
func (g *Gate) addrDenied(a netip.Addr, byName bool) string {
	a = a.Unmap()
	if g.exclude.matchAddr(a) {
		return "address matches an exclude rule"
	}
	inRange := g.include.matchAddr(a)
	if g.mode == ModeLab && !(a.IsLoopback() || a.IsPrivate()) {
		return "lab mode allows only loopback and private addresses"
	}
	if sensitive(a) && !inRange {
		return "metadata, link-local, multicast or unspecified address (name it in a CIDR include rule to allow)"
	}
	if inRange {
		return ""
	}
	if !byName {
		return "address is outside every included range"
	}
	// Included by name: public addresses are fine in engagement mode, inward
	// addresses need an explicit range so a hostname cannot pivot inward.
	if (a.IsLoopback() || a.IsPrivate()) && g.mode != ModeLab {
		return "host is in scope by name but resolves inward; add a CIDR include rule to allow"
	}
	return ""
}

var metadataAddrs = []netip.Addr{
	netip.MustParseAddr("169.254.169.254"), // AWS, GCP, Azure, OpenStack
	netip.MustParseAddr("fd00:ec2::254"),   // AWS IPv6
	netip.MustParseAddr("100.100.100.200"), // Alibaba Cloud
}

func sensitive(a netip.Addr) bool {
	for _, m := range metadataAddrs {
		if a == m {
			return true
		}
	}
	return a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsUnspecified() ||
		a == netip.MustParseAddr("255.255.255.255")
}

func labPrefix(p netip.Prefix) bool {
	a := p.Masked().Addr()
	last := lastAddr(p)
	ok := func(x netip.Addr) bool { return x.IsLoopback() || x.IsPrivate() }
	return ok(a) && ok(last)
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	bits := p.Bits()
	for i := range b {
		for j := 0; j < 8; j++ {
			if i*8+j >= bits {
				b[i] |= 0x80 >> j
			}
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func parseRules(entries []string) (ruleSet, error) {
	rs := ruleSet{hosts: map[string]bool{}}
	for _, raw := range entries {
		e := strings.ToLower(strings.TrimSpace(raw))
		switch {
		case e == "":
			continue
		case strings.Contains(e, "://") || isURLish(e):
			return rs, fmt.Errorf("%q looks like a URL; write the host name only", raw)
		}
		if p, err := netip.ParsePrefix(e); err == nil {
			rs.nets = append(rs.nets, p.Masked())
			continue
		}
		if a, err := netip.ParseAddr(e); err == nil {
			a = a.Unmap()
			rs.nets = append(rs.nets, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		if strings.HasPrefix(e, "*.") {
			base := strings.TrimSuffix(e[2:], ".")
			if !validHostname(base) || !strings.Contains(base, ".") {
				return rs, fmt.Errorf("%q: wildcard must look like *.example.com", raw)
			}
			rs.wild = append(rs.wild, "."+base)
			continue
		}
		if strings.Contains(e, "*") {
			return rs, fmt.Errorf("%q: only a leading *. wildcard is supported", raw)
		}
		h := strings.TrimSuffix(e, ".")
		if !validHostname(h) {
			return rs, fmt.Errorf("%q is not a CIDR, an IP address or a host name", raw)
		}
		rs.hosts[h] = true
	}
	sort.Strings(rs.wild)
	return rs, nil
}

// isURLish reports whether e has URL parts (a path, query or fragment) that are
// not a CIDR suffix.
func isURLish(e string) bool {
	if strings.ContainsAny(e, "?#") {
		return true
	}
	if i := strings.Index(e, "/"); i >= 0 {
		if _, err := netip.ParsePrefix(e); err == nil {
			return false
		}
		return true
	}
	return false
}

func validHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func normalizeHost(target string) (string, error) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", errors.New("empty target")
	}
	if strings.Contains(t, "://") || isURLish(t) {
		return "", errors.New("target must be a host, an IP address or host:port, not a URL")
	}
	if h, _, err := net.SplitHostPort(t); err == nil {
		t = h
	}
	t = strings.TrimSuffix(strings.Trim(strings.ToLower(t), "[]"), ".")
	if i := strings.IndexByte(t, '%'); i >= 0 { // IPv6 zone: never needed for testing
		return "", errors.New("IPv6 zone identifiers are not allowed")
	}
	if _, err := netip.ParseAddr(t); err == nil {
		return t, nil
	}
	if !validHostname(t) {
		return "", fmt.Errorf("%q is not a valid host name", target)
	}
	return t, nil
}

func dedupe(in []netip.Addr) []netip.Addr {
	seen := map[netip.Addr]bool{}
	out := make([]netip.Addr, 0, len(in))
	for _, a := range in {
		a = a.Unmap()
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}
