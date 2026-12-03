package scope

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

// fakeResolver maps host names to fixed answers; it can change its answer
// between calls to simulate DNS rebinding.
type fakeResolver struct {
	answers map[string][]string
}

func (f *fakeResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	raw, ok := f.answers[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	out := make([]netip.Addr, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

func mustGate(t *testing.T, spec Spec, r Resolver) *Gate {
	t.Helper()
	g, err := New(spec, r)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return g
}

func TestNewRejects(t *testing.T) {
	cases := []struct {
		name string
		spec Spec
		want string
	}{
		{"no include", Spec{}, "no include rules"},
		{"only blanks", Spec{Include: []string{" ", ""}}, "no include rules"},
		{"url", Spec{Include: []string{"https://example.com/app"}}, "looks like a URL"},
		{"path", Spec{Include: []string{"example.com/app"}}, "looks like a URL"},
		{"inner wildcard", Spec{Include: []string{"app.*.example.com"}}, "leading *."},
		{"bare wildcard", Spec{Include: []string{"*.com"}}, "wildcard"},
		{"garbage", Spec{Include: []string{"exa mple"}}, "not a CIDR"},
		{"lab public range", Spec{Mode: ModeLab, Include: []string{"8.8.8.0/24"}}, "lab mode"},
		{"lab range spills public", Spec{Mode: ModeLab, Include: []string{"10.0.0.0/7"}}, "lab mode"},
		{"bad mode", Spec{Mode: "yolo", Include: []string{"example.com"}}, "unknown scope mode"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := New(c.spec, &fakeResolver{})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to contain %q", err, c.want)
			}
		})
	}
}

func TestCheck(t *testing.T) {
	r := &fakeResolver{answers: map[string][]string{
		"app.example.com":      {"93.184.216.34"},
		"api.example.com":      {"93.184.216.35"},
		"admin.example.com":    {"93.184.216.36"},
		"example.com":          {"93.184.216.34"},
		"internal.example.com": {"10.0.0.5"},
		"meta.example.com":     {"169.254.169.254"},
		"mixed.example.com":    {"93.184.216.40", "127.0.0.1"},
		"other.org":            {"203.0.113.9"},
		"in-range.org":         {"198.51.100.20"},
		"lab.test":             {"192.168.56.10"},
	}}
	g := mustGate(t, Spec{
		Include: []string{"*.example.com", "198.51.100.0/24", "10.0.0.0/24", "2001:db8::/32"},
		Exclude: []string{"admin.example.com", "198.51.100.66"},
	}, r)

	cases := []struct {
		target string
		allow  bool
		reason string
	}{
		{"app.example.com", true, "include rule"},
		{"APP.Example.com.", true, "include rule"},
		{"api.example.com:8443", true, "include rule"},
		{"example.com", false, "outside every included range"}, // *. covers subdomains only
		{"admin.example.com", false, "exclude rule"},
		{"internal.example.com", true, "include rule"}, // 10.0.0.5 is in an included range
		{"meta.example.com", false, "metadata"},
		{"mixed.example.com", false, "resolves inward"},
		{"other.org", false, "outside every included range"},
		{"in-range.org", true, "included range"},
		{"198.51.100.7", true, "included range"},
		{"198.51.100.66", false, "exclude rule"},
		{"[2001:db8::1]:443", true, "included range"},
		{"::ffff:198.51.100.7", true, "included range"},
		{"10.0.1.1", false, "outside every included range"},
		{"169.254.169.254", false, "metadata"},
		{"0.0.0.0", false, "unspecified"},
		{"nonexistent.example.com", false, "does not resolve"},
		{"https://app.example.com/", false, "not a URL"},
		{"app.example.com/login", false, "not a URL"},
		{"fe80::1%eth0", false, "zone"},
		{"", false, "empty"},
	}
	for _, c := range cases {
		d := g.Check(context.Background(), c.target)
		if d.Allowed != c.allow || !strings.Contains(d.Reason, c.reason) {
			t.Errorf("Check(%q) = %v, want allow=%v with reason containing %q", c.target, d, c.allow, c.reason)
		}
		if d.Allowed && len(d.Addrs) == 0 {
			t.Errorf("Check(%q) allowed without addresses", c.target)
		}
	}
}

func TestMetadataNeedsExplicitRange(t *testing.T) {
	g := mustGate(t, Spec{Include: []string{"169.254.169.254/32"}}, &fakeResolver{})
	if d := g.Check(context.Background(), "169.254.169.254"); !d.Allowed {
		t.Fatalf("explicitly included metadata address denied: %v", d)
	}
}

func TestLabMode(t *testing.T) {
	r := &fakeResolver{answers: map[string][]string{
		"juice.lab":  {"127.0.0.1"},
		"escape.lab": {"93.184.216.34"},
		"localhost":  {"127.0.0.1", "::1"},
	}}
	g := mustGate(t, Spec{Mode: ModeLab, Include: []string{"juice.lab", "escape.lab", "localhost", "192.168.56.0/24"}}, r)
	for target, allow := range map[string]bool{
		"juice.lab":      true,  // by name, resolves to loopback: fine in a lab
		"localhost:3000": true,  // both loopback answers pass
		"192.168.56.20":  true,  // inside the lab range
		"escape.lab":     false, // name is in scope but resolves to a public address
		"192.168.57.1":   false, // private, but outside the included range
	} {
		if d := g.Check(context.Background(), target); d.Allowed != allow {
			t.Errorf("lab Check(%q) = %v, want allow=%v", target, d, allow)
		}
	}
}

// rebindResolver answers with an approved address the first time and a
// different one afterwards.
type rebindResolver struct{ calls int }

func (r *rebindResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.calls++
	if r.calls == 1 {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	return []netip.Addr{netip.MustParseAddr("10.9.9.9")}, nil
}

func TestDialPinsApprovedAddress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "ok")
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	r := &rebindResolver{}
	g := mustGate(t, Spec{Mode: ModeLab, Include: []string{"target.lab"}}, r)
	client := &http.Client{Transport: &http.Transport{DialContext: g.DialContext(nil)}}

	resp, err := client.Get("http://target.lab:" + port + "/")
	if err != nil {
		t.Fatalf("in-scope request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("body = %q", body)
	}
	if r.calls != 1 {
		t.Fatalf("resolver called %d times, want 1 (dial must reuse the checked answer)", r.calls)
	}
}

func TestDialDeniesOutOfScope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("out-of-scope request reached the server")
	}))
	defer srv.Close()

	g := mustGate(t, Spec{Mode: ModeLab, Include: []string{"192.168.56.0/24"}}, &fakeResolver{})
	client := &http.Client{Transport: &http.Transport{DialContext: g.DialContext(nil)}}
	_, err := client.Get(srv.URL) // 127.0.0.1 is not in the included range
	if err == nil || !IsDenied(err) {
		t.Fatalf("err = %v, want a scope denial", err)
	}
}

func TestRedirectOffScopeIsDenied(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer srv.Close()

	g := mustGate(t, Spec{Mode: ModeLab, Include: []string{"127.0.0.0/8"}}, &fakeResolver{})
	client := &http.Client{Transport: &http.Transport{DialContext: g.DialContext(nil)}}
	_, err := client.Get(srv.URL)
	if err == nil || !IsDenied(err) {
		t.Fatalf("err = %v, want the redirect hop to be denied", err)
	}
}

func TestAddressTricks(t *testing.T) {
	r := &fakeResolver{answers: map[string][]string{
		"nat64.example.com":     {"64:ff9b::a00:5"}, // NAT64 of 10.0.0.5
		"sixtofour.example.com": {"2002:7f00:1::1"}, // 6to4 of 127.0.0.1
		"cgnat.example.com":     {"100.100.1.1"},
		"public6.example.com":   {"2606:4700::6810:84e5"},
		"rebind.example.com":    {"93.184.216.34", "::ffff:127.0.0.1"},
	}}
	g := mustGate(t, Spec{Include: []string{"*.example.com"}}, r)
	for target, want := range map[string]string{
		"2130706433":            "non-standard",
		"127.1":                 "non-standard",
		"0x7f.0.0.1":            "non-standard",
		"0177.0.0.1":            "non-standard",
		"0x7f000001":            "non-standard",
		"nat64.example.com":     "embeds 10.0.0.5",
		"sixtofour.example.com": "embeds 127.0.0.1",
		"cgnat.example.com":     "resolves inward",
		"rebind.example.com":    "resolves inward",
		"[::7f00:1]":            "outside every included range", // IPv4-compatible form, never loopback
		"[64:ff9b::a9fe:a9fe]":  "embeds 169.254.169.254",
	} {
		d := g.Check(context.Background(), target)
		if d.Allowed || !strings.Contains(d.Reason, want) {
			t.Errorf("Check(%q) = %v, want a denial containing %q", target, d, want)
		}
	}
	if d := g.Check(context.Background(), "public6.example.com"); !d.Allowed {
		t.Errorf("plain public IPv6 denied: %v", d)
	}
	// A host that only looks numeric in one label is still a name.
	if d := g.Check(context.Background(), "1.example.com"); d.Reason == "" || strings.Contains(d.Reason, "non-standard") {
		t.Errorf("1.example.com treated as numeric: %v", d)
	}
}

func TestLabAcceptsCGNATRange(t *testing.T) {
	if _, err := New(Spec{Mode: ModeLab, Include: []string{"100.64.0.0/10"}}, &fakeResolver{}); err != nil {
		t.Fatalf("CGNAT range refused in lab mode: %v", err)
	}
}
