package match

import (
	"net/netip"
	"testing"

	"github.com/UDPING/UDNS/internal/geo"
)

func TestMatch(t *testing.T) {
	if geo.BundledVersion() == "" {
		t.Skip("no geo files in internal/geo/data: build.sh downloads them")
	}
	s, err := geo.Open("", true)
	if err != nil {
		t.Fatal(err)
	}
	f := s.Get()
	t.Logf("categories %d, version %s", len(f.Site.Categories()), f.Version)
	m := Build([]Group{
		{ID: 1, Domains: []string{"spotify.com", "*.scdn.co", "api*.example.org", "regexp:^x[0-9]+\\.test$"}},
		{ID: 2, Geosite: []string{"openai", "google@cn"}},
		{ID: 3, Domains: []string{"domain:example.org"}},
	}, f.Site)
	cases := map[string]int64{
		"spotify.com": 1, "www.spotify.com": 0, "a.scdn.co": 1, "scdn.co": 0,
		"api1.example.org": 1, "www.example.org": 3, "example.org.": 3, "x12.test": 1,
		"chatgpt.com": 2, "api.openai.com": 2, "nothing.ir": 0,
	}
	for n, want := range cases {
		if got := m.Match(n); got != want {
			t.Errorf("%s: got %d want %d", n, got, want)
		}
	}
	t.Logf("rules %d missing %v", m.Rules, m.Missing)
	for ip, cc := range map[string]string{"5.112.44.10": "IR", "8.8.8.8": "US", "203.0.113.10": "", "2001:db8::2": ""} {
		t.Logf("%s -> %q (expect about %q)", ip, f.IP.Country(netip.MustParseAddr(ip)), cc)
	}
}
