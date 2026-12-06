// Package match decides which DNS group a domain name belongs to.
//
// Group domain entries:
//
//	example.com          exact name only
//	*.example.com        every subdomain (not example.com itself)
//	api*.example.com     any other * is a wildcard for one or more characters
//	regexp:^.+\.cdn\.x$  regular expression
//	domain:example.com   the name and every subdomain (geosite style)
//	full:x / keyword:x   exact name / substring (geosite style)
//	geosite:google       a geosite.dat category (google@cn and google@!cn filter by attribute)
//
// When several groups match, the one listed first (lowest position) wins.
package match

import (
	"regexp"
	"strings"

	"github.com/UDPING/UDNS/internal/geo"
)

// Group is the input for one DNS group.
type Group struct {
	ID      int64
	Domains []string
	Geosite []string
}

type re struct {
	r    *regexp.Regexp
	prio int
}

type kw struct {
	s    string
	prio int
}

// Matcher is immutable after Build and safe for concurrent use.
type Matcher struct {
	ids      []int64        // prio -> group id
	full     map[string]int // exact name -> prio
	domain   map[string]int // name and subdomains -> prio
	sub      map[string]int // subdomains only -> prio
	keywords []kw
	regexes  []re
	Rules    int // number of rules after geosite expansion
	Missing  []string
}

// Build compiles groups in priority order. site may be nil.
func Build(groups []Group, site *geo.Site) *Matcher {
	m := &Matcher{full: map[string]int{}, domain: map[string]int{}, sub: map[string]int{}}
	for prio, g := range groups {
		m.ids = append(m.ids, g.ID)
		for _, d := range g.Domains {
			m.add(strings.TrimSpace(d), prio, site)
		}
		for _, c := range g.Geosite {
			m.add("geosite:"+strings.TrimSpace(c), prio, site)
		}
	}
	return m
}

func setMin(mp map[string]int, k string, prio int) {
	if p, ok := mp[k]; !ok || prio < p {
		mp[k] = prio
	}
}

func (m *Matcher) add(d string, prio int, site *geo.Site) {
	if d == "" {
		return
	}
	lower := strings.ToLower(d)
	switch {
	case strings.HasPrefix(lower, "geosite:"):
		name := strings.TrimPrefix(lower, "geosite:")
		if site == nil {
			m.Missing = append(m.Missing, name)
			return
		}
		rules, ok := site.Rules(name)
		if !ok {
			m.Missing = append(m.Missing, name)
			return
		}
		for _, r := range rules {
			switch r.Type {
			case geo.Plain:
				m.keywords = append(m.keywords, kw{r.Value, prio})
			case geo.Regex:
				if x, err := regexp.Compile(r.Value); err == nil {
					m.regexes = append(m.regexes, re{x, prio})
				}
			case geo.Domain:
				setMin(m.domain, r.Value, prio)
			case geo.Full:
				setMin(m.full, r.Value, prio)
			}
			m.Rules++
		}
		return
	case strings.HasPrefix(d, "regexp:"):
		if x, err := regexp.Compile(d[7:]); err == nil {
			m.regexes = append(m.regexes, re{x, prio})
			m.Rules++
		}
		return
	case strings.HasPrefix(lower, "domain:"):
		setMin(m.domain, Normalize(lower[7:]), prio)
	case strings.HasPrefix(lower, "full:"):
		setMin(m.full, Normalize(lower[5:]), prio)
	case strings.HasPrefix(lower, "keyword:"):
		m.keywords = append(m.keywords, kw{lower[8:], prio})
	case strings.HasPrefix(lower, "*.") && !strings.Contains(lower[2:], "*"):
		setMin(m.sub, Normalize(lower[2:]), prio)
	case strings.Contains(lower, "*"):
		if x, err := regexp.Compile(GlobRegexp(lower)); err == nil {
			m.regexes = append(m.regexes, re{x, prio})
		}
	default:
		setMin(m.full, Normalize(lower), prio)
	}
	m.Rules++
}

// GlobRegexp turns a name with * wildcards into an anchored regular expression.
func GlobRegexp(s string) string {
	parts := strings.Split(s, "*")
	for i, p := range parts {
		parts[i] = regexp.QuoteMeta(p)
	}
	return "^" + strings.Join(parts, ".+") + "$"
}

// Normalize lowercases a name and drops the trailing dot.
func Normalize(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// Valid reports whether a group domain entry can be compiled; it returns a reason when not.
func Valid(d string) (bool, string) {
	lower := strings.ToLower(d)
	switch {
	case strings.HasPrefix(d, "regexp:"):
		if _, err := regexp.Compile(d[7:]); err != nil {
			return false, "bad regular expression"
		}
		return true, ""
	case strings.HasPrefix(lower, "keyword:"):
		return len(d) > 8, "empty keyword"
	case strings.HasPrefix(lower, "geosite:"):
		return len(d) > 8, "empty category"
	}
	lower = strings.TrimPrefix(strings.TrimPrefix(lower, "domain:"), "full:")
	if lower == "" || strings.ContainsAny(lower, " /\\:@") {
		return false, "not a domain name"
	}
	return true, ""
}

// Match returns the group id for a name, or 0.
func (m *Matcher) Match(name string) int64 {
	if m == nil || len(m.ids) == 0 {
		return 0
	}
	name = Normalize(name)
	best := len(m.ids)
	if p, ok := m.full[name]; ok && p < best {
		best = p
	}
	// walk the name and its parents: a.b.c -> a.b.c, b.c, c
	for s, first := name, true; ; first = false {
		if p, ok := m.domain[s]; ok && p < best {
			best = p
		}
		if !first {
			if p, ok := m.sub[s]; ok && p < best {
				best = p
			}
		}
		i := strings.IndexByte(s, '.')
		if i < 0 {
			break
		}
		s = s[i+1:]
	}
	for _, k := range m.keywords {
		if k.prio < best && strings.Contains(name, k.s) {
			best = k.prio
		}
	}
	for _, r := range m.regexes {
		if r.prio < best && r.r.MatchString(name) {
			best = r.prio
		}
	}
	if best == len(m.ids) {
		return 0
	}
	return m.ids[best]
}
