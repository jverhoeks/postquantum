package deps

import (
	"regexp"
	"strings"
)

// compareVersions orders two version strings: semver, Go module versions
// (v prefix), and the common PEP 440 forms. Numeric parts compare as
// numbers. A pre-release tag (a, b, rc, alpha, beta, pre, dev) sorts before
// the release it precedes. A Go pseudo-version sorts as its base version.
func compareVersions(a, b string) int {
	pa, pra := splitVersion(a)
	pb, prb := splitVersion(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case pra && !prb:
		return -1
	case !pra && prb:
		return 1
	}
	return 0
}

var preTag = regexp.MustCompile(`(?i)^(a|b|c|rc|alpha|beta|pre|preview|dev)\d*`)

// splitVersion returns the numeric release parts and whether a pre-release
// tag follows them. "v1.2.3-rc.1" is [1 2 3], true; "1.0.0.post1" is
// [1 0 0], false; "1!2.0" drops the epoch.
func splitVersion(v string) ([]int, bool) {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V")
	if i := strings.IndexByte(v, '!'); i >= 0 {
		v = v[i+1:]
	}
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	var parts []int
	i := 0
	for i < len(v) {
		j := i
		n := 0
		for j < len(v) && v[j] >= '0' && v[j] <= '9' {
			if n < 1<<30 {
				n = n*10 + int(v[j]-'0')
			}
			j++
		}
		if j == i {
			break
		}
		parts = append(parts, n)
		i = j
		if i < len(v) && v[i] == '.' && i+1 < len(v) && v[i+1] >= '0' && v[i+1] <= '9' {
			i++
			continue
		}
		break
	}
	rest := strings.TrimLeft(v[i:], ".-_")
	if strings.HasPrefix(rest, "0.") && len(parts) > 0 {
		// Go pseudo-version v0.0.0-20240101-abcdef: base version only.
		return parts, false
	}
	return parts, rest != "" && preTag.MatchString(rest) && !isGoPseudo(rest)
}

var goPseudo = regexp.MustCompile(`^(0\.)?\d{14}-[0-9a-f]{12}$`)

func isGoPseudo(rest string) bool {
	return goPseudo.MatchString(rest)
}

// normalizePy is the PEP 503 name: lower case, runs of - _ . become -.
func normalizePy(name string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if r == '-' || r == '_' || r == '.' {
			if !dash {
				b.WriteByte('-')
			}
			dash = true
			continue
		}
		dash = false
		b.WriteRune(r)
	}
	return b.String()
}
