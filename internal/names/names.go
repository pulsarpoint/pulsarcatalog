// Package names holds the rules that give product names one comparable form
// and one key, so that entries from several sources join on the same key.
package names

import (
	"strings"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// Normalize makes a name comparable: NFKC, case folded, whitespace collapsed
// to single spaces.
func Normalize(name string) string {
	folded := cases.Fold().String(norm.NFKC.String(name))
	return strings.Join(strings.Fields(folded), " ")
}

// Slug lowercases name and joins its ASCII letter and digit runs with "-".
// A name with none gives "tech".
func Slug(name string) string {
	var parts []string
	var cur []byte
	flush := func() {
		if len(cur) > 0 {
			parts = append(parts, string(cur))
			cur = cur[:0]
		}
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			cur = append(cur, byte(r))
		case r >= 'A' && r <= 'Z':
			cur = append(cur, byte(r-'A'+'a'))
		default:
			flush()
		}
	}
	flush()
	if len(parts) == 0 {
		return "tech"
	}
	return strings.Join(parts, "-")
}
