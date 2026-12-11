// Package namekey holds the rule that turns a vendor or product spelling
// into a key, so that spellings of one name from different lists meet on the
// same key. This is the only place the rule lives: no SQL and no TypeScript
// repeats it.
//
// All the functions first fold the text: Unicode NFKD, every combining mark
// dropped, NFKC, case folded.
package namekey

import (
	"strings"
	"unicode"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// Version is the version of the rule. The names tables hold the keys of the rule they were built
// with, and the CVE page makes its keys with the rule of the running code: raise Version with any
// change of the rule (the words, the folding, the lists below), so the names are built again.
const Version = 1

// vendorSuffixes are company forms dropped from the end of a vendor name.
var vendorSuffixes = map[string]bool{
	"inc": true, "incorporated": true, "corp": true, "corporation": true,
	"ltd": true, "limited": true, "llc": true, "gmbh": true, "co": true,
	"company": true, "plc": true, "ag": true, "sa": true, "bv": true,
	"srl": true, "pty": true,
}

// vendorEmpty are vendor spellings, spaces removed, that say "no vendor".
var vendorEmpty = map[string]bool{
	"na": true, "unknown": true, "unspecified": true, "none": true,
	"notapplicable": true,
}

// productEmpty are product spellings that say "no product".
var productEmpty = map[string]bool{
	"n/a": true, "na": true, "unknown": true, "unspecified": true,
	"none": true, "not applicable": true, "-": true, "*": true,
}

// fold is the common first step of all keys.
func fold(s string) string {
	d := norm.NFKD.String(s)
	d = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) {
			return -1
		}
		return r
	}, d)
	return cases.Fold().String(norm.NFKC.String(d))
}

// VendorWords returns the words of a vendor name, folded, without dots, a
// leading "the" and trailing company forms, joined by one space. A name that
// says "no vendor" gives "".
func VendorWords(s string) string {
	s = strings.ReplaceAll(fold(s), ".", "")
	words := strings.FieldsFunc(s, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	if len(words) > 1 && words[0] == "the" {
		words = words[1:]
	}
	for len(words) > 1 && vendorSuffixes[words[len(words)-1]] {
		words = words[:len(words)-1]
	}
	if len(words) == 0 || vendorEmpty[strings.Join(words, "")] {
		return ""
	}
	return strings.Join(words, " ")
}

// VendorKey is VendorWords with the spaces removed.
func VendorKey(s string) string {
	_, key := Vendor(s)
	return key
}

// Vendor is VendorWords and VendorKey of one spelling, folded once (the names build makes both).
func Vendor(s string) (words, key string) {
	words = VendorWords(s)
	return words, strings.ReplaceAll(words, " ", "")
}

// ProductKey returns a product name folded, with "_" as a space and white
// space collapsed. A name that says "no product" gives "".
func ProductKey(s string) string {
	s = strings.ReplaceAll(fold(s), "_", " ")
	s = strings.Join(strings.Fields(s), " ")
	if productEmpty[s] {
		return ""
	}
	return s
}
