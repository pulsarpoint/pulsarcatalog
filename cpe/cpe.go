// Package cpe parses, validates, and normalizes Common Platform Enumeration (CPE)
// names according to NISTIR 7695 §6.1 (URI binding, "cpe:/...") and §6.2 (CPE 2.3
// formatted-string binding, "cpe:2.3:...").
//
// It produces two distinct representations from the same strict parser:
//   - Name: all eleven WFN attributes normalized to one canonical CPE 2.3 formatted string,
//     retaining logical ANY (*), NA (-), wildcards, and version/qualifier attributes.
//   - ApplicationKey: a comparable, lowercase (vendor, product) literal identity derived
//     only when part is "a" and both vendor and product are concrete literals.
//   - ProductKey: the same identity with the part ("a", "o" or "h") carried in the key.
package cpe

import (
	"errors"
	"fmt"
	"strings"
)

// ErrorKind classifies CPE parse and validation failures without repeating untrusted
// scan input in error strings.
type ErrorKind string

const (
	ErrSyntax       ErrorKind = "syntax"
	ErrEscape       ErrorKind = "escape"
	ErrWildcard     ErrorKind = "wildcard"
	ErrInvalidValue ErrorKind = "invalid_value"
)

// Error is a classified parse or validation error. Its Error message intentionally never
// includes raw input text so callers can safely log or aggregate failures.
type Error struct {
	Kind  ErrorKind
	Field string
	Msg   string
}

func (e *Error) Error() string {
	if e.Field != "" {
		return fmt.Sprintf("cpe (%s, %s): %s", e.Kind, e.Field, e.Msg)
	}
	return fmt.Sprintf("cpe (%s): %s", e.Kind, e.Msg)
}

// KindOf extracts the ErrorKind from err when err wraps *Error.
func KindOf(err error) (ErrorKind, bool) {
	var ce *Error
	if errors.As(err, &ce) {
		return ce.Kind, true
	}
	return "", false
}

// Kind is the logical state of one WFN attribute.
type Kind uint8

const (
	KindAny   Kind = iota // logical ANY ("*")
	KindNA                // logical NA ("-")
	KindValue             // string value (literal or wildcard pattern)
)

// Attr is one normalized WFN attribute. Values of Attr are immutable and comparable.
type Attr struct {
	kind        Kind
	fs          string // canonical CPE 2.3 formatted-string component when kind == KindValue
	hasWildcard bool
}

// AnyAttr returns the logical ANY attribute ("*").
func AnyAttr() Attr { return Attr{kind: KindAny} }

// NAAttr returns the logical NA attribute ("-").
func NAAttr() Attr { return Attr{kind: KindNA} }

// Kind reports whether the attribute is ANY, NA, or a string value.
func (a Attr) Kind() Kind { return a.kind }

// IsAny reports whether the attribute is logical ANY.
func (a Attr) IsAny() bool { return a.kind == KindAny }

// IsNA reports whether the attribute is logical NA.
func (a Attr) IsNA() bool { return a.kind == KindNA }

// IsLiteral reports whether the attribute is a concrete string value containing no
// unescaped wildcard markers (* or ?).
func (a Attr) IsLiteral() bool { return a.kind == KindValue && !a.hasWildcard }

// Literal returns the decoded lowercase literal string when IsLiteral is true.
func (a Attr) Literal() (string, bool) {
	if !a.IsLiteral() {
		return "", false
	}
	return unescapeFS(a.fs), true
}

// FormattedString returns the canonical CPE 2.3 formatted-string representation of a.
func (a Attr) FormattedString() string {
	switch a.kind {
	case KindAny:
		return "*"
	case KindNA:
		return "-"
	default:
		return a.fs
	}
}

// Name is a parsed, normalized CPE Well-Formed Name with all eleven attributes intact.
// Values of Name are immutable and comparable.
type Name struct {
	part      Attr
	vendor    Attr
	product   Attr
	version   Attr
	update    Attr
	edition   Attr
	language  Attr
	swEdition Attr
	targetSW  Attr
	targetHW  Attr
	other     Attr
}

// Parse parses a CPE 2.3 formatted string ("cpe:2.3:...") or a CPE URI ("cpe:/...")
// strictly according to NISTIR 7695. Leading/trailing whitespace is NOT trimmed; detector
// adapters that want whitespace trimming should trim before calling Parse.
func Parse(s string) (Name, error) {
	switch {
	case strings.HasPrefix(s, "cpe:2.3:"):
		return parseFormattedString(s)
	case strings.HasPrefix(s, "cpe:/"):
		return parseURI(s)
	default:
		return Name{}, &Error{Kind: ErrSyntax, Msg: "must start with cpe:2.3: or cpe:/"}
	}
}

// FormattedString returns the canonical CPE 2.3 formatted string with all eleven
// attributes and ASCII letters lowercased.
func (n Name) FormattedString() string {
	var b strings.Builder
	b.Grow(64)
	b.WriteString("cpe:2.3:")
	attrs := [11]Attr{
		n.part, n.vendor, n.product, n.version, n.update, n.edition,
		n.language, n.swEdition, n.targetSW, n.targetHW, n.other,
	}
	for i, a := range attrs {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(a.FormattedString())
	}
	return b.String()
}

// Attribute accessors.
func (n Name) Part() Attr      { return n.part }
func (n Name) Vendor() Attr    { return n.vendor }
func (n Name) Product() Attr   { return n.product }
func (n Name) Version() Attr   { return n.version }
func (n Name) Update() Attr    { return n.update }
func (n Name) Edition() Attr   { return n.edition }
func (n Name) Language() Attr  { return n.language }
func (n Name) SWEdition() Attr { return n.swEdition }
func (n Name) TargetSW() Attr  { return n.targetSW }
func (n Name) TargetHW() Attr  { return n.targetHW }
func (n Name) Other() Attr     { return n.other }

// ApplicationKey derives a comparable application lookup key when part is literal "a"
// and both vendor and product are concrete literals (no wildcards, ANY, or NA).
func (n Name) ApplicationKey() (ApplicationKey, bool) {
	p, ok := n.part.Literal()
	if !ok || p != "a" {
		return ApplicationKey{}, false
	}
	v, ok := n.vendor.Literal()
	if !ok || v == "" {
		return ApplicationKey{}, false
	}
	prod, ok := n.product.Literal()
	if !ok || prod == "" {
		return ApplicationKey{}, false
	}
	return ApplicationKey{vendor: v, product: prod}, true
}

// ApplicationKey is a comparable, decoded, lowercase (vendor, product) application
// identity suitable for map keys and catalogue lookups.
type ApplicationKey struct {
	vendor  string
	product string
}

// NewApplicationKey validates and normalizes literal decoded vendor and product values
// (for example legacy cpe_vendor and cpe_product columns). Every character must be
// printable non-space ASCII (0x21..0x7E); ASCII letters are lowercased.
func NewApplicationKey(vendor, product string) (ApplicationKey, error) {
	v, err := normalizeLiteral("vendor", vendor)
	if err != nil {
		return ApplicationKey{}, err
	}
	p, err := normalizeLiteral("product", product)
	if err != nil {
		return ApplicationKey{}, err
	}
	return ApplicationKey{vendor: v, product: p}, nil
}

// ParseProductClaim parses a curated product-level CPE 2.3 formatted string: part must
// be literal "a", vendor and product must be concrete literals, and all eight remaining
// attributes (version through other) must be logical ANY ("*").
func ParseProductClaim(s string) (ApplicationKey, error) {
	if !strings.HasPrefix(s, "cpe:2.3:") {
		return ApplicationKey{}, &Error{Kind: ErrSyntax, Msg: "product claim must be a cpe:2.3: formatted string"}
	}
	n, err := parseFormattedString(s)
	if err != nil {
		return ApplicationKey{}, err
	}
	k, ok := n.ApplicationKey()
	if !ok {
		return ApplicationKey{}, &Error{Kind: ErrInvalidValue, Msg: "product claim must have part=a and concrete literal vendor and product"}
	}
	if err := requireAnyNonIdentity(n); err != nil {
		return ApplicationKey{}, err
	}
	return k, nil
}

// Vendor returns the decoded lowercase literal vendor string.
func (k ApplicationKey) Vendor() string { return k.vendor }

// Product returns the decoded lowercase literal product string.
func (k ApplicationKey) Product() string { return k.product }

// IsZero reports whether k is the empty zero value.
func (k ApplicationKey) IsZero() bool { return k.vendor == "" && k.product == "" }

// FormattedString returns the canonical product-level CPE 2.3 formatted string with
// logical ANY ("*") in all eight non-identity attributes.
func (k ApplicationKey) FormattedString() string {
	if k.IsZero() {
		return ""
	}
	return "cpe:2.3:a:" + escapeLiteralFS(k.vendor) + ":" + escapeLiteralFS(k.product) + ":*:*:*:*:*:*:*:*"
}

// ProductKey derives a comparable product key when part is literal "a", "o" or "h"
// and both vendor and product are concrete literals (no wildcards, ANY, or NA).
func (n Name) ProductKey() (ProductKey, bool) {
	p, ok := n.part.Literal()
	if !ok || (p != "a" && p != "o" && p != "h") {
		return ProductKey{}, false
	}
	v, ok := n.vendor.Literal()
	if !ok || v == "" {
		return ProductKey{}, false
	}
	prod, ok := n.product.Literal()
	if !ok || prod == "" {
		return ProductKey{}, false
	}
	return ProductKey{part: p, vendor: v, product: prod}, true
}

// ProductKey is a comparable, decoded, lowercase (part, vendor, product) identity;
// part is "a", "o" or "h".
type ProductKey struct {
	part    string
	vendor  string
	product string
}

// NewProductKey validates part (exactly "a", "o" or "h"; it is not case-folded) and
// normalizes vendor and product as NewApplicationKey does.
func NewProductKey(part, vendor, product string) (ProductKey, error) {
	if part != "a" && part != "o" && part != "h" {
		return ProductKey{}, &Error{Kind: ErrInvalidValue, Field: "part", Msg: "part must be a, o, or h"}
	}
	v, err := normalizeLiteral("vendor", vendor)
	if err != nil {
		return ProductKey{}, err
	}
	p, err := normalizeLiteral("product", product)
	if err != nil {
		return ProductKey{}, err
	}
	return ProductKey{part: part, vendor: v, product: p}, nil
}

// ParseProductKey parses a product-level CPE 2.3 formatted string like ParseProductClaim,
// except that part may be "a", "o" or "h".
func ParseProductKey(s string) (ProductKey, error) {
	if !strings.HasPrefix(s, "cpe:2.3:") {
		return ProductKey{}, &Error{Kind: ErrSyntax, Msg: "product key must be a cpe:2.3: formatted string"}
	}
	n, err := parseFormattedString(s)
	if err != nil {
		return ProductKey{}, err
	}
	k, ok := n.ProductKey()
	if !ok {
		return ProductKey{}, &Error{Kind: ErrInvalidValue, Msg: "product key must have part a, o or h and concrete literal vendor and product"}
	}
	if err := requireAnyNonIdentity(n); err != nil {
		return ProductKey{}, err
	}
	return k, nil
}

// Part returns the part: "a", "o" or "h".
func (k ProductKey) Part() string { return k.part }

// Vendor returns the decoded lowercase literal vendor string.
func (k ProductKey) Vendor() string { return k.vendor }

// Product returns the decoded lowercase literal product string.
func (k ProductKey) Product() string { return k.product }

// IsZero reports whether k is the empty zero value.
func (k ProductKey) IsZero() bool { return k == ProductKey{} }

// FormattedString returns the canonical product-level CPE 2.3 formatted string with
// logical ANY ("*") in all eight non-identity attributes, or "" for the zero value.
func (k ProductKey) FormattedString() string {
	if k.IsZero() {
		return ""
	}
	return "cpe:2.3:" + k.part + ":" + escapeLiteralFS(k.vendor) + ":" + escapeLiteralFS(k.product) + ":*:*:*:*:*:*:*:*"
}

// ApplicationKey converts k to an ApplicationKey; ok is true only when part is "a".
func (k ProductKey) ApplicationKey() (ApplicationKey, bool) {
	if k.part != "a" {
		return ApplicationKey{}, false
	}
	return ApplicationKey{vendor: k.vendor, product: k.product}, true
}

// ProductKey converts k to a ProductKey with part "a"; the zero key gives the zero key.
func (k ApplicationKey) ProductKey() ProductKey {
	if k.IsZero() {
		return ProductKey{}
	}
	return ProductKey{part: "a", vendor: k.vendor, product: k.product}
}

// requireAnyNonIdentity reports an error unless the eight attributes after vendor and
// product are all logical ANY ("*").
func requireAnyNonIdentity(n Name) error {
	for _, item := range []struct {
		name string
		attr Attr
	}{
		{"version", n.version},
		{"update", n.update},
		{"edition", n.edition},
		{"language", n.language},
		{"sw_edition", n.swEdition},
		{"target_sw", n.targetSW},
		{"target_hw", n.targetHW},
		{"other", n.other},
	} {
		if !item.attr.IsAny() {
			return &Error{Kind: ErrInvalidValue, Field: item.name, Msg: "product claim must leave non-identity attributes as ANY (*)"}
		}
	}
	return nil
}

type token struct {
	ch       byte
	wildcard bool
}

func normalizeLiteral(field, s string) (string, error) {
	if s == "" {
		return "", &Error{Kind: ErrInvalidValue, Field: field, Msg: "must not be empty"}
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7E {
			return "", &Error{Kind: ErrInvalidValue, Field: field, Msg: "contains disallowed character"}
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String(), nil
}

func validatePart(a Attr) error {
	switch a.kind {
	case KindAny, KindNA:
		return nil
	case KindValue:
		lit, ok := a.Literal()
		if !ok {
			return &Error{Kind: ErrWildcard, Field: "part", Msg: "part must not contain wildcards"}
		}
		switch lit {
		case "a", "o", "h":
			return nil
		default:
			return &Error{Kind: ErrInvalidValue, Field: "part", Msg: "part must be a, o, h, *, or -"}
		}
	default:
		return &Error{Kind: ErrInvalidValue, Field: "part", Msg: "invalid part"}
	}
}

// buildValueAttr validates NISTIR 7695 §5.3.2 wildcard placement rules on tokens and
// builds the canonical formatted-string Attr.
func buildValueAttr(field string, toks []token) (Attr, error) {
	if len(toks) == 0 {
		return AnyAttr(), nil
	}
	// A single unescaped '*' wildcard is logical ANY.
	if len(toks) == 1 && toks[0].wildcard && toks[0].ch == '*' {
		return AnyAttr(), nil
	}

	// Validate wildcard placement per NISTIR 7695 §5.3.2:
	// - '*' may appear only at index 0 and/or len-1, never adjacent to '*' or '?'.
	// - '?' may appear only as a contiguous prefix and/or contiguous suffix (never embedded
	//   between literal characters, and never adjacent to '*').
	n := len(toks)
	hasWild := false
	firstLit, lastLit := -1, -1
	for i, tk := range toks {
		if !tk.wildcard {
			if firstLit == -1 {
				firstLit = i
			}
			lastLit = i
			continue
		}
		hasWild = true
		if tk.ch == '*' {
			if i != 0 && i != n-1 {
				return Attr{}, &Error{Kind: ErrWildcard, Field: field, Msg: "multi-character wildcard * may appear only at the start or end"}
			}
		}
	}

	if hasWild {
		if firstLit == -1 {
			// All tokens are wildcards: either all '?' (valid) or contains '*' alongside another wildcard (invalid).
			for _, tk := range toks {
				if tk.ch == '*' {
					return Attr{}, &Error{Kind: ErrWildcard, Field: field, Msg: "wildcard * cannot be combined with other wildcards without literals"}
				}
			}
		} else {
			// No wildcard may appear strictly between firstLit and lastLit.
			for i := firstLit + 1; i < lastLit; i++ {
				if toks[i].wildcard {
					return Attr{}, &Error{Kind: ErrWildcard, Field: field, Msg: "wildcards may appear only at the start or end"}
				}
			}
			// Prefix wildcards (0..firstLit-1): either a single '*' or one or more '?'.
			if firstLit > 1 {
				for i := 0; i < firstLit; i++ {
					if toks[i].ch == '*' {
						return Attr{}, &Error{Kind: ErrWildcard, Field: field, Msg: "wildcard * cannot be combined with adjacent wildcards"}
					}
				}
			}
			// Suffix wildcards (lastLit+1..n-1): either a single '*' or one or more '?'.
			if n-1-lastLit > 1 {
				for i := lastLit + 1; i < n; i++ {
					if toks[i].ch == '*' {
						return Attr{}, &Error{Kind: ErrWildcard, Field: field, Msg: "wildcard * cannot be combined with adjacent wildcards"}
					}
				}
			}
		}
	}

	var b strings.Builder
	b.Grow(len(toks) + 4)
	for _, tk := range toks {
		if tk.wildcard {
			b.WriteByte(tk.ch)
			continue
		}
		c := tk.ch
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if len(toks) == 1 && c == '-' {
			// Single literal '-' must be escaped so it stays distinct from logical NA.
			b.WriteString(`\-`)
			continue
		}
		if needsFSEscape(c) {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	return Attr{kind: KindValue, fs: b.String(), hasWildcard: hasWild}, nil
}

func isAlnumOrUnderscore(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func needsFSEscape(c byte) bool {
	if isAlnumOrUnderscore(c) || c == '-' || c == '.' {
		return false
	}
	return true
}

func escapeLiteralFS(s string) string {
	if s == "-" {
		return `\-`
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if needsFSEscape(c) {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	return b.String()
}

func unescapeFS(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// ParsePrefix parses a full CPE (2.3 or URI) or a 3-component CPE 2.3 prefix
// ("cpe:2.3:<part>:<vendor>:<product>") and returns the concrete lowercase literal part
// (a, o or h), vendor and product. Escapes decode as in Parse. Anything else, such as a
// wildcard or logical ANY or NA vendor or product, is an error.
func ParsePrefix(s string) (part, vendor, product string, err error) {
	var n Name
	if rest, ok := strings.CutPrefix(s, "cpe:2.3:"); ok {
		fields, ferr := splitFSFields(rest)
		if ferr != nil {
			return "", "", "", ferr
		}
		if len(fields) == 3 {
			s += strings.Repeat(":*", 8)
		}
	}
	n, err = Parse(s)
	if err != nil {
		return "", "", "", err
	}
	p, ok := n.part.Literal()
	if !ok || p == "" {
		return "", "", "", &Error{Kind: ErrInvalidValue, Field: "part", Msg: "part must be a, o or h"}
	}
	if vendor, ok = n.vendor.Literal(); !ok || vendor == "" {
		return "", "", "", &Error{Kind: ErrInvalidValue, Field: "vendor", Msg: "vendor must be a concrete literal"}
	}
	if product, ok = n.product.Literal(); !ok || product == "" {
		return "", "", "", &Error{Kind: ErrInvalidValue, Field: "product", Msg: "product must be a concrete literal"}
	}
	return p, vendor, product, nil
}
