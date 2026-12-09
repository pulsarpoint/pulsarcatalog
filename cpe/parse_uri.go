package cpe

import "strings"

// parseURI unbinds a CPE 2.2 / 2.3 URI binding ("cpe:/...") per NISTIR 7695 §6.1.3.
func parseURI(s string) (Name, error) {
	rest := s[len("cpe:/"):]
	// "cpe:/" alone has zero components and unbinds to all ANY.
	var parts []string
	if rest != "" {
		parts = strings.Split(rest, ":")
	}
	if len(parts) > 7 {
		return Name{}, &Error{Kind: ErrSyntax, Msg: "cpe URI must have at most 7 components"}
	}

	var attrs [11]Attr
	for i := range attrs {
		attrs[i] = AnyAttr()
	}

	for i, raw := range parts {
		if i == 5 && strings.HasPrefix(raw, "~") {
			// Packed extended attributes: ~edition~sw_edition~target_sw~target_hw~other
			packed := strings.Split(raw[1:], "~")
			if len(packed) != 5 {
				return Name{}, &Error{Kind: ErrSyntax, Field: "edition", Msg: "packed URI edition must contain exactly 5 tilde-delimited fields"}
			}
			targets := [5]int{5, 7, 8, 9, 10}
			for j, sub := range packed {
				a, err := unbindURIComponent(attrNames[targets[j]], sub)
				if err != nil {
					return Name{}, err
				}
				attrs[targets[j]] = a
			}
			continue
		}
		a, err := unbindURIComponent(attrNames[i], raw)
		if err != nil {
			return Name{}, err
		}
		attrs[i] = a
	}

	if err := validatePart(attrs[0]); err != nil {
		return Name{}, err
	}
	return Name{
		part:      attrs[0],
		vendor:    attrs[1],
		product:   attrs[2],
		version:   attrs[3],
		update:    attrs[4],
		edition:   attrs[5],
		language:  attrs[6],
		swEdition: attrs[7],
		targetSW:  attrs[8],
		targetHW:  attrs[9],
		other:     attrs[10],
	}, nil
}

// unbindURIComponent decodes one CPE URI component per NISTIR 7695 §6.1.3.3.
func unbindURIComponent(field, raw string) (Attr, error) {
	if raw == "" {
		return AnyAttr(), nil
	}
	if raw == "-" {
		return NAAttr(), nil
	}

	toks := make([]token, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '%' {
			if i+2 >= len(raw) {
				return Attr{}, &Error{Kind: ErrEscape, Field: field, Msg: "truncated percent-escape"}
			}
			hi, ok1 := hexVal(raw[i+1])
			lo, ok2 := hexVal(raw[i+2])
			if !ok1 || !ok2 {
				return Attr{}, &Error{Kind: ErrEscape, Field: field, Msg: "malformed percent-escape"}
			}
			i += 2
			b := (hi << 4) | lo
			switch {
			case b == 0x01:
				toks = append(toks, token{ch: '?', wildcard: true})
			case b == 0x02:
				toks = append(toks, token{ch: '*', wildcard: true})
			case b >= 0x21 && b <= 0x7E:
				toks = append(toks, token{ch: b})
			default:
				return Attr{}, &Error{Kind: ErrInvalidValue, Field: field, Msg: "percent-encoded disallowed byte"}
			}
			continue
		}
		if isAlnumOrUnderscore(c) || c == '-' || c == '.' {
			toks = append(toks, token{ch: c})
			continue
		}
		return Attr{}, &Error{Kind: ErrInvalidValue, Field: field, Msg: "unescaped disallowed character in URI component"}
	}
	return buildValueAttr(field, toks)
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}
