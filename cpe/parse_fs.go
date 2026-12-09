package cpe

var attrNames = [11]string{
	"part", "vendor", "product", "version", "update", "edition",
	"language", "sw_edition", "target_sw", "target_hw", "other",
}

// parseFormattedString unbinds a CPE 2.3 formatted string per NISTIR 7695 §6.2.3.
func parseFormattedString(s string) (Name, error) {
	rest := s[len("cpe:2.3:"):]
	fields, err := splitFSFields(rest)
	if err != nil {
		return Name{}, err
	}
	if len(fields) != 11 {
		return Name{}, &Error{Kind: ErrSyntax, Msg: "cpe:2.3 formatted string must have exactly 11 attributes"}
	}

	var attrs [11]Attr
	for i, raw := range fields {
		a, err := unbindFSComponent(attrNames[i], raw)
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

// splitFSFields splits s on unescaped ':' characters while verifying no dangling trailing '\'.
func splitFSFields(s string) ([]string, error) {
	fields := make([]string, 0, 11)
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if i+1 >= len(s) {
				return nil, &Error{Kind: ErrEscape, Msg: "dangling escape at end of formatted string"}
			}
			i++ // skip escaped byte
		case ':':
			fields = append(fields, s[start:i])
			start = i + 1
		}
	}
	fields = append(fields, s[start:])
	return fields, nil
}

// unbindFSComponent parses one CPE 2.3 formatted-string component.
func unbindFSComponent(field, raw string) (Attr, error) {
	if raw == "" {
		return Attr{}, &Error{Kind: ErrSyntax, Field: field, Msg: "empty attribute in cpe:2.3 formatted string"}
	}
	if raw == "*" {
		return AnyAttr(), nil
	}
	if raw == "-" {
		return NAAttr(), nil
	}

	toks := make([]token, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x21 || c > 0x7E {
			return Attr{}, &Error{Kind: ErrInvalidValue, Field: field, Msg: "contains disallowed character"}
		}
		switch c {
		case '\\':
			if i+1 >= len(raw) {
				return Attr{}, &Error{Kind: ErrEscape, Field: field, Msg: "dangling escape"}
			}
			i++
			next := raw[i]
			if next < 0x21 || next > 0x7E || isAlnumOrUnderscore(next) {
				return Attr{}, &Error{Kind: ErrEscape, Field: field, Msg: "invalid escape sequence"}
			}
			toks = append(toks, token{ch: next})
		case '*', '?':
			toks = append(toks, token{ch: c, wildcard: true})
		default:
			if !isAlnumOrUnderscore(c) && c != '-' && c != '.' {
				return Attr{}, &Error{Kind: ErrSyntax, Field: field, Msg: "unescaped punctuation in formatted string"}
			}
			toks = append(toks, token{ch: c})
		}
	}
	return buildValueAttr(field, toks)
}
