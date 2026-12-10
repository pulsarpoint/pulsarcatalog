package source

import (
	"bytes"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The kinds of icon: a product's (a Wappalyzer technology's icon) and a vendor's (// vendor logo of the source custom).
const (
	IconProduct = "product"
	IconVendor  = "vendor"
)

// The two types an icon may have, by its file name's extension.
const (
	SVG = "image/svg+xml"
	PNG = "image/png"
)

// Icon is one icon file a source brings: Name is the file name the definitions use (the
// product's or the vendor's icon field), Data its bytes. There is no size limit on an icon.
type Icon struct {
	Kind, Name string
	Data       []byte
}

// pngMagic is the PNG signature every PNG file starts with.
var pngMagic = []byte("\x89PNG\r\n\x1a\n")

// IconType gives an icon's type by its name (.svg or .png, any case) and checks that the
// file's start is that type: a PNG starts with the PNG signature; an SVG, after an optional
// byte order mark and white space, with an XML declaration (<?xml), the svg element (<svg
// followed by white space, > or /), a document type of svg (<!DOCTYPE svg, any case) or // comment (<!--). problem says in a few fixed words why it is not an icon ("" when it is),
// never with a byte of the file.
func IconType(name string, data []byte) (contentType, problem string) {
	switch strings.ToLower(path.Ext(name)) {
	case ".png":
		if !bytes.HasPrefix(data, pngMagic) {
			return "", "the file does not start as a PNG file"
		}
		return PNG, ""
	case ".svg":
		if !svgStart(bytes.TrimLeftFunc(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}), unicode.IsSpace)) {
			return "", "the file does not start as an SVG file"
		}
		return SVG, ""
	}
	return "", "the name ends neither in .svg nor in .png"
}

// svgStart says whether b (the file after its byte order mark and white space) starts as an
// SVG file does.
func svgStart(b []byte) bool {
	hasFold := func(p string) bool { return len(b) >= len(p) && strings.EqualFold(string(b[:len(p)]), p) }
	switch {
	case bytes.HasPrefix(b, []byte("<?xml")), bytes.HasPrefix(b, []byte("<!--")):
		return true
	case bytes.HasPrefix(b, []byte("<svg")):
		return len(b) == 4 || b[4] == '>' || b[4] == '/' || unicode.IsSpace(rune(b[4]))
	case hasFold("<!doctype"):
		rest := bytes.TrimLeftFunc(b[len("<!doctype"):], unicode.IsSpace)
		return len(rest) < len(b)-len("<!doctype") && len(rest) >= 3 && strings.EqualFold(string(rest[:3]), "svg")
	}
	return false
}

// IconNameOK says whether name is one plain file name: not empty, not . or .., valid UTF-8,
// with no slash, backslash or control character.
func IconNameOK(name string) bool {
	return name != "" && name != "." && name != ".." && utf8.ValidString(name) &&
		!strings.ContainsFunc(name, func(r rune) bool { return r == '/' || r == '\\' || unicode.IsControl(r) })
}
