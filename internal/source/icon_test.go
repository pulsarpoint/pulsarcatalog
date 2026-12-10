package source_test

import (
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

var png = []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR")

// An icon is SVG or PNG by its file name; a file whose start is not that type is refused with
// a reason that names no byte of it.
func TestAnIconIsSVGOrPNGByItsNameAndItsStart(t *testing.T) {
	for _, c := range []struct {
		name, data, want string
		ok               bool
	}{
		{"Nginx.svg", `<svg xmlns="http://www.w3.org/2000/svg"/>`, "image/svg+xml", true},
		{"a.SVG", "\ufeff \n<?xml version=\"1.0\"?><svg/>", "image/svg+xml", true},
		{"b.svg", "<!-- made by hand --><svg/>", "image/svg+xml", true},
		{"c.svg", `<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "x"><svg/>`, "image/svg+xml", true},
		{"d.png", string(png), "image/png", true},
		{"e.PNG", string(png), "image/png", true},
		{"f.svg", string(png), "", false},
		{"g.png", "<svg/>", "", false},
		{"h.svg", "", "", false},
		{"i.svg", "GIF89a", "", false},
		{"j.jpg", "\xff\xd8\xff", "", false},
		{"k.svg", "<!doctype html><html><svg/></html>", "", false},
		{"l.svg", "<!DOCTYPE html>", "", false},
		{"m.svg", "<html><svg/></html>", "", false},
		{"n.svg", "<!doctype svg><svg/>", "image/svg+xml", true},
		{"o.svg", "<svgx/>", "", false},
		{"svg", "<svg/>", "", false},
	} {
		ct, problem := source.IconType(c.name, []byte(c.data))
		if (problem == "") != c.ok || ct != c.want {
			t.Errorf("%s: %q %q", c.name, ct, problem)
		}
	}
}

// A name an icon may have is one plain file name.
func TestAnIconNameIsOneFileName(t *testing.T) {
	for name, ok := range map[string]bool{"Nginx.svg": true, "Adobe Experience Manager.svg": true, "a b+c (1).png": true,
		"": false, ".": false, "..": false, "a/b.svg": false, `a\b.svg`: false, "../x.svg": false, "x\x00.svg": false, "x\n.svg": false,
		"\xff.svg": false} {
		if got := source.IconNameOK(name); got != ok {
			t.Errorf("%q: %v", name, got)
		}
	}
}
