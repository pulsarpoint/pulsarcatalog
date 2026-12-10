package cpe_test

import (
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/cpe"
)

func TestAcceptanceFixtures(t *testing.T) {
	// 1. Equivalent URI and CPE 2.3 formatted string (OpenSSH).
	u1, err := cpe.Parse("cpe:/a:OpenBSD:OpenSSH:9.6")
	if err != nil {
		t.Fatalf("parse uri: %v", err)
	}
	f1, err := cpe.Parse("cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*")
	if err != nil {
		t.Fatalf("parse fs: %v", err)
	}
	if u1 != f1 {
		t.Fatalf("uri != fs:\n  uri=%s\n  fs =%s", u1.FormattedString(), f1.FormattedString())
	}
	if got, want := u1.FormattedString(), "cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	k1, ok := u1.ApplicationKey()
	if !ok || k1.Vendor() != "openbsd" || k1.Product() != "openssh" {
		t.Fatalf("app key: %+v ok=%v", k1, ok)
	}
	if got, want := k1.FormattedString(), "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"; got != want {
		t.Fatalf("key formatted = %q, want %q", got, want)
	}

	// 2. Escaped literal colon and literal asterisk across both bindings.
	u2, err := cpe.Parse("cpe:/a:acme%3Aworks:widget%2A:1.0")
	if err != nil {
		t.Fatalf("parse escaped uri: %v", err)
	}
	f2, err := cpe.Parse(`cpe:2.3:a:acme\:works:widget\*:1.0:*:*:*:*:*:*:*`)
	if err != nil {
		t.Fatalf("parse escaped fs: %v", err)
	}
	if u2 != f2 {
		t.Fatalf("escaped uri != fs:\n  uri=%s\n  fs =%s", u2.FormattedString(), f2.FormattedString())
	}
	if got, want := u2.FormattedString(), `cpe:2.3:a:acme\:works:widget\*:1.0:*:*:*:*:*:*:*`; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	k2, ok := u2.ApplicationKey()
	if !ok || k2.Vendor() != "acme:works" || k2.Product() != "widget*" {
		t.Fatalf("escaped key: %+v ok=%v", k2, ok)
	}
	if got, want := k2.FormattedString(), `cpe:2.3:a:acme\:works:widget\*:*:*:*:*:*:*:*:*`; got != want {
		t.Fatalf("escaped key formatted = %q, want %q", got, want)
	}

	// 3. Wildcard %02 in product -> formatted widget* with wildcard, NO ApplicationKey.
	u3, err := cpe.Parse("cpe:/a:acme:widget%02:1.0")
	if err != nil {
		t.Fatalf("parse wildcard uri: %v", err)
	}
	if got, want := u3.FormattedString(), "cpe:2.3:a:acme:widget*:1.0:*:*:*:*:*:*:*"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if u3.Product().IsLiteral() {
		t.Fatal("widget* should not be a literal")
	}
	if _, ok := u3.ApplicationKey(); ok {
		t.Fatal("wildcard product must not yield an ApplicationKey")
	}

	// 4. Packed URI edition attributes.
	u4, err := cpe.Parse("cpe:/a:acme:widget:1.0::~~pro~linux~x64~")
	if err != nil {
		t.Fatalf("parse packed edition: %v", err)
	}
	if got, want := u4.FormattedString(), "cpe:2.3:a:acme:widget:1.0:*:*:*:pro:linux:x64:*"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	// 5. NA version remains NA while ApplicationKey is valid.
	f5, err := cpe.Parse("cpe:2.3:a:acme:widget:-:*:*:*:*:*:*:*")
	if err != nil {
		t.Fatalf("parse na version: %v", err)
	}
	if !f5.Version().IsNA() {
		t.Fatalf("expected NA version, got %v", f5.Version())
	}
	if k5, ok := f5.ApplicationKey(); !ok || k5.Vendor() != "acme" || k5.Product() != "widget" {
		t.Fatalf("na version app key: %+v ok=%v", k5, ok)
	}

	// 6. OS, hardware, and empty URI normalize cleanly without ApplicationKey.
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"cpe:/o:linux:linux_kernel", "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"},
		{"cpe:/h:acme:router", "cpe:2.3:h:acme:router:*:*:*:*:*:*:*:*"},
		{"cpe:/", "cpe:2.3:*:*:*:*:*:*:*:*:*:*:*"},
	} {
		n, err := cpe.Parse(tc.in)
		if err != nil {
			t.Fatalf("%q: %v", tc.in, err)
		}
		if got := n.FormattedString(); got != tc.want {
			t.Errorf("%q -> %q, want %q", tc.in, got, tc.want)
		}
		if _, ok := n.ApplicationKey(); ok {
			t.Errorf("%q unexpectedly yielded ApplicationKey", tc.in)
		}
	}
}

func TestRealNmapEscapedCPEsAndRoundTrip(t *testing.T) {
	cases := []struct {
		in      string
		wantFS  string
		wantApp bool
		vendor  string
		product string
	}{
		{
			in:      "cpe:/a:gauffin_telecom:c%23_webserver",
			wantFS:  `cpe:2.3:a:gauffin_telecom:c\#_webserver:*:*:*:*:*:*:*:*`,
			wantApp: true, vendor: "gauffin_telecom", product: "c#_webserver",
		},
		{
			in:      "cpe:/a:ibm:tivoli_netcool%2fimpact",
			wantFS:  `cpe:2.3:a:ibm:tivoli_netcool\/impact:*:*:*:*:*:*:*:*`,
			wantApp: true, vendor: "ibm", product: "tivoli_netcool/impact",
		},
		{
			in:      "cpe:/a:nevigo:articy%3adraft",
			wantFS:  `cpe:2.3:a:nevigo:articy\:draft:*:*:*:*:*:*:*:*`,
			wantApp: true, vendor: "nevigo", product: "articy:draft",
		},
		{
			in:      "cpe:/a:nsclient:nsclient%2b%2b",
			wantFS:  `cpe:2.3:a:nsclient:nsclient\+\+:*:*:*:*:*:*:*:*`,
			wantApp: true, vendor: "nsclient", product: "nsclient++",
		},
		{
			in:      "cpe:/h:barracudanetworks:spam_%26_virus_firewall_600:-",
			wantFS:  `cpe:2.3:h:barracudanetworks:spam_\&_virus_firewall_600:-:*:*:*:*:*:*:*`,
			wantApp: false,
		},
		{
			in:      "cpe:/h:d-link:dp-301p%2d",
			wantFS:  `cpe:2.3:h:d-link:dp-301p-:*:*:*:*:*:*:*:*`,
			wantApp: false,
		},
		{
			in:      "cpe:/h:siemens:315-2pn%2Fdp",
			wantFS:  `cpe:2.3:h:siemens:315-2pn\/dp:*:*:*:*:*:*:*:*`,
			wantApp: false,
		},
		{
			// Single literal hyphen vs logical NA.
			in:      "cpe:/a:acme:%2d:1.0",
			wantFS:  `cpe:2.3:a:acme:\-:1.0:*:*:*:*:*:*:*`,
			wantApp: true, vendor: "acme", product: "-",
		},
		{
			// Escaped backslash before separator colon.
			in:      `cpe:2.3:a:acme\\:widget:1.0:*:*:*:*:*:*:*`,
			wantFS:  `cpe:2.3:a:acme\\:widget:1.0:*:*:*:*:*:*:*`,
			wantApp: true, vendor: `acme\`, product: "widget",
		},
		{
			// Wildcard ? prefix and suffix are valid patterns (not literals).
			in:      "cpe:/a:acme:%01%01foo%01:1.0",
			wantFS:  "cpe:2.3:a:acme:??foo?:1.0:*:*:*:*:*:*:*",
			wantApp: false,
		},
	}

	for _, tc := range cases {
		n, err := cpe.Parse(tc.in)
		if err != nil {
			t.Fatalf("%q: unexpected error: %v", tc.in, err)
		}
		if got := n.FormattedString(); got != tc.wantFS {
			t.Errorf("%q:\n  got  %s\n  want %s", tc.in, got, tc.wantFS)
		}
		// Round-trip idempotence: parsing the canonical formatted string produces the exact same Name.
		again, err := cpe.Parse(n.FormattedString())
		if err != nil || again != n {
			t.Errorf("%q round-trip failed: again=%+v err=%v", tc.in, again, err)
		}
		k, ok := n.ApplicationKey()
		if ok != tc.wantApp {
			t.Errorf("%q ApplicationKey ok=%v, want %v", tc.in, ok, tc.wantApp)
		}
		if tc.wantApp {
			if k.Vendor() != tc.vendor || k.Product() != tc.product {
				t.Errorf("%q key=(%q,%q), want (%q,%q)", tc.in, k.Vendor(), k.Product(), tc.vendor, tc.product)
			}
			claim, err := cpe.ParseProductClaim(k.FormattedString())
			if err != nil || claim != k {
				t.Errorf("%q ParseProductClaim(%q) = %+v %v", tc.in, k.FormattedString(), claim, err)
			}
		}
	}
}

func TestParseErrorsAndPrivacy(t *testing.T) {
	secret := "customer-internal-host.corp.example"
	cases := []struct {
		name string
		in   string
		kind cpe.ErrorKind
	}{
		{"wrong prefix", "vendor:product", cpe.ErrSyntax},
		{"truncated 2.3", "cpe:2.3:a:acme:widget:1.0", cpe.ErrSyntax},
		{"extra field 2.3", "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*:*", cpe.ErrSyntax},
		{"empty field 2.3", "cpe:2.3:a::widget:1.0:*:*:*:*:*:*:*", cpe.ErrSyntax},
		{"dangling escape", `cpe:2.3:a:acme:widget:*:*:*:*:*:*:*\`, cpe.ErrEscape},
		{"escaped alnum", `cpe:2.3:a:acme:\widget:*:*:*:*:*:*:*:*`, cpe.ErrEscape},
		{"escaped underscore", `cpe:2.3:a:acme:a\_b:*:*:*:*:*:*:*:*`, cpe.ErrEscape},
		{"unescaped slash in 2.3", "cpe:2.3:a:acme:foo/bar:*:*:*:*:*:*:*:*", cpe.ErrSyntax},
		{"too many uri fields", "cpe:/a:v:p:1:2:3:4:5", cpe.ErrSyntax},
		{"bad packed edition", "cpe:/a:v:p:1:2:~a~b", cpe.ErrSyntax},
		{"truncated percent", "cpe:/a:acme:foo%2", cpe.ErrEscape},
		{"malformed percent", "cpe:/a:acme:foo%ZZ", cpe.ErrEscape},
		{"null byte percent", "cpe:/a:acme:foo%00", cpe.ErrInvalidValue},
		{"space percent", "cpe:/a:acme:foo%20bar", cpe.ErrInvalidValue},
		{"embedded star 2.3", "cpe:2.3:a:acme:foo*bar:*:*:*:*:*:*:*:*", cpe.ErrWildcard},
		{"embedded question 2.3", "cpe:2.3:a:acme:foo?bar:*:*:*:*:*:*:*:*", cpe.ErrWildcard},
		{"double star", "cpe:2.3:a:acme:**foo:*:*:*:*:*:*:*:*", cpe.ErrWildcard},
		{"star next to question", "cpe:2.3:a:acme:*?foo:*:*:*:*:*:*:*:*", cpe.ErrWildcard},
		{"embedded star uri", "cpe:/a:acme:foo%02bar", cpe.ErrWildcard},
		{"invalid part", "cpe:/x:acme:widget", cpe.ErrInvalidValue},
		{"wildcard part", "cpe:2.3:a*:acme:widget:*:*:*:*:*:*:*:*", cpe.ErrWildcard},
		{"secret in bad input", "cpe:/a:" + secret + ":foo%ZZ", cpe.ErrEscape},
	}

	for _, tc := range cases {
		_, err := cpe.Parse(tc.in)
		if err == nil {
			t.Errorf("%s (%q): expected error, got nil", tc.name, tc.in)
			continue
		}
		gotKind, ok := cpe.KindOf(err)
		if !ok || gotKind != tc.kind {
			t.Errorf("%s (%q): kind=%q ok=%v, want %q (err=%v)", tc.name, tc.in, gotKind, ok, tc.kind, err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: error leaked scan input: %v", tc.name, err)
		}
	}
}

func TestNewApplicationKeyAndParseProductClaim(t *testing.T) {
	k, err := cpe.NewApplicationKey("OpenBSD", "OpenSSH")
	if err != nil {
		t.Fatal(err)
	}
	if k.Vendor() != "openbsd" || k.Product() != "openssh" {
		t.Fatalf("unexpected key: %+v", k)
	}
	if got, want := k.FormattedString(), "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// Literal punctuation in NewApplicationKey stays literal and escapes cleanly.
	k2, err := cpe.NewApplicationKey("acme:works", "widget*")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := k2.FormattedString(), `cpe:2.3:a:acme\:works:widget\*:*:*:*:*:*:*:*:*`; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if parsed, err := cpe.ParseProductClaim(k2.FormattedString()); err != nil || parsed != k2 {
		t.Fatalf("ParseProductClaim round-trip: %+v %v", parsed, err)
	}

	// Rejects non-product-level claims (version set, URI binding, OS part, empty literal, whitespace).
	for _, bad := range []string{
		"cpe:/a:openbsd:openssh",
		"cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*",
		"cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
		"cpe:2.3:a:acme:widget*:*:*:*:*:*:*:*:*",
	} {
		if _, err := cpe.ParseProductClaim(bad); err == nil {
			t.Errorf("ParseProductClaim(%q): expected error", bad)
		}
	}
	for _, pair := range [][2]string{{"", "openssh"}, {"openbsd", ""}, {"open bsd", "openssh"}, {"openbsd", "open\nssh"}} {
		if _, err := cpe.NewApplicationKey(pair[0], pair[1]); err == nil {
			t.Errorf("NewApplicationKey(%q, %q): expected error", pair[0], pair[1])
		}
	}
}

func FuzzParse(f *testing.F) {
	seeds := []string{
		"cpe:/a:OpenBSD:OpenSSH:9.6",
		"cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*",
		"cpe:/a:acme%3Aworks:widget%2A:1.0",
		`cpe:2.3:a:acme\:works:widget\*:1.0:*:*:*:*:*:*:*`,
		"cpe:/a:acme:widget%02:1.0",
		"cpe:/a:acme:widget:1.0::~~pro~linux~x64~",
		"cpe:2.3:a:acme:widget:-:*:*:*:*:*:*:*",
		"cpe:/o:linux:linux_kernel",
		"cpe:/",
		`cpe:2.3:a:acme\\:widget:1.0:*:*:*:*:*:*:*`,
		"cpe:/a:acme:%2d:1.0",
		"cpe:2.3:a:acme:foo*bar:*:*:*:*:*:*:*:*",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, err := cpe.Parse(s)
		if err != nil {
			if _, ok := cpe.KindOf(err); !ok {
				t.Fatalf("unclassified error for %q: %v", s, err)
			}
			return
		}
		fs := n.FormattedString()
		again, err := cpe.Parse(fs)
		if err != nil {
			t.Fatalf("FormattedString %q (from %q) failed to re-parse: %v", fs, s, err)
		}
		if again != n {
			t.Fatalf("round-trip mismatch for %q:\n  first = %s\n  again = %s", s, fs, again.FormattedString())
		}
		if k, ok := n.ApplicationKey(); ok {
			k2, err := cpe.ParseProductClaim(k.FormattedString())
			if err != nil || k2 != k {
				t.Fatalf("ApplicationKey round-trip failed for %q: %+v vs %+v (%v)", s, k, k2, err)
			}
			k3, err := cpe.NewApplicationKey(k.Vendor(), k.Product())
			if err != nil || k3 != k {
				t.Fatalf("NewApplicationKey round-trip failed for %q: %+v vs %+v (%v)", s, k, k3, err)
			}
		}
	})
}

func TestParsePrefix(t *testing.T) {
	ok := []struct{ in, part, vendor, product string }{
		{"cpe:2.3:a:f5:nginx", "a", "f5", "nginx"},
		{"cpe:2.3:o:AlmaLinux:AlmaLinux", "o", "almalinux", "almalinux"},
		{"cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*", "a", "openbsd", "openssh"},
		{"cpe:/a:F5:NGINX_Plus", "a", "f5", "nginx_plus"},
		{"cpe:/a:f5:nginx", "a", "f5", "nginx"},
		{`cpe:2.3:a:foo:c\+\+`, "a", "foo", "c++"},
		{"cpe:/a:foo:c%2b%2b", "a", "foo", "c++"},
		{"cpe:2.3:h:cisco:router", "h", "cisco", "router"},
	}
	for _, c := range ok {
		part, vendor, product, err := cpe.ParsePrefix(c.in)
		if err != nil || part != c.part || vendor != c.vendor || product != c.product {
			t.Errorf("%q: got (%q, %q, %q, %v)", c.in, part, vendor, product, err)
		}
	}
	for _, in := range []string{"", "cpe:broken", "cpe:2.3:a:f5", "cpe:2.3:a:f5:*", "cpe:2.3:a:*:nginx", "cpe:2.3:a:f5:ngi*",
		"cpe:2.3:*:f5:nginx", "cpe:2.3:x:f5:nginx", "cpe:2.3:a:f5:-", "cpe:/a:f5", "cpe:/a::nginx", "cpe:2.3:a:f5:nginx:1"} {
		if part, vendor, product, err := cpe.ParsePrefix(in); err == nil {
			t.Errorf("%q must be refused, got (%q, %q, %q)", in, part, vendor, product)
		}
	}
}
