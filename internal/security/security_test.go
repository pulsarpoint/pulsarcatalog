package security_test

import (
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

func TestReadCPEMatch(t *testing.T) {
	cases := []struct {
		name     string
		source   string
		criteria string
		bounds   [4]string
		want     security.CPEMatch
	}{
		{"ranges and wildcards", "nvd", `cpe:2.3:a:OpenBSD:OpenSSH:*:*:*:*:*:*:*:*`, [4]string{"8.5", "", "", "9.8"},
			security.CPEMatch{Source: "nvd", Part: "a", Vendor: "openbsd", Product: "openssh", StartIncluding: "8.5", EndExcluding: "9.8"}},
		{"escaped colon, update and rest", "nvd", `cpe:2.3:a:example:foo\:bar:1.2:p1:*:*:*:wordpress:*:*`, [4]string{},
			security.CPEMatch{Source: "nvd", Part: "a", Vendor: "example", Product: "foo:bar", Version: "1.2", Update: "p1", Rest: "*:*:*:wordpress:*:*"}},
		{"uri form, NA version", "cna", `cpe:/o:linux:linux_kernel:-`, [4]string{},
			security.CPEMatch{Source: "cna", Part: "o", Vendor: "linux", Product: "linux_kernel", Version: "-"}},
		{"literal hyphen is not NA", "nvd", `cpe:2.3:a:example:tool:\-:*:*:*:*:*:*:*`, [4]string{},
			security.CPEMatch{Source: "nvd", Part: "a", Vendor: "example", Product: "tool", Version: `\-`}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := security.ReadCPEMatch(c.source, c.criteria, c.bounds[0], c.bounds[1], c.bounds[2], c.bounds[3])
			if err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				t.Fatalf("got %+v, want %+v", got, c.want)
			}
		})
	}
	for _, bad := range []string{`cpe:2.3:a:*:openssh:*:*:*:*:*:*:*:*`, `cpe:2.3:a:openbsd:open*:*:*:*:*:*:*:*:*`, `cpe:2.3:x:a:b:*:*:*:*:*:*:*:*`, `not a cpe`} {
		if m, err := security.ReadCPEMatch("nvd", bad, "", "", "", ""); err == nil {
			t.Errorf("%q: want an error, got %+v", bad, m)
		}
	}
}
