package cpe_test

import (
	"errors"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/cpe"
)

func TestParseProductKeyRoundTrip(t *testing.T) {
	for _, tc := range []struct{ in, part, vendor, product string }{
		{"cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*", "o", "canonical", "ubuntu_linux"},
		{"cpe:2.3:h:hp:integrated_lights-out:*:*:*:*:*:*:*:*", "h", "hp", "integrated_lights-out"},
		{"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "a", "f5", "nginx"},
	} {
		k, err := cpe.ParseProductKey(tc.in)
		if err != nil {
			t.Fatalf("%q: %v", tc.in, err)
		}
		if k.Part() != tc.part || k.Vendor() != tc.vendor || k.Product() != tc.product {
			t.Errorf("%q: got %q %q %q", tc.in, k.Part(), k.Vendor(), k.Product())
		}
		if k.FormattedString() != tc.in {
			t.Errorf("%q: FormattedString = %q", tc.in, k.FormattedString())
		}
	}
}

func TestParseProductKeyRefusals(t *testing.T) {
	for _, tc := range []struct {
		in    string
		kind  cpe.ErrorKind
		field string
	}{
		{"cpe:/o:canonical:ubuntu_linux", cpe.ErrSyntax, ""},
		{"cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:*:*:*:*", cpe.ErrInvalidValue, "version"},
		{"cpe:2.3:o:*:ubuntu_linux:*:*:*:*:*:*:*:*", cpe.ErrInvalidValue, ""},
		{"cpe:2.3:*:canonical:ubuntu_linux:*:*:*:*:*:*:*:*", cpe.ErrInvalidValue, ""},
	} {
		_, err := cpe.ParseProductKey(tc.in)
		var ce *cpe.Error
		if !errors.As(err, &ce) {
			t.Errorf("%q: err = %v, want *cpe.Error", tc.in, err)
			continue
		}
		if ce.Kind != tc.kind || ce.Field != tc.field {
			t.Errorf("%q: kind %q field %q, want %q %q", tc.in, ce.Kind, ce.Field, tc.kind, tc.field)
		}
	}
}

func TestNewProductKey(t *testing.T) {
	if _, err := cpe.NewProductKey("x", "v", "p"); err == nil {
		t.Error("part x accepted")
	}
	if _, err := cpe.NewProductKey("O", "v", "p"); err == nil {
		t.Error("part O accepted")
	}
	k, err := cpe.NewProductKey("o", "Canonical", "Ubuntu_Linux")
	if err != nil || k.Vendor() != "canonical" || k.Product() != "ubuntu_linux" {
		t.Errorf("got %+v %v", k, err)
	}
	a, _ := cpe.NewProductKey("a", "v", "p")
	o, _ := cpe.NewProductKey("o", "v", "p")
	if a == o {
		t.Error("a and o keys equal")
	}
	m := map[cpe.ProductKey]int{a: 1, o: 2}
	if len(m) != 2 || m[a] != 1 || m[o] != 2 {
		t.Errorf("map = %v", m)
	}
	if !(cpe.ProductKey{}).IsZero() || (cpe.ProductKey{}).FormattedString() != "" {
		t.Error("zero key misbehaves")
	}
}

func TestProductKeyApplicationKeyConversion(t *testing.T) {
	ak, err := cpe.NewApplicationKey("F5", "Nginx")
	if err != nil {
		t.Fatal(err)
	}
	pk := ak.ProductKey()
	if pk.Part() != "a" || pk.Vendor() != "f5" || pk.Product() != "nginx" {
		t.Errorf("pk = %+v", pk)
	}
	back, ok := pk.ApplicationKey()
	if !ok || back != ak {
		t.Errorf("back = %+v %v", back, ok)
	}
	if !(cpe.ApplicationKey{}).ProductKey().IsZero() {
		t.Error("zero ApplicationKey must give zero ProductKey")
	}
	o, _ := cpe.NewProductKey("o", "v", "p")
	if _, ok := o.ApplicationKey(); ok {
		t.Error("o key converted to ApplicationKey")
	}
	n, err := cpe.Parse("cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:*:*:*:*")
	if err != nil {
		t.Fatal(err)
	}
	if k, ok := n.ProductKey(); !ok || k.Part() != "o" {
		t.Errorf("Name.ProductKey = %+v %v", k, ok)
	}
	if _, err := cpe.ParseProductClaim("cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*"); err == nil {
		t.Error("ParseProductClaim accepted part o")
	}
}
