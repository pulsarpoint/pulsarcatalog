package namekey

import "testing"

func TestVendorWords(t *testing.T) {
	cases := map[string]string{
		"Fortinet, Inc.":                 "fortinet",
		"Palo Alto Networks":             "palo alto networks",
		"TP-Link Technologies Co., Ltd.": "tp link technologies",
		"The Apache Software Foundation": "apache software foundation",
		"Müller GmbH":                    "muller",
		"SICK AG":                        "sick",
		"SA":                             "sa",
		"Company":                        "company",
		"The":                            "the",
		"Foo Pty. Ltd.":                  "foo",
		"S.A.":                           "sa",
		"The Inc":                        "inc",
		"Inc Inc":                        "inc",
		"The Co Ltd":                     "co",
		"Software AG":                    "software",
		"Йота":                           "иота",
		"Intel®":                         "intel",
		"trend_micro":                    "trend micro",
		"node.js":                        "nodejs",
		"华为":                             "华为",
		"ＦＵＬＬ　ＷＩＤＴＨ":                     "full width",
		"n/a":                            "",
		"N/A":                            "",
		"Unknown":                        "",
		"unspecified":                    "",
		"none":                           "",
		"Not Applicable":                 "",
		"-":                              "",
		"*":                              "",
		"":                               "",
		"  ":                             "",
	}
	for in, want := range cases {
		if got := VendorWords(in); got != want {
			t.Errorf("VendorWords(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestVendorKey(t *testing.T) {
	cases := map[string]string{
		"D-Link":                "dlink",
		"dlink":                 "dlink",
		"Red Hat":               "redhat",
		"redhat":                "redhat",
		"Fortinet, Inc.":        "fortinet",
		"Microsoft Corporation": "microsoft",
		"Software AG":           "software",
		// Known wrong merge, kept so that a rule change shows it.
		"Fox-IT": "foxit",
		"n/a":    "",
	}
	for in, want := range cases {
		if got := VendorKey(in); got != want {
			t.Errorf("VendorKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// Vendor gives VendorWords and VendorKey from one fold.
func TestVendor(t *testing.T) {
	for _, in := range []string{"D-Link", "Red Hat", "The Apache Software Foundation", "Fortinet, Inc.", "华为", "n/a", ""} {
		words, key := Vendor(in)
		if words != VendorWords(in) || key != VendorKey(in) {
			t.Errorf("Vendor(%q) = %q, %q, want %q, %q", in, words, key, VendorWords(in), VendorKey(in))
		}
	}
}

func TestProductKey(t *testing.T) {
	cases := map[string]string{
		"internet_explorer":   "internet explorer",
		"Internet  Explorer ": "internet explorer",
		"FortiOS-6K7K":        "fortios-6k7k",
		"Élan 100%":           "elan 100%",
		"linux_kernel":        "linux kernel",
		"n/a":                 "",
		"NA":                  "",
		"unknown":             "",
		"Unspecified":         "",
		"none":                "",
		"not applicable":      "",
		"-":                   "",
		"*":                   "",
		"":                    "",
	}
	for in, want := range cases {
		if got := ProductKey(in); got != want {
			t.Errorf("ProductKey(%q) = %q, want %q", in, got, want)
		}
	}
}
