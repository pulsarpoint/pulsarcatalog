package store_test

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// searchVendors are the vendors' rows of the suggestions' tests: key, name, CVEs.
var searchVendors = [][3]any{
	{"microsoft", "Microsoft", 20499}, {"microfocus", "Micro Focus", 304}, {"apple", "Apple", 9558},
	{"hongmaple", "hongmaple", 3}, {"cisco", "Cisco", 7072}, {"cisa", "CISA", 44}, {"redhat", "Red Hat", 8760},
	{"apache", "Apache", 3623}, {"apachesoftwarefoundation", "Apache Software Foundation", 3288},
	{"fortinet", "Fortinet", 1288}, {"fortra", "Fortra", 68}, {"mullertest", "Müller Test", 2},
}

// searchNames are the names' rows: vendor key, product key, search, CVEs.
var searchNames = [][4]any{
	{"redhat", "openshift", "red hat openshift", 875}, {"openbsd", "openssh", "openbsd openssh", 152},
	{"opensuse", "leap", "opensuse leap", 1898},
	{"microsoft", "windows server 2019", "microsoft windows server 2019", 7784},
	{"microsoft", "windows server 2016", "microsoft windows server 2016", 7554},
	{"microsoft", "exchange server", "microsoft exchange server", 263}, {"oracle", "exchange", "oracle exchange", 1},
	{"fortinet", "fortios", "fortinet fortios", 295}, {"fortinet", "fortimanager", "fortinet fortimanager", 169},
	{"google", "chrome", "google chrome", 8447}, {"", "100% widget", "100% widget", 4},
	{"acme", "a b", "acme a b", 1}, {"acme", "axb", "acme axb", 1},
	{"acme", `back\slash`, `acme back\slash`, 1}, {"acme", "backxslash", "acme backxslash", 1},
}

// searchFixture writes the two fixtures straight into sec_vendors and sec_names, and a build's
// row (no build ran).
func searchFixture(t *testing.T) (*store.Store, secRows) {
	t.Helper()
	st, r := builtStoreDB(t)
	for _, v := range searchVendors {
		r.vendor(v[0].(string), v[1].(string), v[2].(int))
	}
	for _, n := range searchNames {
		r.exec(`INSERT INTO sec_names (vendor_key, product_key, vendor, product, search, cves, has_cpe, has_publisher)
			VALUES ($1, $2, $1, $2, $3, $4, TRUE, FALSE)`, n[0], n[1], n[2], n[3])
	}
	return st, r
}

// builtStoreDB is a store whose names count as built (a row in sec_names_build), with no names.
func builtStoreDB(t *testing.T) (*store.Store, secRows) {
	t.Helper()
	st, d := newStoreDB(t)
	r := secRows{t, d}
	r.exec(`INSERT INTO sec_names_build (cvelist_version, nvd_version, built_at, rule) VALUES ('a', 'b', now(), 1)`)
	return st, r
}

func (r secRows) vendor(key, name string, cves int) {
	r.t.Helper()
	r.exec(`INSERT INTO sec_vendors (vendor_key, vendor, cves) VALUES ($1, $2, $3)`, key, name, cves)
}

func search(t *testing.T, st *store.Store, text string) ([]store.VendorHit, []store.NameHit) {
	t.Helper()
	got, err := st.SearchSecNames(t.Context(), text)
	if err != nil {
		t.Fatalf("%q: %v", text, err)
	}
	if !got.Built {
		t.Fatalf("%q: not built", text)
	}
	if got.Vendors == nil || got.Products == nil {
		t.Fatalf("%q: nil slice (vendors %v, products %v)", text, got.Vendors == nil, got.Products == nil)
	}
	return got.Vendors, got.Products
}

// Before the first build (no row in sec_names_build) the answer says so and holds no
// suggestion, though the tables hold rows: whether the names are built and what they hold are
// read in one transaction.
func TestSuggestionsBeforeABuild(t *testing.T) {
	st, d := newStoreDB(t)
	r := secRows{t, d}
	r.vendor("fortinet", "Fortinet", 1288)
	r.exec(`INSERT INTO sec_names (vendor_key, product_key, vendor, product, search, cves, has_cpe, has_publisher)
		VALUES ('fortinet', 'fortios', 'Fortinet', 'FortiOS', 'fortinet fortios', 295, TRUE, TRUE)`)
	for _, typed := range []string{"fortin", "fo", "", "\x00"} {
		got, err := st.SearchSecNames(t.Context(), typed)
		if err != nil {
			t.Fatalf("%q: %v", typed, err)
		}
		if want := (store.NameSuggestions{Vendors: []store.VendorHit{}, Products: []store.NameHit{}}); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %+v, want %+v", typed, got, want)
		}
	}
	r.exec(`INSERT INTO sec_names_build (cvelist_version, nvd_version, built_at, rule) VALUES ('a', 'b', now(), 1)`)
	got, err := st.SearchSecNames(t.Context(), "fortin")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Built || len(got.Vendors) != 1 || len(got.Products) != 1 {
		t.Errorf("built: %+v", got)
	}
	got, err = st.SearchSecNames(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	if want := (store.NameSuggestions{Built: true, Vendors: []store.VendorHit{}, Products: []store.NameHit{}}); !reflect.DeepEqual(got, want) {
		t.Errorf("built, no text: %+v, want %+v", got, want)
	}
}

func vendorKeys(hits []store.VendorHit) []string {
	out := []string{}
	for _, h := range hits {
		out = append(out, h.Key)
	}
	return out
}

func nameKeys(hits []store.NameHit) []string {
	out := []string{}
	for _, h := range hits {
		out = append(out, h.VendorKey+"|"+h.ProductKey)
	}
	return out
}

func TestVendorSuggestions(t *testing.T) {
	st, _ := searchFixture(t)
	for typed, want := range map[string]string{
		"microsft": "microsoft", "aple": "apple", "cisko": "cisco", "red hat": "redhat", "RedHat": "redhat",
		"fortin": "fortinet", "Muller": "mullertest", "Müller": "mullertest", "apache": "apache",
	} {
		v, _ := search(t, st, typed)
		if len(v) == 0 || v[0].Key != want {
			t.Errorf("%q: %q, want %q first", typed, vendorKeys(v), want)
		}
	}
	v, _ := search(t, st, "apache")
	if len(v) < 2 || v[1].Key != "apachesoftwarefoundation" {
		t.Errorf("apache: %q, want apachesoftwarefoundation second", vendorKeys(v))
	}
	if want := (store.VendorHit{Key: "apache", Name: "Apache", CVEs: 3623}); len(v) == 0 || v[0] != want {
		t.Errorf("apache: %+v, want %+v first", v, want)
	}
}

func TestProductSuggestions(t *testing.T) {
	st, _ := searchFixture(t)
	for typed, want := range map[string]string{
		"openshh": "openbsd|openssh", "windws server": "microsoft|windows server 2019", "exchange": "microsoft|exchange server",
		"exchnage server": "microsoft|exchange server", "fortinet fortios": "fortinet|fortios", "fortin": "fortinet|fortios",
		"chrome": "google|chrome",
	} {
		_, n := search(t, st, typed)
		if len(n) == 0 || n[0].VendorKey+"|"+n[0].ProductKey != want {
			t.Errorf("%q: %q, want %q first", typed, nameKeys(n), want)
		}
	}
	_, n := search(t, st, "chrome")
	if want := (store.NameHit{VendorKey: "google", Vendor: "google", ProductKey: "chrome", Product: "chrome", CVEs: 8447}); len(n) == 0 || n[0] != want {
		t.Errorf("chrome: %+v, want %+v first", n, want)
	}
}

func TestShortTexts(t *testing.T) {
	st, r := searchFixture(t)
	r.vendor("华为技术", "华为技术", 5)
	r.vendor("华为", "华为", 1)
	r.vendor("php", "php", 815)
	r.vendor("hp", "HP Inc.", 100)
	// two characters, six bytes: the short statements, which count characters. The products tell
	// the statements apart: the short one orders by CVEs (x华为 first), the long one by edit
	// distance (华为y begins with the typed word: first).
	for _, product := range [][2]any{{"x华为", 10}, {"华为y", 1}} {
		r.exec(`INSERT INTO sec_names (vendor_key, product_key, vendor, product, search, cves, has_cpe, has_publisher)
			VALUES ('acme', $1, 'Acme', $1, 'acme ' || $1, $2, TRUE, FALSE)`, product[0], product[1])
	}

	// the exact key first, then by CVEs, as for a longer text
	v, n := search(t, st, "华为")
	if got := vendorKeys(v); !reflect.DeepEqual(got, []string{"华为", "华为技术"}) {
		t.Errorf("华为: vendors %q, want 华为 then 华为技术", got)
	}
	if got := nameKeys(n); !reflect.DeepEqual(got, []string{"acme|x华为", "acme|华为y"}) {
		t.Errorf("华为: products %q, want x华为 then 华为y (by CVEs: the short statement)", got)
	}
	v, _ = search(t, st, "hp")
	if got := vendorKeys(v); !reflect.DeepEqual(got, []string{"hp", "php"}) {
		t.Errorf("hp: %q, want hp (100 CVEs) before php (815)", got)
	}

	v, n = search(t, st, "a")
	if got := vendorKeys(v); len(got) < 2 || got[0] != "apple" || got[1] != "redhat" {
		t.Errorf("a: vendors %q, want apple, redhat first", got)
	}
	for _, h := range v {
		if !strings.Contains(h.Key, "a") {
			t.Errorf("a: vendor %q has no a", h.Key)
		}
	}
	if got := nameKeys(n); len(got) == 0 || got[0] != "opensuse|leap" {
		t.Errorf("a: products %q, want opensuse|leap first", got)
	}

	_, n = search(t, st, "op")
	got := nameKeys(n)
	leap, openshift := -1, -1
	for i, k := range got {
		switch k {
		case "opensuse|leap":
			leap = i
		case "redhat|openshift":
			openshift = i
		}
	}
	if leap < 0 || openshift < 0 || leap > openshift {
		t.Errorf("op: %q, want opensuse|leap before redhat|openshift", got)
	}
}

func TestAnEmptyKeyFindsNothing(t *testing.T) {
	st, _ := searchFixture(t)
	for _, typed := range []string{"", "  ", "n/a", "-", "*"} {
		v, n := search(t, st, typed)
		if len(v) != 0 || len(n) != 0 {
			t.Errorf("%q: vendors %q, products %q", typed, vendorKeys(v), nameKeys(n))
		}
	}
}

func TestSearchTakesAnyText(t *testing.T) {
	st, _ := searchFixture(t)
	v, n := search(t, st, "%")
	if got := nameKeys(n); len(v) != 0 || !reflect.DeepEqual(got, []string{"|100% widget"}) {
		t.Errorf("%%: vendors %q, products %q", vendorKeys(v), got)
	}
	_, n = search(t, st, "a_b")
	got := nameKeys(n)
	if !reflect.DeepEqual(got, []string{"acme|a b"}) {
		t.Errorf("a_b: products %q, want only acme|a b", got)
	}
	// a backslash is a plain character: only the name that holds one
	_, n = search(t, st, `k\s`)
	if got := nameKeys(n); !reflect.DeepEqual(got, []string{`acme|back\slash`}) {
		t.Errorf(`k\s: products %q, want only acme|back\slash`, got)
	}
	words := strings.TrimSpace(strings.Repeat("abcdefg ", 38))[:300]
	for _, typed := range []string{`\`, `'`, "100%", strings.Repeat("x", 300), words, strings.Repeat("𠀀", 100)} {
		search(t, st, typed)
	}
}

// A NUL character, which Postgres refuses in a text, finds nothing and is no error.
func TestANULFindsNothing(t *testing.T) {
	st, _ := searchFixture(t)
	for _, typed := range []string{"\x00", "fort\x00inet", "a\x00"} {
		v, n := search(t, st, typed)
		if len(v) != 0 || len(n) != 0 {
			t.Errorf("%q: vendors %q, products %q", typed, vendorKeys(v), nameKeys(n))
		}
	}
}

func TestSuggestionsAreTen(t *testing.T) {
	st, r := builtStoreDB(t)
	for i := range 15 {
		r.vendor(fmt.Sprintf("test%02d", i), fmt.Sprintf("Test %02d", i), i+1)
		r.exec(`INSERT INTO sec_names (vendor_key, product_key, vendor, product, search, cves, has_cpe, has_publisher)
			VALUES ('acme', $1, 'Acme', $1, 'acme ' || $1, $2, TRUE, FALSE)`, fmt.Sprintf("test %02d", i), i+1)
	}
	v, n := search(t, st, "test")
	if len(v) != 10 || len(n) != 10 {
		t.Errorf("%d vendors, %d products, want 10 and 10", len(v), len(n))
	}
}

// A typed word and a name's word longer than levenshtein's 255 characters reach the edit
// distance and give no error: left(..., 64) on both sides. The typed "acme <long>" matches the
// name by LIKE; "acme" is no prefix of <long> (the name's word is measured) and <long> no prefix
// of "acme" (the typed word is measured). The limit counts characters: 300 four-byte letters are
// 300 characters, 1,200 bytes.
func TestLongWordsReachTheEditDistance(t *testing.T) {
	st, r := builtStoreDB(t)
	for name, long := range map[string]string{"one byte": strings.Repeat("x", 300), "four bytes": strings.Repeat("𠀀", 300)} {
		t.Run(name, func(t *testing.T) {
			r.exec(`DELETE FROM sec_names`)
			r.exec(`INSERT INTO sec_names (vendor_key, product_key, vendor, product, search, cves, has_cpe, has_publisher)
				VALUES ('acme', $1, 'Acme', $1, 'acme ' || $1, 1, TRUE, FALSE)`, long)
			got, err := st.SearchSecNames(t.Context(), "acme "+long)
			if err != nil {
				t.Fatal(err)
			}
			if got := nameKeys(got.Products); !reflect.DeepEqual(got, []string{"acme|" + long}) {
				t.Errorf("%d names, want the acme row", len(got))
			}
		})
	}
}

// A typed word is compared once, however often it is typed: "zeta gamma gamma …" ranks as
// "zeta gamma" does. Counted once per copy, gamma's distance 2 to "zeta gamxx" would push that
// name below "zetxxx gamma" (zeta's distance 3).
func TestARepeatedWordCountsOnce(t *testing.T) {
	st, r := builtStoreDB(t)
	for _, search := range []string{"zeta gamxx", "zetxxx gamma"} {
		r.exec(`INSERT INTO sec_names (vendor_key, product_key, vendor, product, search, cves, has_cpe, has_publisher)
			VALUES ('acme', $1, 'Acme', $1, $1, 1, TRUE, FALSE)`, search)
	}
	_, once := search(t, st, "zeta gamma")
	if got := nameKeys(once); !reflect.DeepEqual(got, []string{"acme|zeta gamxx", "acme|zetxxx gamma"}) {
		t.Fatalf("zeta gamma: %q", got)
	}
	_, repeated := search(t, st, "zeta"+strings.Repeat(" gamma", 500))
	if got := nameKeys(repeated); !reflect.DeepEqual(got, nameKeys(once)) {
		t.Errorf("zeta and 500 times gamma: %q, want %q", got, nameKeys(once))
	}
}

// The ranking and the similarity test take the first SecNamesRankWords distinct words of the
// text: a text with more words is no error and finds what the text of those words finds. The
// name holds the first SecNamesRankWords words; 400 more typed words would otherwise make it
// too little like the text, and the text is contained in no name.
func TestTheWordsPastTheBoundAreLeftOut(t *testing.T) {
	st, r := builtStoreDB(t)
	words := make([]string, store.SecNamesRankWords+400)
	for i := range words {
		words[i] = fmt.Sprintf("w%c%c%c", 'a'+i/676, 'a'+i/26%26, 'a'+i%26)
	}
	bound := strings.Join(words[:store.SecNamesRankWords], " ")
	r.exec(`INSERT INTO sec_names (vendor_key, product_key, vendor, product, search, cves, has_cpe, has_publisher)
		VALUES ('acme', $1, 'Acme', $1, $1, 1, TRUE, FALSE)`, bound)
	_, want := search(t, st, bound)
	if len(want) != 1 {
		t.Fatalf("the bound's words: %q", nameKeys(want))
	}
	_, got := search(t, st, strings.Join(words, " "))
	if !reflect.DeepEqual(nameKeys(got), nameKeys(want)) {
		t.Errorf("%d words: %q, want %q", len(words), nameKeys(got), nameKeys(want))
	}
}

// A vendor or a name that both tests find (it contains the text and is like it) comes once.
func TestAMatchOfBothTestsComesOnce(t *testing.T) {
	st, _ := searchFixture(t)
	v, _ := search(t, st, "fortinet")
	if got := vendorKeys(v); !reflect.DeepEqual(got, []string{"fortinet", "fortra"}) {
		t.Errorf("fortinet: vendors %q, want fortinet (contained and like) once, then fortra (like)", got)
	}
	_, n := search(t, st, "fortinet fortios")
	if got := nameKeys(n); !reflect.DeepEqual(got, []string{"fortinet|fortios", "fortinet|fortimanager"}) {
		t.Errorf("fortinet fortios: products %q", got)
	}
}
