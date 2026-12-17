package eol

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

func serve(t *testing.T, body []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) }))
	t.Cleanup(srv.Close)
	return srv
}

func TestFetchReadsTheProducts(t *testing.T) {
	body, err := os.ReadFile("../testdata/eol.json")
	if err != nil {
		t.Fatal(err)
	}
	srv := serve(t, body)
	version, products, refused, skipped, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	if version != hex.EncodeToString(sum[:]) || len(products) != 2 || refused != 1 || skipped != 0 {
		t.Fatalf("version %q, %d products, refused %d", version, len(products), refused)
	}
	n := products[0]
	if n.Name != "nginx" || n.Label != "nginx" || n.Category != "server-app" || n.Link != "https://endoflife.date/nginx" {
		t.Fatalf("nginx %+v", n)
	}
	if want := []security.EOLCPE{{Part: "a", Vendor: "f5", Product: "nginx"}, {Part: "a", Vendor: "f5", Product: "nginx_plus"}}; !reflect.DeepEqual(n.CPEs, want) {
		t.Fatalf("nginx CPEs %+v", n.CPEs)
	}
	want := security.EOLRelease{Cycle: "1.31", Label: "1.31", ReleaseDate: "2026-05-13", IsMaintained: true, Latest: "1.31.11", LatestDate: "2026-12-09"}
	if len(n.Releases) != 2 || n.Releases[0] != want {
		t.Fatalf("release 0 %+v", n.Releases[0])
	}
	if r := n.Releases[1]; !r.IsEOL || r.EOLFrom != "2026-04-21" || r.Latest != "1.28.3" {
		t.Fatalf("release 1 %+v", r)
	}
	a := products[1]
	if !reflect.DeepEqual(a.CPEs, []security.EOLCPE{{Part: "o", Vendor: "almalinux", Product: "almalinux"}}) {
		t.Fatalf("almalinux CPEs %+v", a.CPEs)
	}
	if r := a.Releases[0]; r.Latest != "" || r.LatestDate != "" || r.EOLFrom != "2032-05-31" {
		t.Fatalf("almalinux release %+v", r)
	}
}

func TestAnAnswerWithoutProductsIsRefused(t *testing.T) {
	srv := serve(t, []byte(`{"result":[]}`))
	_, _, _, _, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "no products") {
		t.Fatalf("err %v", err)
	}
}

func TestAnAnswerThatIsNotJSONIsAnError(t *testing.T) {
	srv := serve(t, []byte(`<html>`))
	if _, _, _, _, err := Fetch(t.Context(), srv.Client(), srv.URL); err == nil {
		t.Fatal("want an error")
	}
}

func TestAnAnswerOverTheCapIsRefused(t *testing.T) {
	old := maxBytes
	maxBytes = 10
	t.Cleanup(func() { maxBytes = old })
	srv := serve(t, []byte(`{"result":[{"name":"x"}]}`))
	_, _, _, _, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "10 bytes") {
		t.Fatalf("err %v", err)
	}
}

func TestAStatusThatIsNotOKIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	t.Cleanup(srv.Close)
	_, _, _, _, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("err %v", err)
	}
}

func TestTheRequestNamesOnlyTheService(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.WriteHeader(404)
	}))
	t.Cleanup(srv.Close)
	_, _, _, _, _ = Fetch(t.Context(), srv.Client(), srv.URL)
	if got.Get("User-Agent") != "pulsarcatalog" {
		t.Fatalf("User-Agent %q", got.Get("User-Agent"))
	}
}

// A product with U+0000 in a text that is stored (its own or a release's) is left out and
// counted: the database would refuse the whole replace, on every run.
func TestAProductWithUPlus0000IsLeftOutAndCounted(t *testing.T) {
	good := `{"name":"good","label":"Good","releases":[{"name":"1"}]}`
	for name, bad := range map[string]string{
		"label":   `{"name":"bad","label":"B\u0000"}`,
		"link":    `{"name":"bad","links":{"html":"https://endoflife.date/\u0000"}}`,
		"release": `{"name":"bad","releases":[{"name":"1","label":"1\u0000"}]}`,
		"latest":  `{"name":"bad","releases":[{"name":"1","latest":{"name":"1.0\u0000"}}]}`,
	} {
		srv := serve(t, []byte(`{"result":[`+good+`,`+bad+`]}`))
		_, products, _, skipped, err := Fetch(t.Context(), srv.Client(), srv.URL)
		if err != nil || skipped != 1 || len(products) != 1 || products[0].Name != "good" {
			t.Errorf("%s: %d products, %d skipped, %v", name, len(products), skipped, err)
		}
	}
}

// A product with a release date that is present and not exactly YYYY-MM-DD is left out and
// counted, as one with U+0000 is: PostgreSQL's ::date would take `infinity` or `today`, or a
// five-digit year, and the set would carry a date that is not YYYY-MM-DD.
func TestAProductWithADateThatIsNotYYYYMMDDIsLeftOutAndCounted(t *testing.T) {
	good := `{"name":"good","releases":[{"name":"1","releaseDate":"2026-05-13","eolFrom":"2027-01-31","latest":{"name":"1.0","date":"2026-12-09"}},{"name":"2"}]}`
	for _, date := range []string{"infinity", "today", "20260-01-01", "2026-1-5", "2026-02-30"} {
		for field, bad := range map[string]string{
			"releaseDate": `{"name":"bad","releases":[{"name":"1","releaseDate":"` + date + `"}]}`,
			"eolFrom":     `{"name":"bad","releases":[{"name":"1","eolFrom":"` + date + `"}]}`,
			"eoasFrom":    `{"name":"bad","releases":[{"name":"1","eoasFrom":"` + date + `"}]}`,
			"latest.date": `{"name":"bad","releases":[{"name":"1","latest":{"name":"1.0","date":"` + date + `"}}]}`,
		} {
			srv := serve(t, []byte(`{"result":[`+good+`,`+bad+`]}`))
			_, products, _, skipped, err := Fetch(t.Context(), srv.Client(), srv.URL)
			if err != nil || skipped != 1 || len(products) != 1 || products[0].Name != "good" {
				t.Errorf("%s %q: %d products, %d skipped, %v", field, date, len(products), skipped, err)
			}
		}
	}
	// a valid date is kept as it is, and an absent one (null or not there) stays absent
	srv := serve(t, []byte(`{"result":[`+good+`,{"name":"nulls","releases":[{"name":"1","releaseDate":null,"eolFrom":null,"latest":{"name":"1.0","date":null}}]},{"name":"empty","releases":[{"name":"1","releaseDate":"","eolFrom":"","eoasFrom":"","latest":{"name":"1.0","date":""}}]}]}`))
	_, products, _, skipped, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err != nil || skipped != 0 || len(products) != 3 {
		t.Fatalf("%d products, %d skipped, %v", len(products), skipped, err)
	}
	if r := products[0].Releases[0]; r.ReleaseDate != "2026-05-13" || r.EOLFrom != "2027-01-31" || r.LatestDate != "2026-12-09" || r.EOASFrom != "" {
		t.Errorf("%+v", r)
	}
	// null and "" are both no date
	for _, p := range products[1:] {
		if r := p.Releases[0]; r.ReleaseDate != "" || r.EOLFrom != "" || r.EOASFrom != "" || r.LatestDate != "" {
			t.Errorf("%s: %+v", p.Name, r)
		}
	}
}
