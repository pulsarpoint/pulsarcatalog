package metasploit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func serve(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func fixture(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile("../testdata/metasploit.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestFetchReadsTheModules(t *testing.T) {
	body := fixture(t)
	srv := serve(t, 200, body)
	version, rows, stats, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(body))
	if version != hex.EncodeToString(sum[:]) {
		t.Fatalf("version %q", version)
	}
	if stats.Entries != 4 || stats.WithoutCVE != 1 || stats.Skipped != 0 || len(rows) != 4 {
		t.Fatalf("stats %+v, %d rows", stats, len(rows))
	}
	// keys sort: auxiliary_ (two CVEs), exploit_aix, exploit_test
	byCVE := map[string]int{}
	for i, r := range rows {
		byCVE[r.CVE] = i
	}
	x := rows[byCVE["CVE-2013-4011"]]
	if x.SourceID != "exploit/aix/local/ibstat_path" || x.Level != 3 || x.Title != "ibstat $PATH Privilege Escalation" ||
		x.Published != "2013-09-24" ||
		x.URL != "https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/aix/local/ibstat_path.rb" {
		t.Fatalf("exploit row %+v", x)
	}
	var d map[string]any
	if err := json.Unmarshal(x.Details, &d); err != nil {
		t.Fatal(err)
	}
	if d["rank"] != float64(600) || d["fullname"] != "exploit/aix/local/ibstat_path" {
		t.Fatalf("details %v", d)
	}
	if !strings.Contains(string(x.Details), "$PATH <b>vulnerability") {
		t.Fatalf("details were HTML-escaped: %s", x.Details)
	}
	a, b := rows[byCVE["CVE-2007-4387"]], rows[byCVE["CVE-2009-1234"]]
	if a.SourceID != "auxiliary/admin/2wire/xslt_password_reset" || a.SourceID != b.SourceID || a.Level != 2 || b.Level != 2 {
		t.Fatalf("auxiliary rows %+v %+v", a, b)
	}
	if string(a.Details) != string(b.Details) {
		t.Fatal("the rows of one module must share Details")
	}
	n := 0
	for _, r := range rows {
		if r.SourceID == a.SourceID {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("a CVE named twice gave %d rows for the module", n)
	}
}

func TestAPathThatIsNotAModulePathGivesNoLink(t *testing.T) {
	srv := serve(t, 200, fixture(t))
	_, rows, _, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.CVE == "CVE-2020-0001" {
			if r.URL != "" || r.Published != "" {
				t.Fatalf("row %+v: want no URL and, for 2020-02-30, no Published", r)
			}
			return
		}
	}
	t.Fatal("the row of the odd path was dropped")
}

func TestAModuleWithoutAFullnameIsSkipped(t *testing.T) {
	srv := serve(t, 200, `{"a":{"name":"n","references":["CVE-2020-0001"]},"b":{"fullname":"exploit/b","name":"n","type":"exploit","references":["CVE-2020-0002"]},"c":"text"}`)
	_, rows, stats, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err != nil || len(rows) != 1 || rows[0].SourceID != "exploit/b" || stats.Skipped != 2 || stats.Entries != 3 {
		t.Fatalf("%d rows, %+v, %v", len(rows), stats, err)
	}
}

func TestAModuleWithANULIsSkipped(t *testing.T) {
	srv := serve(t, 200, `{"a":{"fullname":"exploit/a","name":"n","type":"exploit","description":"a\u0000b","references":["CVE-2020-0001"]},`+
		`"b":{"fullname":"exploit/b","name":"n","type":"exploit","references":["CVE-2020-0002"]}}`)
	_, rows, stats, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err != nil || len(rows) != 1 || rows[0].SourceID != "exploit/b" || stats.Skipped != 1 || stats.Entries != 2 {
		t.Fatalf("%d rows, %+v, %v", len(rows), stats, err)
	}
}

func TestAModuleWithALoneSurrogateIsStoredClean(t *testing.T) {
	srv := serve(t, 200, `{"a":{"fullname":"exploit/a","name":"n\ud800","type":"exploit","description":"x\ud800y","references":["CVE-2020-0001"]}}`)
	_, rows, _, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err != nil || len(rows) != 1 {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
	if strings.Contains(string(rows[0].Details), `\ud800`) || !json.Valid(rows[0].Details) {
		t.Fatalf("details %s", rows[0].Details)
	}
}

func TestAnAnswerWithoutModulesIsRefused(t *testing.T) {
	srv := serve(t, 200, "{}")
	_, _, _, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "no modules") {
		t.Fatalf("err %v", err)
	}
	for _, body := range []string{"[]", "<html>maintenance</html>"} {
		srv = serve(t, 200, body)
		if _, _, _, err := Fetch(t.Context(), srv.Client(), srv.URL); err == nil {
			t.Fatalf("%q must be refused", body)
		}
	}
	srv = serve(t, 503, "down")
	_, _, _, err = Fetch(t.Context(), srv.Client(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("err %v", err)
	}
}

func TestAnAnswerOverTheCapIsRefused(t *testing.T) {
	body := fixture(t)
	old := maxBytes
	maxBytes = 100
	t.Cleanup(func() { maxBytes = old })
	srv := serve(t, 200, body)
	_, _, _, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "100 bytes") {
		t.Fatalf("err %v", err)
	}
}

func TestTheRequestNamesOnlyTheService(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		_, _ = w.Write([]byte(fixture(t)))
	}))
	t.Cleanup(srv.Close)
	if _, _, _, err := Fetch(t.Context(), srv.Client(), srv.URL); err != nil {
		t.Fatal(err)
	}
	if ua := got.Get("User-Agent"); ua != "pulsarcatalog" {
		t.Fatalf("User-Agent %q", ua)
	}
}
