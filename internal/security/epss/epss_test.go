package epss

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const header = "#model_version:v2026.06.15,score_date:2026-12-10T12:00:21Z\ncve,epss,percentile\n"

func serveGzip(t *testing.T, body string) *httptest.Server {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(buf.Bytes())
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFetchReadsTheScores(t *testing.T) {
	srv := serveGzip(t, header+"CVE-1999-0001,0.04753,0.92221\nCVE-2024-6387,0.61234,0.98765\n")
	version, scores, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if version != "2026-12-10T12:00:21Z" || len(scores) != 2 {
		t.Fatalf("version %q, %d scores", version, len(scores))
	}
	if s := scores[1]; s.CVE != "CVE-2024-6387" || s.Score != "0.61234" || s.Percentile != "0.98765" {
		t.Fatalf("second score %+v", s)
	}
}

func TestAFileWithoutScoresIsRefused(t *testing.T) {
	srv := serveGzip(t, header)
	_, _, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "no scores") {
		t.Fatalf("err %v", err)
	}
}

func TestAFileWithoutTheDateLineIsRefused(t *testing.T) {
	srv := serveGzip(t, "cve,epss,percentile\nCVE-1999-0001,0.04753,0.92221\n")
	if _, _, err := Fetch(t.Context(), srv.Client(), srv.URL); err == nil {
		t.Fatal("a file without the score_date line must be refused")
	}
}

func TestALineThatIsNotAScoreIsAnError(t *testing.T) {
	for _, line := range []string{"CVE-2024-1,abc,0.5", "CVE-2024-1,1.5,0.5", "CVE-2024-1,0.5", "CVE-2024-1,0.5,-0.1"} {
		srv := serveGzip(t, header+line+"\n")
		_, _, err := Fetch(t.Context(), srv.Client(), srv.URL)
		if err == nil || !strings.Contains(err.Error(), "line 3") {
			t.Fatalf("%q: err %v", line, err)
		}
	}
}

func TestAnAnswerOverTheCapIsRefused(t *testing.T) {
	old := maxBytes
	maxBytes = 10
	t.Cleanup(func() { maxBytes = old })
	srv := serveGzip(t, header+"CVE-1999-0001,0.04753,0.92221\n")
	_, _, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "10 bytes") {
		t.Fatalf("err %v", err)
	}
}

// The cap on the unpacked file fails the read, naming the cap; it does not end the file quietly.
func TestAnUnpackedFileOverTheCapIsRefused(t *testing.T) {
	body := header + "CVE-1999-0001,0.04753,0.92221\nCVE-2024-6387,0.61234,0.98765\n"
	old := maxUnpacked
	t.Cleanup(func() { maxUnpacked = old })
	srv := serveGzip(t, body)
	maxUnpacked = int64(len(body))
	if _, scores, err := Fetch(t.Context(), srv.Client(), srv.URL); err != nil || len(scores) != 2 {
		t.Fatalf("at the cap: %d scores, %v", len(scores), err)
	}
	maxUnpacked = int64(len(body)) - 1
	_, _, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("cap of %d bytes", maxUnpacked)) {
		t.Fatalf("over the cap: %v", err)
	}
}

func TestAStatusThatIsNotOKIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	t.Cleanup(srv.Close)
	_, _, err := Fetch(t.Context(), srv.Client(), srv.URL)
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
	_, _, _ = Fetch(t.Context(), srv.Client(), srv.URL)
	if got.Get("User-Agent") != "pulsarcatalog" {
		t.Fatalf("User-Agent %q", got.Get("User-Agent"))
	}
}

// A line with U+0000 is a line that is not a score, wherever the character is: the database
// would refuse the whole replace.
func TestALineWithUPlus0000IsAnError(t *testing.T) {
	for _, line := range []string{"CVE-2024-1\x00,0.5,0.5", "CVE-2024-1,0.5\x00,0.5", "CVE-2024-1,0.5,0.5\x00"} {
		srv := serveGzip(t, header+"CVE-1999-0001,0.04753,0.92221\n"+line+"\n")
		_, _, err := Fetch(t.Context(), srv.Client(), srv.URL)
		if err == nil || !strings.Contains(err.Error(), "line 4 is not a score") {
			t.Errorf("%q: err %v", line, err)
		}
	}
}

// A score is a plain decimal, with an exponent as the file writes small values ("1e-05"); the
// other forms Go reads as numbers (hex, underscores, a sign, Inf) are not scores.
func TestAScoreIsAPlainDecimal(t *testing.T) {
	for _, v := range []string{"0.04753", "1", "0", "1.0", "1e-05", "4.2E-05", "9.9e-1"} {
		srv := serveGzip(t, header+"CVE-2024-1,"+v+","+v+"\n")
		if _, scores, err := Fetch(t.Context(), srv.Client(), srv.URL); err != nil || len(scores) != 1 || scores[0].Score != v {
			t.Errorf("%q: %v %v", v, scores, err)
		}
	}
	for _, v := range []string{"0x1p-2", "0x_1p-2", "+0.5", ".5", "5.", "0.5.1", "Inf", "NaN", "1e", "1e+", "0,5", " 0.5", "1e5", "1e-1001", "0e5000"} {
		srv := serveGzip(t, header+"CVE-2024-1,"+v+",0.5\n")
		if _, _, err := Fetch(t.Context(), srv.Client(), srv.URL); err == nil || !strings.Contains(err.Error(), "line 3") {
			t.Errorf("%q: err %v", v, err)
		}
	}
}
