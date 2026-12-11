package schedule_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
	"github.com/pulsarpoint/pulsarcatalog/internal/secret"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

type githubStub func(*http.Request) (*http.Response, error)

func (f githubStub) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestWappalyzerPoll(t *testing.T) {
	r := newRig(t)
	ctx := t.Context()
	cfg := r.config(r.st)
	key, err := secret.ParseKey(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Catalog = catalog.New(r.st, cfg.Clock, catalog.WithKey(key))
	sched := schedule.New(cfg)
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	sha := strings.Repeat("a", 40)
	checks, downloads := 0, 0
	denied := false
	contents := webArchive(t, true)
	http.DefaultTransport = githubStub(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("Authorization") != "Bearer private-test-key" {
			t.Fatal("expected configured credential")
		}
		res := &http.Response{Request: req, StatusCode: 200, Body: http.NoBody, Header: http.Header{}}
		switch req.URL.Path {
		case "/repos/pulsarpoint/webappanalyzer/commits":
			checks++
			if denied {
				res.StatusCode = 403
			}
			res.Body = io.NopCloser(strings.NewReader(fmt.Sprintf(`[{"sha":%q}]`, sha)))
		case "/repos/pulsarpoint/webappanalyzer/tarball/" + sha:
			downloads++
			res.Body = io.NopCloser(bytes.NewReader(contents))
		default:
			t.Fatal("unexpected request")
		}
		return res, nil
	})
	sched.Wappalyzer(ctx)
	if checks != 0 {
		t.Fatal("polled by default")
	}
	in := catalog.WappalyzerInput{Repository: "pulsarpoint/webappanalyzer", Branch: "main", GitHubToken: "private-test-key", AutoSyncEnabled: true, SyncIntervalMinutes: 15}
	if err := cfg.Catalog.SaveWappalyzer(ctx, in, "owner"); err != nil {
		t.Fatal(err)
	}
	lock, ok, err := r.st.TryLockSchedule(ctx, source.Wappalyzer)
	if err != nil || !ok {
		t.Fatal(err)
	}
	sched.Wappalyzer(ctx)
	lock.Release()
	if checks != 0 {
		t.Fatal("polled during manual import")
	}
	sched.Wappalyzer(ctx)
	sched.Wappalyzer(ctx)
	if checks != 1 || downloads != 1 {
		t.Fatalf("checks %d downloads %d: %s", checks, downloads, r.log.String())
	}
	r.clk.add(15 * time.Minute)
	sched.Wappalyzer(ctx)
	if checks != 2 || downloads != 1 {
		t.Fatal("downloaded unchanged branch")
	}
	r.clk.add(15 * time.Minute)
	denied = true
	sched.Wappalyzer(ctx)
	run, err := sched.WappalyzerRun(ctx)
	if err != nil || !strings.Contains(run.Error, "403") || strings.Contains(run.Error, "private-test-key") {
		t.Fatalf("run: %+v %v", run, err)
	}
	last, ok, err := r.st.LastImport(ctx, source.Wappalyzer)
	if err != nil || !ok || !last.Merged || last.Version != sha {
		t.Fatalf("lost last import: %+v %v %s", last, err, r.log.String())
	}
	denied = false
	sha = strings.Repeat("b", 40)
	contents = webArchive(t, false)
	r.clk.add(15 * time.Minute)
	sched.Wappalyzer(ctx)
	run, err = sched.WappalyzerRun(ctx)
	if err != nil || !strings.Contains(run.Error, "OpenVidu.svg") || downloads != 2 {
		t.Fatalf("missing icon: %+v %v", run, err)
	}
	contents = webArchive(t, true)
	sha = strings.Repeat("c", 40)
	r.clk.add(15 * time.Minute)
	sched.Wappalyzer(ctx)
	if downloads != 3 || r.count("SELECT count(*) FROM imports WHERE source='wappalyzer' AND status='merged'") != 2 {
		t.Fatal(r.log.String())
	}
}

func webArchive(t *testing.T, includeIcon bool) []byte {
	t.Helper()
	archive := new(bytes.Buffer)
	gz := gzip.NewWriter(archive)
	tw := tar.NewWriter(gz)
	files := map[string]string{
		"groups.json":              "{}",
		"categories.json":          "{}",
		"technologies/pulsar.json": `{"OpenVidu Server":{"text":["^Welcome to OpenVidu Server$"],"icon":"OpenVidu.svg"}}`,
	}
	if includeIcon {
		files["images/icons/OpenVidu.svg"] = "<svg/>"
	}
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: "root/src/" + name, Size: int64(len(body)), Mode: 0644}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}
