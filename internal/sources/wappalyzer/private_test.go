package wappalyzer

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
)

type githubTransport func(*http.Request) (*http.Response, error)

func (f githubTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPrivateArchive(t *testing.T) {
	r, err := NewRemote("pulsarpoint/webappanalyzer", "feature/new", "example-token")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.WithEndpoints("https://other.example", CodeloadBase); err == nil {
		t.Fatal("token used with alternate endpoint")
	}
	data := makeTarGz(t, append(goodEnts(), ent{name: "root/src/groups.json", body: "{}"}))
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	redirect := "https://codeload.github.com/test?private=signed-url"
	http.DefaultTransport = githubTransport(func(req *http.Request) (*http.Response, error) {
		res := &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody, Request: req}
		if req.URL.Host == "api.github.com" && req.Header.Get("Authorization") != "Bearer example-token" {
			t.Fatal("missing token")
		}
		switch req.URL.Path {
		case "/repos/pulsarpoint/webappanalyzer/commits":
			if req.URL.Query().Get("sha") != "feature/new" {
				t.Fatal("wrong branch")
			}
			res.Body = io.NopCloser(strings.NewReader(`[{"sha":"` + goodRef + `"}]`))
		case "/repos/pulsarpoint/webappanalyzer/tarball/" + goodRef:
			res.StatusCode = 302
			res.Header.Set("Location", redirect)
		case "/test":
			if req.Header.Get("Authorization") != "" || req.URL.Host != "codeload.github.com" {
				t.Fatal("unsafe redirect")
			}
			res.Body = io.NopCloser(bytes.NewReader(data))
		default:
			t.Fatal("unexpected request")
		}
		return res, nil
	})
	if sha, err := r.Check(t.Context()); err != nil || sha != goodRef {
		t.Fatalf("test connection: %v", err)
	}
	b, _, err := r.Download(t.Context(), "")
	if err != nil || b.Version != goodRef {
		t.Fatalf("private download: %v", err)
	}
	redirect = "https://other.example/test?secret=signed-url"
	_, _, err = r.Download(t.Context(), goodRef)
	if err == nil || strings.Contains(err.Error(), "signed-url") {
		t.Fatalf("unsafe redirect error: %v", err)
	}
}
