package wappalyzer

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

const CodeloadBase = "https://codeload.github.com"

type Remote struct {
	Repository, Branch string
	token              string
	api, codeload      string
}

var repoName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9-]*/[a-zA-Z0-9_.-]+$")

func NewRemote(repo, branch, token string) (Remote, error) {
	if !repoName.MatchString(repo) || strings.HasSuffix(repo, "/.") || strings.HasSuffix(repo, "/..") {
		return Remote{}, errors.New("use a GitHub repository in owner/name format")
	}
	if branch == "" || strings.HasPrefix(branch, "-") || strings.ContainsAny(branch, " ~^:?*[\\") ||
		strings.Contains(branch, "..") || strings.Contains(branch, "@{") || strings.HasSuffix(branch, ".") || strings.ContainsFunc(branch, unicode.IsControl) {
		return Remote{}, errors.New("invalid GitHub branch")
	}
	for _, part := range strings.Split(branch, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return Remote{}, errors.New("invalid GitHub branch")
		}
	}
	if strings.ContainsFunc(token, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return Remote{}, errors.New("invalid GitHub token")
	}
	return Remote{Repository: repo, Branch: branch, token: token, api: GitHubAPI, codeload: CodeloadBase}, nil
}

// WithEndpoints supports the CLI's existing offline tests. A saved token is
// never used with a caller-supplied endpoint.
func (r Remote) WithEndpoints(api, codeload string) (Remote, error) {
	if r.token != "" && (api != GitHubAPI || codeload != CodeloadBase) {
		return Remote{}, errors.New("cannot override endpoints with GitHub credentials")
	}
	r.api, r.codeload = api, codeload
	return r, nil
}

func (r Remote) get(ctx context.Context, address string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, errors.New("wappalyzer: invalid request")
	}
	req.Header.Set("User-Agent", "pulsarcatalog")
	req.Header.Set("Accept", "application/vnd.github+json")
	if r.token != "" {
		if req.URL.Scheme != "https" || req.URL.Host != "api.github.com" {
			return nil, errors.New("wappalyzer: refusing credentials outside GitHub")
		}
		req.Header.Set("Authorization", "Bearer "+r.token)
	}
	client := http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(next *http.Request, via []*http.Request) error {
		next.Header.Del("Authorization")
		if len(via) > 4 || (r.token != "" && (next.URL.Scheme != "https" || next.URL.Host != "codeload.github.com" || next.URL.User != nil)) {
			return errors.New("unexpected GitHub redirect")
		}
		return nil
	}}
	resp, err := client.Do(req)
	if err != nil {
		// Redirect URLs for private archives contain temporary credentials.
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("wappalyzer: GitHub request failed")
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("wappalyzer: GitHub returned HTTP %d", resp.StatusCode)
	}
	return resp, nil
}

// Download reads one pinned archive and refuses an empty technology set.
func (r Remote) Download(ctx context.Context, ref string) (source.Batch, []string, error) {
	if ref == "" {
		c, err := r.Newest(ctx)
		if err != nil {
			return source.Batch{}, nil, err
		}
		ref = c.SHA
	}
	tmp, err := os.MkdirTemp("", "pulsarcatalog-wappalyzer-")
	if err != nil {
		return source.Batch{}, nil, err
	}
	defer os.RemoveAll(tmp)
	fsys, err := r.Fetch(ctx, ref, tmp)
	if err != nil {
		return source.Batch{}, nil, err
	}
	b, w, err := Read(fsys, ref)
	if err != nil {
		return source.Batch{}, nil, err
	}
	for _, record := range b.Records {
		if record.Kind == "technology" {
			return b, w, nil
		}
	}
	return source.Batch{}, nil, errors.New("wappalyzer: archive has no usable technologies")
}
