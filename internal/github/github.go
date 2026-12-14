// Package github holds the rules for reading a repository from GitHub: what a
// repository and a branch may look like, where a token may go, which redirects
// are followed, and how the newest commit and one commit's archive are asked
// for. An importer decides what to do with the archive; it never talks to
// GitHub by any other road.
package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
)

const (
	// API is the production base address of the GitHub API.
	API = "https://api.github.com"
	// Codeload is the production base address of GitHub's archive downloads.
	Codeload = "https://codeload.github.com"
)

// maxAPIAnswer caps what is read from one small GitHub API answer: the newest commit of a branch
// is a list of one entry without files, a few kilobytes. Not a 4x cap and not measured: the
// imports of 2026-12-14 read it without a figure being kept, and no other request was made.
const maxAPIAnswer = 1 << 20

// Remote is one branch of one repository, with the token that reads it (if any).
type Remote struct {
	Repository, Branch string
	token              string
	api, codeload      string
}

// Commit is one commit of a repository.
type Commit struct {
	SHA     string
	Date    time.Time
	Message string // first line only
}

var (
	repoName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9-]*/[a-zA-Z0-9_.-]+$")
	refRE    = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// ValidRef reports whether s is a full commit sha: 40 lower-case hex digits.
func ValidRef(s string) bool { return refRE.MatchString(s) }

// NewRemote checks the repository (owner/name), the branch and the token.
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
	return Remote{Repository: repo, Branch: branch, token: token, api: API, codeload: Codeload}, nil
}

// WithEndpoints supports offline tests. A token is never used with a
// caller-supplied endpoint.
func (r Remote) WithEndpoints(api, codeload string) (Remote, error) {
	if r.token != "" && (api != API || codeload != Codeload) {
		return Remote{}, errors.New("cannot override endpoints with GitHub credentials")
	}
	r.api, r.codeload = api, codeload
	return r, nil
}

// HasToken reports whether the remote reads with a token.
func (r Remote) HasToken() bool { return r.token != "" }

func (r Remote) get(ctx context.Context, address string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, errors.New("github: invalid request")
	}
	req.Header.Set("User-Agent", "pulsarcatalog")
	req.Header.Set("Accept", "application/vnd.github+json")
	if r.token != "" {
		if req.URL.Scheme != "https" || req.URL.Host != "api.github.com" {
			return nil, errors.New("github: refusing credentials outside GitHub")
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
		return nil, errors.New("github: GitHub request failed")
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("github: GitHub returned HTTP %d", resp.StatusCode)
	}
	return resp, nil
}

// Newest returns the newest commit on the configured branch. It asks the
// commit list (one entry, no files) rather than the single-commit answer,
// which carries every file's patch and can pass any sane size cap. The
// timeout belongs to the client the request uses.
func (r Remote) Newest(ctx context.Context) (Commit, error) {
	var list []struct {
		SHA    string `json:"sha"`
		Commit struct {
			Message   string `json:"message"`
			Committer struct {
				Date time.Time `json:"date"`
			} `json:"committer"`
		} `json:"commit"`
	}
	u := r.api + "/repos/" + r.Repository + "/commits?sha=" + url.QueryEscape(r.Branch) + "&per_page=1"
	resp, err := r.get(ctx, u)
	if err != nil {
		return Commit{}, err
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAPIAnswer)).Decode(&list); err != nil {
		return Commit{}, errors.New("github: invalid GitHub response")
	}
	if len(list) == 0 || !ValidRef(list[0].SHA) {
		return Commit{}, errors.New("github: no valid branch commit")
	}
	a := list[0]
	msg, _, _ := strings.Cut(a.Commit.Message, "\n")
	return Commit{SHA: a.SHA, Date: a.Commit.Committer.Date, Message: msg}, nil
}

// Archive asks for the tar.gz of one commit (ref: 40 hex) and returns the
// response, whose status is 200; the caller closes the body. Without a token
// the request goes to the codeload address, with one to the API's tarball
// address.
func (r Remote) Archive(ctx context.Context, ref string) (*http.Response, error) {
	if !ValidRef(ref) {
		return nil, fmt.Errorf("github: ref %q is not a 40-character commit sha", ref)
	}
	address := r.codeload + "/" + r.Repository + "/tar.gz/" + ref
	if r.token != "" {
		address = r.api + "/repos/" + r.Repository + "/tarball/" + ref
	}
	return r.get(ctx, address)
}
