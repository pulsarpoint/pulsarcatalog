package nmap

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

const (
	// GitHubAPI is the production base address of the GitHub API.
	GitHubAPI = "https://api.github.com"
	// RawBase is the production base address for raw GitHub file downloads.
	RawBase = "https://raw.githubusercontent.com"
	// Repo is the upstream Nmap GitHub repository.
	Repo = "nmap/nmap"
	// Branch is the default upstream branch carrying nmap-service-probes.
	Branch = "master"
	// ProbesPath is the path to nmap-service-probes inside Repo.
	ProbesPath = "nmap-service-probes"
)

const (
	maxAPIAnswer    = 1 << 20
	downloadTimeout = 2 * time.Minute
)

var refRE = regexp.MustCompile(`^[0-9a-f]{40}$`)

// Commit is one upstream commit touching nmap-service-probes.
type Commit struct {
	SHA     string
	Date    time.Time
	Message string // first line only
}

// Newest returns the newest upstream commit on Branch that touched nmap-service-probes.
func Newest(ctx context.Context, client *http.Client, apiBase string) (Commit, error) {
	var list []struct {
		SHA    string `json:"sha"`
		Commit struct {
			Message   string `json:"message"`
			Committer struct {
				Date time.Time `json:"date"`
			} `json:"committer"`
		} `json:"commit"`
	}
	u := apiBase + "/repos/" + Repo + "/commits?sha=" + Branch + "&path=" + ProbesPath + "&per_page=1"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return Commit{}, err
	}
	req.Header.Set("User-Agent", "pulsarcatalog")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return Commit{}, fmt.Errorf("nmap: github: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Commit{}, fmt.Errorf("nmap: github: %s", resp.Status)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAPIAnswer)).Decode(&list); err != nil {
		return Commit{}, fmt.Errorf("nmap: github: %w", err)
	}
	if len(list) == 0 {
		return Commit{}, fmt.Errorf("nmap: github: no commits for %s", ProbesPath)
	}
	a := list[0]
	if !refRE.MatchString(a.SHA) {
		return Commit{}, fmt.Errorf("nmap: github: invalid commit sha %q", a.SHA)
	}
	msg, _, _ := strings.Cut(a.Commit.Message, "\n")
	return Commit{SHA: a.SHA, Date: a.Commit.Committer.Date, Message: msg}, nil
}

// Fetch downloads nmap-service-probes at ref (40-character lowercase hex commit SHA)
// from rawBase, verifying HTTP 200, Content-Length (when sent), and maxProbesSize.
func Fetch(ctx context.Context, client *http.Client, rawBase, ref string) ([]byte, error) {
	if !refRE.MatchString(ref) {
		return nil, fmt.Errorf("nmap: ref %q is not a 40-character commit sha", ref)
	}
	u := rawBase + "/" + Repo + "/" + ref + "/" + ProbesPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "pulsarcatalog")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("nmap: fetching %s: %w", ref, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("nmap: fetching %s: %s", ref, resp.Status)
	}
	if resp.ContentLength > maxProbesSize {
		return nil, fmt.Errorf("nmap: fetching %s: size %d exceeds cap of %d bytes", ref, resp.ContentLength, maxProbesSize)
	}
	data, err := readBounded(resp.Body, maxProbesSize)
	if err != nil {
		return nil, fmt.Errorf("nmap: fetching %s: %w", ref, err)
	}
	if resp.ContentLength >= 0 && int64(len(data)) != resp.ContentLength {
		return nil, fmt.Errorf("nmap: fetching %s: truncated download (%d of %d bytes)", ref, len(data), resp.ContentLength)
	}
	return data, nil
}

// Download resolves ref (newest upstream commit when empty), fetches nmap-service-probes,
// and parses and validates the complete corpus into a source.Batch.
func Download(ctx context.Context, ref, rawBase, apiBase string) (source.Batch, error) {
	client := &http.Client{Timeout: downloadTimeout}
	if ref == "" {
		c, err := Newest(ctx, client, apiBase)
		if err != nil {
			return source.Batch{}, err
		}
		ref = c.SHA
	}
	data, err := Fetch(ctx, client, rawBase, ref)
	if err != nil {
		return source.Batch{}, err
	}
	return Parse(data, ref)
}
