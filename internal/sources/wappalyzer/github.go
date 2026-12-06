package wappalyzer

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	// GitHubAPI is the production base address of the GitHub API.
	GitHubAPI = "https://api.github.com"
	// ForkRepo is the webappanalyzer fork the catalogue is imported from.
	ForkRepo   = "enthec/webappanalyzer"
	ForkBranch = "main"
)

// maxAPIAnswer caps what is read from one small GitHub API answer.
const maxAPIAnswer = 1 << 20

// Commit is one commit of the fork.
type Commit struct {
	SHA     string
	Date    time.Time
	Message string // first line only
}

// Newest returns the newest commit on the fork's main branch. It asks the
// commit list (one entry, no files) rather than the single-commit answer,
// which carries every file's patch and can pass any sane size cap. The
// timeout belongs to the client the caller passes.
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
	u := apiBase + "/repos/" + ForkRepo + "/commits?sha=" + ForkBranch + "&per_page=1"
	if err := getJSON(ctx, client, u, maxAPIAnswer, &list); err != nil {
		return Commit{}, err
	}
	if len(list) == 0 {
		return Commit{}, fmt.Errorf("wappalyzer: github: no commits on main")
	}
	a := list[0]
	msg, _, _ := strings.Cut(a.Commit.Message, "\n")
	return Commit{SHA: a.SHA, Date: a.Commit.Committer.Date, Message: msg}, nil
}

// getJSON decodes the answer at url into v, reading at most limit bytes.
func getJSON(ctx context.Context, client *http.Client, url string, limit int64, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "pulsarcatalog")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("wappalyzer: github: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("wappalyzer: github: %s", resp.Status)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, limit)).Decode(v); err != nil {
		return fmt.Errorf("wappalyzer: github: %w", err)
	}
	return nil
}
