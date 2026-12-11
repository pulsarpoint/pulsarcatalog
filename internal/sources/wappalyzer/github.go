package wappalyzer

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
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

// Newest returns the newest commit on the configured branch. It asks the
// commit list (one entry, no files) rather than the single-commit answer,
// which carries every file's patch and can pass any sane size cap. The
// timeout belongs to the client the caller passes.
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
		return Commit{}, fmt.Errorf("wappalyzer: invalid GitHub response")
	}
	if len(list) == 0 || !refRE.MatchString(list[0].SHA) {
		return Commit{}, fmt.Errorf("wappalyzer: no valid branch commit")
	}
	a := list[0]
	msg, _, _ := strings.Cut(a.Commit.Message, "\n")
	return Commit{SHA: a.SHA, Date: a.Commit.Committer.Date, Message: msg}, nil
}
