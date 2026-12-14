package wappalyzer

import (
	"context"

	"github.com/pulsarpoint/pulsarcatalog/internal/github"
)

const (
	// GitHubAPI is the production base address of the GitHub API.
	GitHubAPI = github.API
	// ForkRepo is the webappanalyzer fork the catalogue is imported from.
	ForkRepo   = "enthec/webappanalyzer"
	ForkBranch = "main"
)

// Commit is one commit of the fork.
type Commit = github.Commit

// Newest returns the newest commit on the configured branch.
func (r Remote) Newest(ctx context.Context) (Commit, error) { return r.gh.Newest(ctx) }
