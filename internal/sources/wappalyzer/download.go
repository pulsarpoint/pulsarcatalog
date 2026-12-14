package wappalyzer

import (
	"context"
	"errors"
	"os"

	"github.com/pulsarpoint/pulsarcatalog/internal/github"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

// CodeloadBase is the production base address of GitHub's archive downloads.
const CodeloadBase = github.Codeload

// Remote is the Wappalyzer fork's branch; the GitHub rules are the github package's.
type Remote struct {
	Repository, Branch string
	gh                 github.Remote
}

func NewRemote(repo, branch, token string) (Remote, error) {
	gh, err := github.NewRemote(repo, branch, token)
	if err != nil {
		return Remote{}, err
	}
	return Remote{Repository: repo, Branch: branch, gh: gh}, nil
}

// WithEndpoints supports the CLI's existing offline tests. A saved token is
// never used with a caller-supplied endpoint.
func (r Remote) WithEndpoints(api, codeload string) (Remote, error) {
	gh, err := r.gh.WithEndpoints(api, codeload)
	if err != nil {
		return Remote{}, err
	}
	r.gh = gh
	return r, nil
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
