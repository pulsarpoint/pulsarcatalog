package catalog

import (
	"context"
	"errors"
	"strings"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/wappalyzer"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

const githubTokenPurpose = "wappalyzer_settings.github_token"

var ErrTokenUnreadable = errors.New("cannot read the saved GitHub token with this machine's key. Replace or remove the token")

type WappalyzerInput struct {
	Repository          string `json:"repository"`
	Branch              string `json:"branch"`
	GitHubToken         string `json:"github_token"`
	RemoveToken         bool   `json:"remove_token"`
	AutoSyncEnabled     bool   `json:"auto_sync_enabled"`
	SyncIntervalMinutes int32  `json:"sync_interval_minutes"`
}

func (in WappalyzerInput) settings() (store.WappalyzerSettings, error) {
	switch in.SyncIntervalMinutes {
	case 5, 15, 30, 60, 360, 720, 1440:
	default:
		return store.WappalyzerSettings{}, errors.New("choose a supported synchronization interval")
	}
	if in.RemoveToken && in.GitHubToken != "" {
		return store.WappalyzerSettings{}, errors.New("choose either replace or remove token")
	}
	v := store.WappalyzerSettings{
		Repository:          strings.TrimSpace(in.Repository),
		Branch:              strings.TrimSpace(in.Branch),
		AutoSyncEnabled:     in.AutoSyncEnabled,
		SyncIntervalMinutes: in.SyncIntervalMinutes,
	}
	_, err := wappalyzer.NewRemote(v.Repository, v.Branch, in.GitHubToken)
	return v, err
}

func (s *Service) SaveWappalyzer(ctx context.Context, in WappalyzerInput, by string) error {
	v, err := in.settings()
	if err != nil {
		return err
	}
	v.UpdatedBy = by
	if in.GitHubToken != "" {
		if s.key == nil {
			return errors.New("PC_SECRET_KEY is required to save a GitHub token")
		}
		v.SealedToken, err = s.key.Seal(githubTokenPurpose, in.GitHubToken)
		if err != nil {
			return errors.New("could not encrypt the GitHub token")
		}
	}
	if err := s.st.SaveWappalyzerSettings(ctx, v, in.GitHubToken == "" && !in.RemoveToken); err != nil {
		return errors.New("could not save Wappalyzer settings")
	}
	return nil
}

// WappalyzerRemote resolves credentials for one operation, including after a database restore.
func (s *Service) WappalyzerRemote(ctx context.Context) (wappalyzer.Remote, error) {
	v, err := s.st.WappalyzerSettings(ctx)
	if err != nil {
		return wappalyzer.Remote{}, errors.New("could not read Wappalyzer settings")
	}
	return s.ResolveWappalyzerRemote(v)
}

// ResolveWappalyzerRemote uses a single settings snapshot for both scheduling and credentials.
func (s *Service) ResolveWappalyzerRemote(v store.WappalyzerSettings) (wappalyzer.Remote, error) {
	token := ""
	if v.SealedToken != nil {
		if s.key == nil {
			return wappalyzer.Remote{}, ErrTokenUnreadable
		}
		var err error
		token, err = s.key.Open(githubTokenPurpose, v.SealedToken)
		if err != nil {
			return wappalyzer.Remote{}, ErrTokenUnreadable
		}
	}
	return wappalyzer.NewRemote(v.Repository, v.Branch, token)
}

func (s *Service) DownloadWappalyzer(ctx context.Context, ref string) (source.Batch, []string, error) {
	r, err := s.WappalyzerRemote(ctx)
	if err != nil {
		return source.Batch{}, nil, err
	}
	return r.Download(ctx, ref)
}

// TestWappalyzer validates an unsaved edit, using the same token semantics as Save.
func (s *Service) TestWappalyzer(ctx context.Context, in WappalyzerInput) (string, error) {
	v, err := in.settings()
	if err != nil {
		return "", err
	}
	if in.GitHubToken == "" && !in.RemoveToken {
		saved, err := s.st.WappalyzerSettings(ctx)
		if err != nil {
			return "", errors.New("could not read Wappalyzer settings")
		}
		v.SealedToken = saved.SealedToken
	}
	var r wappalyzer.Remote
	if in.GitHubToken != "" {
		r, err = wappalyzer.NewRemote(v.Repository, v.Branch, in.GitHubToken)
	} else {
		r, err = s.ResolveWappalyzerRemote(v)
	}
	if err != nil {
		return "", err
	}
	return r.Check(ctx)
}
