package store

import (
	"context"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
)

// WappalyzerSettings holds only the sealed form of the token.
type WappalyzerSettings struct {
	Repository          string    `json:"repository"`
	Branch              string    `json:"branch"`
	SealedToken         []byte    `json:"-"`
	AutoSyncEnabled     bool      `json:"auto_sync_enabled"`
	SyncIntervalMinutes int32     `json:"sync_interval_minutes"`
	UpdatedBy           string    `json:"updated_by"`
	UpdatedAt           time.Time `json:"updated_at"`
}

func (s *Store) WappalyzerSettings(ctx context.Context) (WappalyzerSettings, error) {
	r, err := s.q.WappalyzerSettings(ctx)
	if err != nil {
		return WappalyzerSettings{}, db.CleanError(err)
	}
	return WappalyzerSettings{Repository: r.Repository, Branch: r.Branch, SealedToken: r.GithubToken, AutoSyncEnabled: r.AutoSyncEnabled, SyncIntervalMinutes: r.SyncIntervalMinutes, UpdatedBy: r.UpdatedBy, UpdatedAt: r.UpdatedAt}, nil
}

func (s *Store) SaveWappalyzerSettings(ctx context.Context, v WappalyzerSettings, keepToken bool) error {
	return db.CleanError(s.q.SaveWappalyzerSettings(ctx, dbq.SaveWappalyzerSettingsParams{
		Repository: v.Repository, Branch: v.Branch, AutoSyncEnabled: v.AutoSyncEnabled, SyncIntervalMinutes: v.SyncIntervalMinutes,
		UpdatedBy: v.UpdatedBy, Token: v.SealedToken, KeepToken: keepToken,
	}))
}
