package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
)

// SecFeed is the state of one security list: the version last imported, when, and what the
// import counted (a JSON object).
type SecFeed struct {
	Name       string
	Version    string
	ImportedAt time.Time
	Counts     json.RawMessage
}

// SecFeed reads a feed's state; ok is false when the feed was never imported.
func (s *Store) SecFeed(ctx context.Context, name string) (SecFeed, bool, error) {
	r, err := s.q.SecFeed(ctx, name)
	if errors.Is(err, sql.ErrNoRows) {
		return SecFeed{}, false, nil
	}
	if err != nil {
		return SecFeed{}, false, db.CleanError(err)
	}
	return SecFeed{Name: r.Name, Version: r.Version, ImportedAt: r.ImportedAt.UTC(), Counts: r.Counts}, true, nil
}

// SaveSecFeed writes a feed's state, replacing the row of the same name.
func (s *Store) SaveSecFeed(ctx context.Context, f SecFeed) error {
	counts := f.Counts
	if len(counts) == 0 {
		counts = json.RawMessage(`{}`)
	}
	return db.CleanError(s.q.SaveSecFeed(ctx, dbq.SaveSecFeedParams{Name: f.Name, Version: f.Version,
		ImportedAt: f.ImportedAt.UTC().Truncate(time.Millisecond), Counts: counts}))
}
