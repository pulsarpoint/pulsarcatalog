package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
)

// The refusals of SetReplacedBy. ErrNotFound is returned for a key that is no product.
var (
	ErrNotRetired      = errors.New("only a retired product can have a replacement")
	ErrTargetNotLiving = errors.New("the replacement must be a living product")
	ErrChain           = errors.New("the replacement is itself replaced")
)

// SetReplacedBy says which living product replaced the retired product key; target "" clears
// it. It works with q, which belongs to the caller's transaction (the caller holds the
// catalogue lock when a merge or an import could run at the same time). A set or a clear
// that changes nothing writes nothing; one that does is kept in replaced_by_log with who
// made it (by) and when, and sets the publish pending flag (the snapshot carries replaced_by).
func (s *Store) SetReplacedBy(ctx context.Context, q *dbq.Queries, key, target, by string, now time.Time) error {
	now = now.UTC().Truncate(time.Millisecond)
	cur, err := checkReplacement(ctx, q, key, target)
	if err != nil {
		return err
	}
	if cur.ReplacedBy.Valid == (target != "") && cur.ReplacedBy.String == target {
		return nil
	}
	nt := sql.NullString{String: target, Valid: target != ""}
	if err := q.SetProductReplacedBy(ctx, dbq.SetProductReplacedByParams{Key: key, Target: nt}); err != nil {
		return db.CleanError(err)
	}
	if err := q.InsertReplacedByLog(ctx, dbq.InsertReplacedByLogParams{Key: key, Target: nt, By: by, At: now}); err != nil {
		return db.CleanError(err)
	}
	return db.CleanError(q.SetPublishPending(ctx))
}

// checkReplacement returns key's row, or SetReplacedBy's refusal of target for it (target ""
// clears and is not checked). A proposed replacement is checked by it too.
func checkReplacement(ctx context.Context, q *dbq.Queries, key, target string) (dbq.ProductForReplaceRow, error) {
	cur, err := q.ProductForReplace(ctx, key)
	if errors.Is(err, sql.ErrNoRows) {
		return cur, ErrNotFound
	}
	if err != nil || target == "" {
		return cur, db.CleanError(err)
	}
	if !cur.Retired {
		return cur, ErrNotRetired
	}
	if target == key {
		return cur, ErrTargetNotLiving
	}
	t, err := q.ProductForReplace(ctx, target)
	if errors.Is(err, sql.ErrNoRows) || err == nil && t.Retired {
		return cur, ErrTargetNotLiving
	}
	if err != nil {
		return cur, db.CleanError(err)
	}
	if t.ReplacedBy.Valid {
		return cur, ErrChain
	}
	return cur, nil
}

// ChangeReplacedBy is SetReplacedBy in a transaction of its own, under the lock an import
// and a merge also take.
func (s *Store) ChangeReplacedBy(ctx context.Context, key, target, by string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return db.CleanError(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockCatalogue); err != nil {
		return db.CleanError(err)
	}
	if err := s.SetReplacedBy(ctx, s.q.WithTx(tx), key, target, by, now); err != nil {
		return err
	}
	return db.CleanError(tx.Commit())
}
