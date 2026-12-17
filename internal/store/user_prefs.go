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

// prefVulnSort is the key of the order a user pinned for the Vulnerabilities list.
const prefVulnSort = "vuln_sort"

// Normal is the sort with every part written out: the first level and its direction (published,
// desc when empty), the second level's direction when there is a second level (desc when
// empty), and nothing of it when there is none.
func (v VulnSort) Normal() VulnSort {
	if v.Sort == "" {
		v.Sort = "published"
	}
	if v.Dir == "" {
		v.Dir = "desc"
	}
	switch {
	case v.Then == "":
		v.ThenDir = ""
	case v.ThenDir == "":
		v.ThenDir = "desc"
	}
	return v
}

// VulnSortPref is the order the user pinned for the Vulnerabilities list; nil when none is
// pinned (or there is no such user).
func (s *Store) VulnSortPref(ctx context.Context, username string) (*VulnSort, error) {
	raw, err := s.q.UserPref(ctx, dbq.UserPrefParams{Username: username, Key: prefVulnSort})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, db.CleanError(err)
	}
	var v VulnSort
	if err := json.Unmarshal(raw, &v); err != nil || v.Check() != nil {
		return nil, nil // a value this version cannot read is no pin
	}
	v = v.Normal()
	return &v, nil
}

// SetVulnSortPref pins the order for the user, written out in full (VulnSort.Normal). The same
// rules as the list's parameters: ErrBadFilter for a value outside them. ErrNotFound when there
// is no such user.
func (s *Store) SetVulnSortPref(ctx context.Context, username string, v VulnSort, now time.Time) error {
	if err := v.Check(); err != nil {
		return err
	}
	raw, err := json.Marshal(v.Normal())
	if err != nil {
		return err
	}
	n, err := s.q.SetUserPref(ctx, dbq.SetUserPrefParams{Username: username, Key: prefVulnSort, Value: raw, Now: now.Truncate(time.Millisecond)})
	if err != nil {
		return db.CleanError(err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ClearVulnSortPref removes the user's pinned order; nothing pinned is no error.
func (s *Store) ClearVulnSortPref(ctx context.Context, username string) error {
	return db.CleanError(s.q.DeleteUserPref(ctx, dbq.DeleteUserPrefParams{Username: username, Key: prefVulnSort}))
}
