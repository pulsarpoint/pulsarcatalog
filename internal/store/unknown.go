package store

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
)

// UnknownPlaces are the places a client may say it saw a name in.
var UnknownPlaces = []string{"server_header", "powered_by", "generator", "mail_greeting", "browser_page", "nmap_sv", "protocol_banner"}

// UnknownName is a name a client saw and could not match to an entry.
type UnknownName struct {
	Name       string    `json:"name"`
	Normalized string    `json:"normalized"`
	Places     []string  `json:"places"`
	Domains    int       `json:"domains"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	Sample     string    `json:"sample"`
}

// ReplaceUnknownNames replaces the client's whole list with names, in one transaction
// serialized per client so concurrent submissions never interleave DELETE and INSERT. A
// failure (a name twice, a value the table refuses) leaves the old list as it was.
func (s *Store) ReplaceUnknownNames(ctx context.Context, client string, names []UnknownName, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return db.CleanError(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1, hashtext($2))`, lockUnknownNamesClient, client); err != nil {
		return db.CleanError(err)
	}
	q := s.q.WithTx(tx)
	if err := q.DeleteUnknownNames(ctx, client); err != nil {
		return db.CleanError(err)
	}
	if s.beforeInsertUnknownNames != nil {
		s.beforeInsertUnknownNames(client)
	}
	for _, n := range names {
		places, err := json.Marshal(append([]string{}, n.Places...))
		if err != nil {
			return err
		}
		err = q.InsertUnknownName(ctx, dbq.InsertUnknownNameParams{Client: client, Normalized: n.Normalized, Name: n.Name,
			Places: places, Domains: int32(n.Domains), FirstSeen: n.FirstSeen.Truncate(time.Millisecond),
			LastSeen: n.LastSeen.Truncate(time.Millisecond), Sample: n.Sample, ReceivedAt: now.Truncate(time.Millisecond)})
		if err != nil {
			return db.CleanError(err)
		}
	}
	return db.CleanError(tx.Commit())
}

// UnknownFilter is the unknown names list's search, place filter and sort. Empty is off.
type UnknownFilter struct {
	Search, Place string
	Sort          string // "domains" (or ""), "name" or "last_seen"
}

// UnknownRow is one name across all clients.
type UnknownRow struct {
	Name       string    `json:"name"` // as the client that saw it last wrote it
	Normalized string    `json:"normalized"`
	Clients    []string  `json:"clients"`
	Places     []string  `json:"places"`
	Domains    int       `json:"domains"` // the sum over the clients
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
}

func (f UnknownFilter) check() error {
	switch f.Sort {
	case "", "domains", "name", "last_seen":
	default:
		return ErrBadFilter
	}
	if f.Place != "" && !slices.Contains(UnknownPlaces, f.Place) {
		return ErrBadFilter
	}
	return nil
}

// UnknownNames lists one page of the names that match the filter; the bool says whether more
// pages follow.
func (s *Store) UnknownNames(ctx context.Context, f UnknownFilter, page int64) ([]UnknownRow, bool, error) {
	if err := f.check(); err != nil {
		return nil, false, err
	}
	rows, err := s.q.ListUnknownNames(ctx, dbq.ListUnknownNamesParams{Search: f.Search, Place: f.Place, Sort: f.Sort,
		PageLimit: PageSize + 1, PageOffset: int32((Page(page) - 1) * PageSize)})
	if err != nil {
		return nil, false, db.CleanError(err)
	}
	more := len(rows) > PageSize
	if more {
		rows = rows[:PageSize]
	}
	out := make([]UnknownRow, len(rows))
	for i, r := range rows {
		out[i] = UnknownRow{Name: r.Name, Normalized: r.Normalized, Clients: strs(r.Clients), Places: strs(r.Places),
			Domains: int(r.Domains), FirstSeen: r.FirstSeen.UTC(), LastSeen: r.LastSeen.UTC()}
	}
	return out, more, nil
}

// CountUnknownNames is the number of names that match the filter, whatever the page.
func (s *Store) CountUnknownNames(ctx context.Context, f UnknownFilter) (int64, error) {
	if err := f.check(); err != nil {
		return 0, err
	}
	n, err := s.q.CountUnknownNames(ctx, dbq.CountUnknownNamesParams{Search: f.Search, Place: f.Place})
	return n, db.CleanError(err)
}

// UnknownClient is one client's row of a name.
type UnknownClient struct {
	Client     string    `json:"client"`
	Name       string    `json:"name"`
	Places     []string  `json:"places"`
	Domains    int       `json:"domains"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	Sample     string    `json:"sample"`
	ReceivedAt time.Time `json:"received_at"`
}

// UnknownDetail is a name with each client's row.
type UnknownDetail struct {
	Normalized string          `json:"normalized"`
	Clients    []UnknownClient `json:"clients"`
}

// UnknownName returns each client's row of a normalized name, or ErrNotFound.
func (s *Store) UnknownName(ctx context.Context, normalized string) (UnknownDetail, error) {
	rows, err := s.q.UnknownNameClients(ctx, normalized)
	if err != nil {
		return UnknownDetail{}, db.CleanError(err)
	}
	if len(rows) == 0 {
		return UnknownDetail{}, ErrNotFound
	}
	d := UnknownDetail{Normalized: normalized, Clients: make([]UnknownClient, len(rows))}
	for i, r := range rows {
		d.Clients[i] = UnknownClient{Client: r.Client, Name: r.Name, Places: strs(r.Places), Domains: int(r.Domains),
			FirstSeen: r.FirstSeen.UTC(), LastSeen: r.LastSeen.UTC(), Sample: r.Sample, ReceivedAt: r.ReceivedAt.UTC()}
	}
	return d, nil
}
