package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

// The providers' address ranges (provider_ranges, provider_range_sets; migration 0016). The
// registry import writes them beside the records, in the records' transaction; the record
// documents never hold them, so the merge and the published files do not see them.

// rangeRow is one row InsertProviderRanges reads from its JSON array.
type rangeRow struct {
	Ord           int     `json:"ord"`
	Service       string  `json:"service_key"`
	CIDR          string  `json:"cidr"`
	Region        string  `json:"region"`
	FeedTag       string  `json:"feed_tag"`
	Confidence    float64 `json:"confidence"`
	Note          string  `json:"note"`
	Source        string  `json:"source"`
	Collector     string  `json:"collector"`
	SourceURL     string  `json:"source_url"`
	SourceVersion string  `json:"source_version"`
	Status        string  `json:"status"`
	FirstSeen     string  `json:"first_seen"`
	LastSeen      string  `json:"last_seen"`
	MissingSince  string  `json:"missing_since"`
	RemovedAt     string  `json:"removed_at"`
	RemovalAction string  `json:"removal_action"`
	RestoredAt    string  `json:"restored_at"`
}

// rangeSet is one provider's ranges as the import writes them: the rows that parse, how many
// entries did not, the first of those in words, and the hash of what the batch gave.
type rangeSet struct {
	provider string
	rows     []rangeRow
	skipped  int
	firstBad string
	hash     string
}

// dateLayout is the day resolution of the documents' lifecycle dates.
const dateLayout = "2006-01-02"

// checkRange says why an entry cannot be stored ("" when it can): its CIDR must be a block
// Postgres's cidr takes (no host bits set, no zone) and each of its dates a day.
func checkRange(r source.Range) string {
	p, err := netip.ParsePrefix(r.CIDR)
	if err != nil || p != p.Masked() {
		return fmt.Sprintf("%q is not a CIDR block", r.CIDR)
	}
	for _, d := range []string{r.FirstSeen, r.LastSeen, r.MissingSince, r.RemovedAt, r.RestoredAt} {
		if d == "" {
			continue
		}
		if _, err := time.Parse(dateLayout, d); err != nil {
			return fmt.Sprintf("%q has the date %q, which is not a day", r.CIDR, d)
		}
	}
	return ""
}

// prepareRanges reads each record's ranges out of the batch (a record with none has an empty
// set) and gives the warnings for the entries it skips: one per provider.
func prepareRanges(b source.Batch) ([]rangeSet, []string, error) {
	sets := make([]rangeSet, 0, len(b.Records))
	var warnings []string
	for _, rec := range b.Records {
		given := b.Ranges[rec.Key]
		if given == nil {
			given = []source.Range{}
		}
		raw, err := json.Marshal(given)
		if err != nil {
			return nil, nil, fmt.Errorf("provider %q: the address ranges: %w", rec.Key, err)
		}
		sum := sha256.Sum256(raw)
		set := rangeSet{provider: rec.Key, rows: make([]rangeRow, 0, len(given)), hash: hex.EncodeToString(sum[:])}
		for i, r := range given {
			if why := checkRange(r); why != "" {
				if set.skipped == 0 {
					set.firstBad = fmt.Sprintf("service %q: %s", r.Service, why)
				}
				set.skipped++
				continue
			}
			set.rows = append(set.rows, rangeRow{Ord: i, Service: r.Service, CIDR: r.CIDR, Region: r.Region, FeedTag: r.FeedTag,
				Confidence: r.Confidence, Note: r.Note, Source: r.Source, Collector: r.Collector, SourceURL: r.SourceURL,
				SourceVersion: r.SourceVersion, Status: r.Status, FirstSeen: r.FirstSeen, LastSeen: r.LastSeen,
				MissingSince: r.MissingSince, RemovedAt: r.RemovedAt, RemovalAction: r.RemovalAction, RestoredAt: r.RestoredAt})
		}
		if set.skipped > 0 {
			warnings = append(warnings, fmt.Sprintf("provider %q: %d address ranges skipped (the first: %s)", rec.Key, set.skipped, set.firstBad))
		}
		sets = append(sets, set)
	}
	return sets, warnings, nil
}

// rangesResult says what an import did to the ranges.
type rangesResult struct {
	providers, rows, skipped int
}

// writeRanges writes the sets whose hash differs from the stored one (or that have none): the
// provider's rows are deleted and its new ones inserted in one statement. It runs in the
// import's transaction, after the records are written (a set references its record; a record
// the import removed took its set and rows with it).
func writeRanges(ctx context.Context, q *dbq.Queries, sets []rangeSet) (rangesResult, error) {
	stored, err := q.RangeSetHashes(ctx)
	if err != nil {
		return rangesResult{}, db.CleanError(err)
	}
	have := make(map[string]string, len(stored))
	for _, s := range stored {
		have[s.Provider] = s.RangesHash
	}
	var res rangesResult
	for _, s := range sets {
		res.skipped += s.skipped
		if h, ok := have[s.provider]; ok && h == s.hash {
			continue
		}
		if err := q.UpsertRangeSet(ctx, dbq.UpsertRangeSetParams{Provider: s.provider, RangesHash: s.hash, Skipped: int32(s.skipped)}); err != nil {
			return rangesResult{}, fmt.Errorf("provider %q: %w", s.provider, db.CleanError(err))
		}
		if err := q.DeleteProviderRanges(ctx, s.provider); err != nil {
			return rangesResult{}, fmt.Errorf("provider %q: %w", s.provider, db.CleanError(err))
		}
		if len(s.rows) > 0 {
			rows, err := json.Marshal(s.rows)
			if err != nil {
				return rangesResult{}, fmt.Errorf("provider %q: %w", s.provider, err)
			}
			if err := q.InsertProviderRanges(ctx, dbq.InsertProviderRangesParams{Provider: s.provider, Rows: rows}); err != nil {
				return rangesResult{}, fmt.Errorf("provider %q: %w", s.provider, db.CleanError(err))
			}
		}
		res.providers++
		res.rows += len(s.rows)
	}
	return res, nil
}

// RangesMissing says whether a provider record of the registry has no stored ranges: it was
// imported before the import kept them, and the registry's run is to be imported again.
func (s *Store) RangesMissing(ctx context.Context) (bool, error) {
	n, err := s.q.RecordsWithoutRanges(ctx)
	return n > 0, db.CleanError(err)
}
