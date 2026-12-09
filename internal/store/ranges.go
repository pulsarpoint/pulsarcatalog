package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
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

// rangeSet is one provider's ranges as the import writes them: the rows, the hash of what the
// batch gave, and what the import could not take as written: the entries skipped (their CIDR
// does not parse), the dates stored empty (they do not parse; their range is kept) and the
// CIDRs with host bits set (stored as their block). first* name the first of each in words.
type rangeSet struct {
	provider                        string
	rows                            []rangeRow
	hash                            string
	skipped, dates, masked          int
	firstSkip, firstDate, firstMask string
}

// dateLayout is the day resolution of the documents' lifecycle dates (provider-recon's
// model.DateLayout).
const dateLayout = "2006-01-02"

// readRange turns an entry into its row. ok is false when its CIDR does not parse: only then is
// a range lost. A CIDR with host bits set is kept as its block (masked); a date that is not a
// day is stored empty and named in badDates. Losing a range is worse than losing a date.
func readRange(ord int, r source.Range) (row rangeRow, ok, masked bool, badDates []string) {
	p, err := netip.ParsePrefix(r.CIDR)
	if err != nil {
		return rangeRow{}, false, false, nil
	}
	row = rangeRow{Ord: ord, Service: r.Service, CIDR: p.Masked().String(), Region: r.Region, FeedTag: r.FeedTag,
		Confidence: r.Confidence, Note: r.Note, Source: r.Source, Collector: r.Collector, SourceURL: r.SourceURL,
		SourceVersion: r.SourceVersion, Status: r.Status, RemovalAction: r.RemovalAction}
	for _, d := range []struct {
		in  string
		out *string
	}{{r.FirstSeen, &row.FirstSeen}, {r.LastSeen, &row.LastSeen}, {r.MissingSince, &row.MissingSince},
		{r.RemovedAt, &row.RemovedAt}, {r.RestoredAt, &row.RestoredAt}} {
		if d.in == "" {
			continue
		}
		if _, err := time.Parse(dateLayout, d.in); err != nil {
			badDates = append(badDates, d.in)
			continue
		}
		*d.out = d.in
	}
	return row, true, p != p.Masked(), badDates
}

// prepareRanges reads each record's ranges out of the batch (a record the map does not name
// has an empty set; a batch without the map is refused) and gives the warnings for what it could
// not take as written: one per provider and kind.
func prepareRanges(b source.Batch) ([]rangeSet, []string, error) {
	if b.Ranges == nil {
		// a reader that gave no ranges at all; taken as "none" it would delete every stored range
		return nil, nil, errors.New("the batch carries no address ranges (a registry batch must have them, even empty)")
	}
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
			row, ok, masked, badDates := readRange(i, r)
			if !ok {
				if set.skipped == 0 {
					set.firstSkip = fmt.Sprintf("service %q, %q", r.Service, r.CIDR)
				}
				set.skipped++
				continue
			}
			if masked {
				if set.masked == 0 {
					set.firstMask = fmt.Sprintf("service %q, %q stored as %s", r.Service, r.CIDR, row.CIDR)
				}
				set.masked++
			}
			if len(badDates) > 0 {
				if set.dates == 0 {
					set.firstDate = fmt.Sprintf("service %q, %s: %q", r.Service, r.CIDR, badDates[0])
				}
				set.dates += len(badDates)
			}
			set.rows = append(set.rows, row)
		}
		if set.skipped > 0 {
			warnings = append(warnings, fmt.Sprintf("provider %q: %d address ranges skipped, their CIDR does not parse (the first: %s)",
				rec.Key, set.skipped, set.firstSkip))
		}
		if set.dates > 0 {
			warnings = append(warnings, fmt.Sprintf("provider %q: %d dates unreadable, stored empty and their ranges kept (the first: %s)",
				rec.Key, set.dates, set.firstDate))
		}
		if set.masked > 0 {
			warnings = append(warnings, fmt.Sprintf("provider %q: %d CIDR with host bits set, kept as its block (the first: %s)",
				rec.Key, set.masked, set.firstMask))
		}
		sets = append(sets, set)
	}
	return sets, warnings, nil
}

// rangesResult says what an import did to the ranges, and what of the batch's it could not take
// as written (every provider's, written or not).
type rangesResult struct {
	providers, rows        int
	skipped, dates, masked int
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
		res.dates += s.dates
		res.masked += s.masked
		if h, ok := have[s.provider]; ok && h == s.hash {
			continue
		}
		if err := q.UpsertRangeSet(ctx, dbq.UpsertRangeSetParams{Provider: s.provider, RangesHash: s.hash, Skipped: int32(s.skipped),
			DatesUnreadable: int32(s.dates), Masked: int32(s.masked)}); err != nil {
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

// RangeQuery is how a ranges search reads its text. Kind "address": an IP address, and Net is
// its host block (/32 or /128); "block": a CIDR block, Net with its host bits cleared; then a
// range matches when it overlaps Net: two blocks overlap only when one holds the other, so
// that is every range containing the address or the block, and every range inside the block
// (whose is it, and what of it is known). "text": a piece of a region or a feed tag, any case.
// "": no search.
type RangeQuery struct {
	Kind string `json:"kind"`
	Net  string `json:"net"`
	Text string `json:"-"`
}

// ReadRangeQuery reads a search's text (spaces around it are dropped).
func ReadRangeQuery(q string) RangeQuery {
	q = strings.TrimSpace(q)
	if q == "" {
		return RangeQuery{}
	}
	if a, err := netip.ParseAddr(q); err == nil {
		a = a.WithZone("").Unmap()
		return RangeQuery{Kind: "address", Net: netip.PrefixFrom(a, a.BitLen()).String()}
	}
	if p, err := netip.ParsePrefix(q); err == nil {
		return RangeQuery{Kind: "block", Net: p.Masked().String()}
	}
	return RangeQuery{Kind: "text", Text: q}
}

// RangeFilter is a ranges list's search (ReadRangeQuery), filters and sort; Provider is the
// search across providers' provider filter (a provider's own list names its provider apart).
// An empty text is off.
type RangeFilter struct {
	Query                             string
	Provider, Service, Status, Source string
	Sort                              string // "" (the block; with a block searched, the most specific first), "service", "first_seen", "last_seen" or "removed_at" (newest first)
}

func (f RangeFilter) check() error {
	for _, v := range []string{f.Provider, f.Service, f.Status, f.Source} {
		if v != "" && !providerValueRE.MatchString(v) {
			return ErrBadFilter
		}
	}
	switch f.Sort {
	case "", "service", "first_seen", "last_seen", "removed_at":
	default:
		return ErrBadFilter
	}
	return nil
}

// RangeRow is one address range with every field the document gives it; Provider is set in
// the search across providers.
type RangeRow struct {
	Provider      *ProviderRef `json:"provider,omitempty"`
	ServiceKey    string       `json:"service_key"`
	CIDR          string       `json:"cidr"`
	Region        string       `json:"region"`
	FeedTag       string       `json:"feed_tag"`
	Confidence    float64      `json:"confidence"`
	Note          string       `json:"note"`
	Source        string       `json:"source"`
	Collector     string       `json:"collector"`
	SourceURL     string       `json:"source_url"`
	SourceVersion string       `json:"source_version"`
	Status        string       `json:"status"`
	FirstSeen     string       `json:"first_seen"`
	LastSeen      string       `json:"last_seen"`
	MissingSince  string       `json:"missing_since"`
	RemovedAt     string       `json:"removed_at"`
	RemovalAction string       `json:"removal_action"`
	RestoredAt    string       `json:"restored_at"`
}

// RangeCounts counts ranges by status; Other is a status that is none of the three, which the
// document may carry and which is shown as it is.
type RangeCounts struct {
	Active  int `json:"active"`
	Missing int `json:"missing"`
	Removed int `json:"removed"`
	Other   int `json:"other"`
}

// RangeImport is what a provider's import could not take as written: entries skipped (no
// CIDR), dates stored empty, CIDRs stored as their block.
type RangeImport struct {
	Skipped         int `json:"skipped"`
	DatesUnreadable int `json:"dates_unreadable"`
	Masked          int `json:"masked"`
}

// ProviderName gives a provider's name, or ErrNotFound.
func (s *Store) ProviderName(ctx context.Context, slug string) (string, error) {
	n, err := s.q.ProviderDisplayName(ctx, slug)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return n, db.CleanError(err)
}

func rangeRowOf(r dbq.ListProviderRangesRow, p *ProviderRef) RangeRow {
	return RangeRow{Provider: p, ServiceKey: r.ServiceKey, CIDR: r.Cidr, Region: r.Region, FeedTag: r.FeedTag, Confidence: r.Confidence,
		Note: r.Note, Source: r.Source, Collector: r.Collector, SourceURL: r.SourceUrl, SourceVersion: r.SourceVersion,
		Status: r.Status, FirstSeen: r.FirstSeen, LastSeen: r.LastSeen, MissingSince: r.MissingSince, RemovedAt: r.RemovedAt,
		RemovalAction: r.RemovalAction, RestoredAt: r.RestoredAt}
}

// page cuts the one row past the page off and says whether it was there.
func page[T any](rows []T) ([]T, bool) {
	if len(rows) > PageSize {
		return rows[:PageSize], true
	}
	return rows, false
}

// ProviderRanges lists one page of a provider's ranges that match the filter (its Provider is
// not read); the bool says whether more pages follow. Searching, filtering, sorting and paging
// happen in SQL, a block through the GiST index.
func (s *Store) ProviderRanges(ctx context.Context, slug string, f RangeFilter, pageNo int64) ([]RangeRow, bool, error) {
	if err := f.check(); err != nil {
		return nil, false, err
	}
	rq := ReadRangeQuery(f.Query)
	limit, offset := int32(PageSize+1), int32((Page(pageNo)-1)*PageSize)
	var rows []dbq.ListProviderRangesRow
	if rq.Net != "" {
		got, err := s.q.ListProviderRangesInBlock(ctx, dbq.ListProviderRangesInBlockParams{Net: rq.Net, Provider: slug, Service: f.Service,
			Status: f.Status, Source: f.Source, Sort: f.Sort, PageLimit: limit, PageOffset: offset})
		if err != nil {
			return nil, false, db.CleanError(err)
		}
		for _, r := range got {
			rows = append(rows, dbq.ListProviderRangesRow(r))
		}
	} else {
		var err error
		if rows, err = s.q.ListProviderRanges(ctx, dbq.ListProviderRangesParams{Provider: slug, Service: f.Service, Status: f.Status,
			Source: f.Source, Search: rq.Text, Sort: f.Sort, PageLimit: limit, PageOffset: offset}); err != nil {
			return nil, false, db.CleanError(err)
		}
	}
	rows, more := page(rows)
	out := make([]RangeRow, len(rows))
	for i, r := range rows {
		out[i] = rangeRowOf(r, nil)
	}
	return out, more, nil
}

// CountProviderRanges is the number of a provider's ranges that match the filter.
func (s *Store) CountProviderRanges(ctx context.Context, slug string, f RangeFilter) (int64, error) {
	if err := f.check(); err != nil {
		return 0, err
	}
	rq := ReadRangeQuery(f.Query)
	var n int64
	var err error
	if rq.Net != "" {
		n, err = s.q.CountProviderRangesInBlock(ctx, dbq.CountProviderRangesInBlockParams{Net: rq.Net, Provider: slug, Service: f.Service,
			Status: f.Status, Source: f.Source})
	} else {
		n, err = s.q.CountProviderRanges(ctx, dbq.CountProviderRangesParams{Provider: slug, Service: f.Service, Status: f.Status,
			Source: f.Source, Search: rq.Text})
	}
	return n, db.CleanError(err)
}

// ProviderRangeTotals counts a provider's ranges by status, whatever the filter, and says what
// its import could not take as written (zeros when it has no stored ranges).
func (s *Store) ProviderRangeTotals(ctx context.Context, slug string) (RangeCounts, RangeImport, error) {
	t, err := s.q.ProviderRangeTotals(ctx, slug)
	if errors.Is(err, sql.ErrNoRows) {
		return RangeCounts{}, RangeImport{}, nil
	}
	if err != nil {
		return RangeCounts{}, RangeImport{}, db.CleanError(err)
	}
	return RangeCounts{Active: int(t.Active), Missing: int(t.Missing), Removed: int(t.Removed), Other: int(t.Other)},
		RangeImport{Skipped: int(t.Skipped), DatesUnreadable: int(t.DatesUnreadable), Masked: int(t.Masked)}, nil
}

// ProviderRangeFilters gives the service keys that have ranges and the sources the ranges name.
func (s *Store) ProviderRangeFilters(ctx context.Context, slug string) (services, sources []string, err error) {
	svc, err := s.q.ProviderRangeServices(ctx, slug)
	if err != nil {
		return nil, nil, db.CleanError(err)
	}
	services = make([]string, len(svc))
	for i, r := range svc {
		services[i] = r.ServiceKey
	}
	sources, err = s.q.ProviderRangeSources(ctx, slug)
	return services, sources, db.CleanError(err)
}

// serviceRanges is a service key's stored ranges by status and the collectors of its active ones.
type serviceRanges struct {
	counts RangeCounts
	feeds  []string
}

// rangesByService counts a provider's ranges by service key and status.
func (s *Store) rangesByService(ctx context.Context, slug string) (map[string]serviceRanges, error) {
	rows, err := s.q.ProviderRangeServices(ctx, slug)
	if err != nil {
		return nil, db.CleanError(err)
	}
	out := make(map[string]serviceRanges, len(rows))
	for _, r := range rows {
		out[r.ServiceKey] = serviceRanges{counts: RangeCounts{Active: int(r.Active), Missing: int(r.Missing), Removed: int(r.Removed),
			Other: int(r.Other)}, feeds: strs(r.Feeds)}
	}
	return out, nil
}

// SearchRanges lists one page of every provider's ranges that match the search; with an
// address or a block, and no other sort, the most specific ranges come first. The bool says
// whether more pages follow.
func (s *Store) SearchRanges(ctx context.Context, f RangeFilter, pageNo int64) ([]RangeRow, bool, error) {
	if err := f.check(); err != nil {
		return nil, false, err
	}
	rq := ReadRangeQuery(f.Query)
	limit, offset := int32(PageSize+1), int32((Page(pageNo)-1)*PageSize)
	var rows []dbq.SearchRangesRow
	if rq.Net != "" {
		got, err := s.q.SearchRangesInBlock(ctx, dbq.SearchRangesInBlockParams{Net: rq.Net, Provider: f.Provider, Service: f.Service,
			Status: f.Status, Source: f.Source, Sort: f.Sort, PageLimit: limit, PageOffset: offset})
		if err != nil {
			return nil, false, db.CleanError(err)
		}
		for _, r := range got {
			rows = append(rows, dbq.SearchRangesRow(r))
		}
	} else {
		var err error
		if rows, err = s.q.SearchRanges(ctx, dbq.SearchRangesParams{Provider: f.Provider, Service: f.Service, Status: f.Status,
			Source: f.Source, Search: rq.Text, Sort: f.Sort, PageLimit: limit, PageOffset: offset}); err != nil {
			return nil, false, db.CleanError(err)
		}
	}
	rows, more := page(rows)
	out := make([]RangeRow, len(rows))
	for i, r := range rows {
		out[i] = rangeRowOf(dbq.ListProviderRangesRow{Ord: r.Ord, ServiceKey: r.ServiceKey, Cidr: r.Cidr, Region: r.Region,
			FeedTag: r.FeedTag, Confidence: r.Confidence, Note: r.Note, Source: r.Source, Collector: r.Collector, SourceUrl: r.SourceUrl,
			SourceVersion: r.SourceVersion, Status: r.Status, FirstSeen: r.FirstSeen, LastSeen: r.LastSeen, MissingSince: r.MissingSince,
			RemovedAt: r.RemovedAt, RemovalAction: r.RemovalAction, RestoredAt: r.RestoredAt},
			&ProviderRef{Slug: r.Provider, Name: r.ProviderName})
	}
	return out, more, nil
}

// CountSearchRanges is the number of ranges that match the search.
func (s *Store) CountSearchRanges(ctx context.Context, f RangeFilter) (int64, error) {
	if err := f.check(); err != nil {
		return 0, err
	}
	rq := ReadRangeQuery(f.Query)
	var n int64
	var err error
	if rq.Net != "" {
		n, err = s.q.CountSearchRangesInBlock(ctx, dbq.CountSearchRangesInBlockParams{Net: rq.Net, Provider: f.Provider, Service: f.Service,
			Status: f.Status, Source: f.Source})
	} else {
		n, err = s.q.CountSearchRanges(ctx, dbq.CountSearchRangesParams{Provider: f.Provider, Service: f.Service, Status: f.Status,
			Source: f.Source, Search: rq.Text})
	}
	return n, db.CleanError(err)
}

// RangeTotals counts every provider's ranges by status.
func (s *Store) RangeTotals(ctx context.Context) (RangeCounts, error) {
	t, err := s.q.RangeTotals(ctx)
	if err != nil {
		return RangeCounts{}, db.CleanError(err)
	}
	return RangeCounts{Active: int(t.Active), Missing: int(t.Missing), Removed: int(t.Removed), Other: int(t.Other)}, nil
}

// RangeSearchFilters gives the search's filter values: the providers that have ranges, by
// name, and every service key and source some range has.
func (s *Store) RangeSearchFilters(ctx context.Context) (provs []ProviderRef, services, sources []string, err error) {
	rows, err := s.q.RangeProviders(ctx)
	if err != nil {
		return nil, nil, nil, db.CleanError(err)
	}
	provs = make([]ProviderRef, len(rows))
	for i, r := range rows {
		provs[i] = ProviderRef{Slug: r.Slug, Name: r.DisplayName}
	}
	if services, err = s.q.RangeServiceKeys(ctx); err != nil {
		return nil, nil, nil, db.CleanError(err)
	}
	sources, err = s.q.RangeSources(ctx)
	return provs, services, sources, db.CleanError(err)
}
