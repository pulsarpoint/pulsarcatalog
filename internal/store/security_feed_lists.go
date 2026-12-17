package store

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
)

// The security lists' tables (GET /api/security-lists and /api/security-lists/{key}): the rows of
// the CVE list, the NVD, CISA KEV, EPSS and the three exploit lists, searched, filtered by
// facets, sorted by one or two columns and paged. Display only. The statements, and how each
// order is read, are in internal/db/queries/security_feed_lists.sql.

// FeedListKeys are the lists in the order the index shows them; "eol" has no table here (its
// page is the End of life list) and is only a row of the index.
var FeedListKeys = []string{"cvelist", "nvd", "kev", "epss", "exploitdb", "metasploit", "pocgithub", "eol"}

// feedDef describes one list: the columns it sorts by (the first is its default, newest or
// highest first) and its facets, in the order the page shows them.
type feedDef struct {
	sorts  []string
	facets []string
}

var feedDefs = map[string]feedDef{
	"cvelist":    {sorts: []string{"published_at", "id", "updated_at", "score"}, facets: []string{"state", "severity"}},
	"nvd":        {sorts: []string{"modified_at", "id", "score"}, facets: []string{"status", "severity"}},
	"kev":        {sorts: []string{"date_added", "id", "vendor", "product", "due_date"}, facets: []string{"ransomware"}},
	"epss":       {sorts: []string{"score", "id", "percentile"}, facets: []string{"band"}},
	"exploitdb":  {sorts: []string{"published", "id", "level"}, facets: []string{"level"}},
	"metasploit": {sorts: []string{"published", "id", "level"}, facets: []string{"level"}},
	"pocgithub":  {sorts: []string{"published", "id", "level"}, facets: []string{"level"}},
}

// feedSeverities are the severities a score has, the highest first.
var feedSeverities = []string{"critical", "high", "medium", "low", "none"}

// FeedListFacets are the facet names a list takes as query parameters; none for a key that is no
// table.
func FeedListFacets(key string) []string { return feedDefs[key].facets }

// FeedListQuery is a list's search, facets and order. An empty text, an empty facet and an empty
// sort are off (the list's default order); Dir and ThenDir are "", "asc" or "desc" ("" is the
// column's natural order: ascending for the id, vendor and product, else the highest or newest
// first).
type FeedListQuery struct {
	Q       string
	Sort    string
	Dir     string
	Then    string
	ThenDir string
	Facets  map[string][]string // a facet's chosen values: several are any of them
}

// FeedFacetCount is one value of a facet and how many rows of the whole list have it.
type FeedFacetCount struct {
	Value string `json:"value"`
	Count int64  `json:"count"`
}

// FeedListPage is one page of a list: Items is a slice of the list's row type, Total counts the
// rows that match, Facets counts the whole list.
type FeedListPage struct {
	Items   any
	HasMore bool
	Total   int64
	Facets  map[string][]FeedFacetCount
}

// FeedListSummary is one row of the index of the lists: how many rows the list has and the
// version and time of its last import (nil when it was never imported).
type FeedListSummary struct {
	Key        string     `json:"key"`
	Rows       int64      `json:"rows"`
	Version    string     `json:"version"`
	ImportedAt *time.Time `json:"imported_at"`
}

// The rows of each list, as the page shows them; a missing value is null.
type (
	CVEListRow struct {
		ID          string     `json:"id"`
		State       string     `json:"state"`
		PublishedAt *time.Time `json:"published_at"`
		UpdatedAt   *time.Time `json:"updated_at"`
		Assigner    string     `json:"assigner"`
		Severity    *string    `json:"severity"`
		Score       *float64   `json:"score"`
		Title       string     `json:"title"`
	}
	NVDListRow struct {
		ID          string     `json:"id"`
		Status      string     `json:"status"`
		ModifiedAt  *time.Time `json:"modified_at"`
		Severity    *string    `json:"severity"`
		Score       *float64   `json:"score"`
		CVSSVersion *string    `json:"cvss_version"`
	}
	KEVListRow struct {
		ID         string  `json:"id"`
		Vendor     string  `json:"vendor"`
		Product    string  `json:"product"`
		Name       string  `json:"name"`
		DateAdded  string  `json:"date_added"`
		DueDate    *string `json:"due_date"`
		Ransomware bool    `json:"ransomware"`
	}
	EPSSListRow struct {
		ID         string  `json:"id"`
		Score      float64 `json:"score"`
		Percentile float64 `json:"percentile"`
	}
	ExploitListRow struct {
		ID        string  `json:"id"`
		SourceID  string  `json:"source_id"`
		Title     string  `json:"title"`
		Published *string `json:"published"`
		Level     int     `json:"level"`
		URL       string  `json:"url"`
	}
)

// feedOrder is a checked query as the statements take it: the column and sign (-1 the highest
// first, 1 the lowest) of each level (second "" when there is none), whether it is the list's
// default order of one level (an index is walked), the CVE id prefix searched ("" none; none says
// the text can match no id), the text searched in a KEV list's names or an exploit list's titles,
// and the facets' chosen values.
type feedOrder struct {
	sort, second     string
	sign, secondSign int32
	byDefault        bool
	prefix           string
	none             bool
	text             string
	chosen           map[string][]string
}

func natural(col string) int32 {
	switch col {
	case "id", "vendor", "product":
		return 1
	}
	return -1
}

func signOf(dir, col string) (int32, bool) {
	switch dir {
	case "":
		return natural(col), true
	case "asc":
		return 1, true
	case "desc":
		return -1, true
	}
	return 0, false
}

// check judges a list's query. ErrBadFilter for a sort column the list does not have, a bad
// direction, a second level that is the first level's column, a facet value the list does not
// have, or a NUL character or bytes that are not UTF-8 in a text. An NVD status that is not present
// now is no error: no row matches it.
func (s *Store) feedCheck(ctx context.Context, key string, q FeedListQuery) (feedOrder, error) {
	d := feedDefs[key]
	var o feedOrder
	first := q.Sort
	if first == "" {
		first = d.sorts[0]
	}
	if !slices.Contains(d.sorts, first) {
		return o, ErrBadFilter
	}
	var ok bool
	if o.sign, ok = signOf(q.Dir, first); !ok {
		return o, ErrBadFilter
	}
	o.sort = first
	if _, ok = signOf(q.ThenDir, first); !ok {
		return o, ErrBadFilter
	}
	if q.Then != "" {
		if !slices.Contains(d.sorts, q.Then) || q.Then == first {
			return o, ErrBadFilter
		}
		o.second = q.Then
		o.secondSign, _ = signOf(q.ThenDir, q.Then)
	}
	o.byDefault = first == d.sorts[0] && o.sign == -1 && o.second == ""
	if strings.ContainsRune(q.Q, 0) || notUTF8(q.Q, q.Sort, q.Dir, q.Then, q.ThenDir) || len(q.Q) > maxTextBytes {
		return o, ErrBadFilter
	}
	text := strings.TrimSpace(q.Q)
	up := strings.ToUpper(text)
	switch {
	case key == "kev":
		o.text = text
	case feedIsExploits(key) && !strings.HasPrefix(up, "CVE-") && !cveYearRE.MatchString(up):
		o.text = text // an exploit list searches any text that is no id in the titles
	default:
		o.prefix, o.none = feedIDText(text)
	}
	// the facets: the values the list has, none repeated, in the order the list offers them
	o.chosen = map[string][]string{}
	for _, name := range d.facets {
		vals := q.Facets[name]
		if len(vals) == 0 {
			continue
		}
		if len(vals) > maxFacetValues || slices.ContainsFunc(vals, func(v string) bool { return len(v) > maxTextBytes }) {
			return o, ErrBadFilter
		}
		if notUTF8(vals...) || slices.ContainsFunc(vals, func(v string) bool { return strings.ContainsRune(v, 0) }) {
			return o, ErrBadFilter
		}
		offered, err := s.feedFacetValues(ctx, key, name)
		if err != nil {
			return o, err
		}
		if name != "status" { // the statuses are what the import brought: one that is not present now is no error
			for _, v := range vals {
				if !slices.Contains(offered, v) {
					return o, ErrBadFilter
				}
			}
		}
		for _, v := range offered {
			if slices.Contains(vals, v) {
				o.chosen[name] = append(o.chosen[name], v)
			}
		}
		if len(o.chosen[name]) == 0 { // only values that are not present: no row matches (not every row)
			o.none = true
		}
	}
	return o, nil
}

// feedIDText reads a search text as a CVE id: trimmed and upper-cased, "2024-63" becomes
// "CVE-2024-63", a text every id starts with ("", "C" up to "CVE-") is no condition (prefix "",
// none false) and any other text that is not the beginning of an id is none.
func feedIDText(text string) (prefix string, none bool) {
	q := strings.ToUpper(strings.TrimSpace(text))
	if strings.HasPrefix("CVE-", q) {
		return "", false
	}
	if cveYearRE.MatchString(q) {
		q = "CVE-" + q
	}
	if !cvePrefixRE.MatchString(q) {
		return "", true
	}
	return q, false
}

// feedFacetValues are the values of a facet a query may choose.
func (s *Store) feedFacetValues(ctx context.Context, key, facet string) ([]string, error) {
	switch facet {
	case "state":
		return []string{"published", "rejected"}, nil
	case "severity":
		return feedSeverities, nil
	case "ransomware":
		return []string{"known", "unknown"}, nil
	case "band":
		return []string{"50", "10", "1", "0"}, nil
	case "level":
		return []string{"1", "2", "3"}, nil
	}
	f, err := s.feedFacets(ctx, key) // status: the statuses present
	if err != nil {
		return nil, err
	}
	var out []string
	for _, c := range f.facets["status"] {
		out = append(out, c.Value)
	}
	return out, nil
}

// feedFacetSet is a list's facets (counted over the whole list) and its row count.
type feedFacetSet struct {
	total  int64
	facets map[string][]FeedFacetCount
}

// feedCache keeps the facets and totals of the three big lists (about 450 thousand rows each: a
// count of them reads the table) per imported version, and for at most five minutes, so that a page
// of a list counts nothing it counted before. A list that was never imported (no sec_feeds row) is
// never kept. Each list has its own count lock: a cold count of the CVE list holds up no other list,
// and two requests that find one list cold count it once. mu guards the maps only, never a count.
type feedCache struct {
	mu    sync.Mutex
	m     map[string]feedCached
	locks map[string]chan struct{}
}

type feedCached struct {
	stamp string
	at    time.Time
	set   feedFacetSet
}

// feedCacheTTL is how long counts are kept at most: an import that failed half-way changes rows
// without changing the stamp.
const feedCacheTTL = 5 * time.Minute

// feedStamp is what changes when a list is imported again: its version and the time.
func (s *Store) feedStamp(ctx context.Context, key string) (string, error) {
	f, ok, err := s.SecFeed(ctx, key)
	if err != nil || !ok {
		return "", err
	}
	return f.Version + "|" + strconv.FormatInt(f.ImportedAt.UnixMilli(), 10), nil
}

// kept is the list's cached set when it is of this stamp and not expired.
func (c *feedCache) kept(key, stamp string, now time.Time) (feedFacetSet, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if ok && e.stamp == stamp && now.Sub(e.at) < feedCacheTTL {
		return e.set, true
	}
	return feedFacetSet{}, false
}

// lock takes the list's count lock, or gives up when the request ends first; unlock is nil then.
func (c *feedCache) lock(ctx context.Context, key string) (unlock func(), err error) {
	c.mu.Lock()
	if c.locks == nil {
		c.locks = map[string]chan struct{}{}
	}
	l, ok := c.locks[key]
	if !ok {
		l = make(chan struct{}, 1)
		c.locks[key] = l
	}
	c.mu.Unlock()
	select {
	case l <- struct{}{}:
		return func() { <-l }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// feedFacets counts a list's facets and rows, of the big lists once per imported version (and
// again after five minutes). A count that fails (the request ended, say) is not kept.
func (s *Store) feedFacets(ctx context.Context, key string) (feedFacetSet, error) {
	big := key == "cvelist" || key == "nvd" || key == "epss"
	stamp := ""
	if big && s.feeds != nil {
		var err error
		if stamp, err = s.feedStamp(ctx, key); err != nil {
			return feedFacetSet{}, err
		}
		if stamp != "" {
			if set, ok := s.feeds.kept(key, stamp, s.now()); ok {
				return set, nil
			}
			unlock, err := s.feeds.lock(ctx, key)
			if err != nil {
				return feedFacetSet{}, err
			}
			defer unlock()
			if set, ok := s.feeds.kept(key, stamp, s.now()); ok { // counted while this request waited
				return set, nil
			}
		}
	}
	if s.beforeFeedCount != nil {
		s.beforeFeedCount(key)
	}
	set, err := s.countFeed(ctx, key)
	if err != nil {
		return set, err
	}
	if stamp != "" {
		s.feeds.mu.Lock()
		if s.feeds.m == nil {
			s.feeds.m = map[string]feedCached{}
		}
		s.feeds.m[key] = feedCached{stamp, s.now(), set}
		s.feeds.mu.Unlock()
	}
	return set, nil
}

// counts turns grouped counts into a facet's values in the given order, with 0 for a value
// that has no row; with all false only the values present, as given.
func counts(order []string, got map[string]int64, all bool) []FeedFacetCount {
	out := []FeedFacetCount{}
	for _, v := range order {
		if n, ok := got[v]; ok || all {
			out = append(out, FeedFacetCount{v, n})
		}
	}
	return out
}

func (s *Store) countFeed(ctx context.Context, key string) (feedFacetSet, error) {
	set := feedFacetSet{facets: map[string][]FeedFacetCount{}}
	var err error
	switch key {
	case "cvelist":
		if set.total, err = s.q.FeedCVEsTotal(ctx); err != nil {
			break
		}
		var st []dbq.FeedCVEsStatesRow
		var sv []dbq.FeedCVEsSeveritiesRow
		if st, err = s.q.FeedCVEsStates(ctx); err != nil {
			break
		}
		if sv, err = s.q.FeedCVEsSeverities(ctx); err != nil {
			break
		}
		a, b := map[string]int64{}, map[string]int64{}
		for _, r := range st {
			a[r.Value] = r.N
		}
		for _, r := range sv {
			b[r.Value] = r.N
		}
		set.facets["state"] = counts([]string{"published", "rejected"}, a, true)
		set.facets["severity"] = counts(feedSeverities, b, true)
	case "nvd":
		if set.total, err = s.q.FeedNVDTotal(ctx); err != nil {
			break
		}
		var st []dbq.FeedNVDStatusesRow
		var sv []dbq.FeedNVDSeveritiesRow
		if st, err = s.q.FeedNVDStatuses(ctx); err != nil {
			break
		}
		if sv, err = s.q.FeedNVDSeverities(ctx); err != nil {
			break
		}
		a, b := map[string]int64{}, map[string]int64{}
		var names []string
		for _, r := range st {
			a[r.Value] = r.N
			names = append(names, r.Value)
		}
		slices.Sort(names)
		for _, r := range sv {
			b[r.Value] = r.N
		}
		set.facets["status"] = counts(names, a, false)
		set.facets["severity"] = counts(feedSeverities, b, true)
	case "kev":
		var rs []dbq.FeedKEVRansomwareRow
		if rs, err = s.q.FeedKEVRansomware(ctx); err != nil {
			break
		}
		a := map[string]int64{}
		for _, r := range rs {
			a[r.Value] = r.N
			set.total += r.N
		}
		set.facets["ransomware"] = counts([]string{"known", "unknown"}, a, true)
	case "epss":
		if set.total, err = s.q.FeedEPSSTotal(ctx); err != nil {
			break
		}
		var rs []dbq.FeedEPSSBandsRow
		if rs, err = s.q.FeedEPSSBands(ctx); err != nil {
			break
		}
		a := map[string]int64{}
		for _, r := range rs {
			a[strconv.Itoa(int(r.Value))] = r.N
		}
		set.facets["band"] = counts([]string{"50", "10", "1", "0"}, a, true)
	default: // an exploit list
		var rs []dbq.FeedExploitLevelsRow
		if rs, err = s.q.FeedExploitLevels(ctx, key); err != nil {
			break
		}
		a := map[string]int64{}
		for _, r := range rs {
			a[strconv.Itoa(int(r.Value))] = r.N
			set.total += r.N
		}
		set.facets["level"] = counts([]string{"1", "2", "3"}, a, false)
	}
	return set, db.CleanError(err)
}

func jsonArray(v []string) json.RawMessage {
	b, _ := json.Marshal(append([]string{}, v...))
	return b
}

func jsonInts(v []string) json.RawMessage {
	out := []int{}
	for _, x := range v {
		n, _ := strconv.Atoi(x)
		out = append(out, n)
	}
	b, _ := json.Marshal(out)
	return b
}

// FeedList reads one page of a list's table. ErrNotFound for a key that is no table (an unknown
// key, or "eol"), ErrBadFilter for a value outside the list's (see FeedListQuery).
func (s *Store) FeedList(ctx context.Context, key string, q FeedListQuery, pageNo int64) (FeedListPage, error) {
	if _, ok := feedDefs[key]; !ok {
		return FeedListPage{}, ErrNotFound
	}
	o, err := s.feedCheck(ctx, key, q)
	if err != nil {
		return FeedListPage{}, err
	}
	whole, err := s.feedFacets(ctx, key)
	if err != nil {
		return FeedListPage{}, err
	}
	page := FeedListPage{Facets: whole.facets, Items: emptyFeedRows(key)}
	if o.none {
		return page, nil
	}
	limit, offset := int32(PageSize+1), int32((Page(pageNo)-1)*PageSize)
	switch key {
	case "cvelist":
		page.Items, page.HasMore, page.Total, err = s.cveListPage(ctx, o, whole, limit, offset)
	case "nvd":
		page.Items, page.HasMore, page.Total, err = s.nvdListPage(ctx, o, whole, limit, offset)
	case "kev":
		page.Items, page.HasMore, page.Total, err = s.kevListPage(ctx, o, whole, limit, offset)
	case "epss":
		page.Items, page.HasMore, page.Total, err = s.epssListPage(ctx, o, whole, limit, offset)
	default:
		page.Items, page.HasMore, page.Total, err = s.exploitListPage(ctx, key, o, whole, limit, offset)
	}
	if err != nil {
		return FeedListPage{}, db.CleanError(err)
	}
	return page, nil
}

func feedIsExploits(key string) bool {
	return key == "exploitdb" || key == "metasploit" || key == "pocgithub"
}

func emptyFeedRows(key string) any {
	switch key {
	case "cvelist":
		return []CVEListRow{}
	case "nvd":
		return []NVDListRow{}
	case "kev":
		return []KEVListRow{}
	case "epss":
		return []EPSSListRow{}
	}
	return []ExploitListRow{}
}

// unfiltered says that no facet is chosen and no text is searched: the list's own row count.
func (o feedOrder) unfiltered() bool {
	return len(o.chosen) == 0 && o.prefix == "" && o.text == ""
}

// feedRows turns a statement's rows into the list's rows and says whether a page follows the
// one kept (the statement reads one row more than a page).
func feedRows[A, B any](in []A, f func(A) (B, error)) ([]B, bool, error) {
	more := len(in) > PageSize
	if more {
		in = in[:PageSize]
	}
	out := make([]B, 0, len(in))
	for _, r := range in {
		b, err := f(r)
		if err != nil {
			return nil, false, err
		}
		out = append(out, b)
	}
	return out, more, nil
}

// feedTotal is the number of rows that match: the whole list's count when nothing is chosen,
// else the count statement's.
func (o feedOrder) feedTotal(whole feedFacetSet, count func() (int64, error)) (int64, error) {
	if o.unfiltered() {
		return whole.total, nil
	}
	return count()
}

func (s *Store) cveListPage(ctx context.Context, o feedOrder, whole feedFacetSet, limit, offset int32) (any, bool, int64, error) {
	states, sev := jsonArray(o.chosen["state"]), jsonArray(o.chosen["severity"])
	conv := func(r dbq.FeedCVEsListRow) (CVEListRow, error) {
		score, err := decimal(r.Score)
		return CVEListRow{ID: r.ID, State: r.State, PublishedAt: timeOf(r.PublishedAt), UpdatedAt: timeOf(r.UpdatedAt), Assigner: r.Assigner,
			Severity: nonEmpty(r.Severity), Score: score, Title: r.Title}, err
	}
	var items []CVEListRow
	var more bool
	var err error
	switch {
	case o.prefix != "":
		var got []dbq.FeedCVEsListByPrefixRow
		if got, err = s.q.FeedCVEsListByPrefix(ctx, dbq.FeedCVEsListByPrefixParams{IDFrom: o.prefix, IDTo: prefixEnd(o.prefix), States: states, Severities: sev,
			Sort: o.sort, Sign: o.sign, Second: o.second, Secondsign: o.secondSign, PageLimit: limit, PageOffset: offset}); err == nil {
			items, more, err = feedRows(got, func(r dbq.FeedCVEsListByPrefixRow) (CVEListRow, error) { return conv(dbq.FeedCVEsListRow(r)) })
		}
	case o.byDefault:
		var got []dbq.FeedCVEsListWalkRow
		if got, err = s.q.FeedCVEsListWalk(ctx, dbq.FeedCVEsListWalkParams{States: states, Severities: sev, PageLimit: limit, PageOffset: offset}); err == nil {
			items, more, err = feedRows(got, func(r dbq.FeedCVEsListWalkRow) (CVEListRow, error) { return conv(dbq.FeedCVEsListRow(r)) })
		}
	default:
		var got []dbq.FeedCVEsListRow
		if got, err = s.q.FeedCVEsList(ctx, dbq.FeedCVEsListParams{States: states, Severities: sev,
			Sort: o.sort, Sign: o.sign, Second: o.second, Secondsign: o.secondSign, PageLimit: limit, PageOffset: offset}); err == nil {
			items, more, err = feedRows(got, conv)
		}
	}
	if err != nil {
		return nil, false, 0, err
	}
	total, err := o.feedTotal(whole, func() (int64, error) {
		if o.prefix != "" {
			return s.q.FeedCVEsCountByPrefix(ctx, dbq.FeedCVEsCountByPrefixParams{IDFrom: o.prefix, IDTo: prefixEnd(o.prefix), States: states, Severities: sev})
		}
		return s.q.FeedCVEsCount(ctx, dbq.FeedCVEsCountParams{States: states, Severities: sev})
	})
	return items, more, total, err
}

func (s *Store) nvdListPage(ctx context.Context, o feedOrder, whole feedFacetSet, limit, offset int32) (any, bool, int64, error) {
	statuses, sev := jsonArray(o.chosen["status"]), jsonArray(o.chosen["severity"])
	conv := func(r dbq.FeedNVDListRow) (NVDListRow, error) {
		score, err := decimal(r.Score)
		return NVDListRow{ID: r.ID, Status: r.Status, ModifiedAt: timeOf(r.ModifiedAt), Severity: nonEmpty(r.Severity), Score: score,
			CVSSVersion: nonEmpty(r.CvssVersion)}, err
	}
	var items []NVDListRow
	var more bool
	var err error
	switch {
	case o.prefix != "":
		var got []dbq.FeedNVDListByPrefixRow
		if got, err = s.q.FeedNVDListByPrefix(ctx, dbq.FeedNVDListByPrefixParams{IDFrom: o.prefix, IDTo: prefixEnd(o.prefix), Statuses: statuses, Severities: sev,
			Sort: o.sort, Sign: o.sign, Second: o.second, Secondsign: o.secondSign, PageLimit: limit, PageOffset: offset}); err == nil {
			items, more, err = feedRows(got, func(r dbq.FeedNVDListByPrefixRow) (NVDListRow, error) { return conv(dbq.FeedNVDListRow(r)) })
		}
	case o.byDefault:
		var got []dbq.FeedNVDListWalkRow
		if got, err = s.q.FeedNVDListWalk(ctx, dbq.FeedNVDListWalkParams{Statuses: statuses, Severities: sev, PageLimit: limit, PageOffset: offset}); err == nil {
			items, more, err = feedRows(got, func(r dbq.FeedNVDListWalkRow) (NVDListRow, error) { return conv(dbq.FeedNVDListRow(r)) })
		}
	default:
		var got []dbq.FeedNVDListRow
		if got, err = s.q.FeedNVDList(ctx, dbq.FeedNVDListParams{Statuses: statuses, Severities: sev,
			Sort: o.sort, Sign: o.sign, Second: o.second, Secondsign: o.secondSign, PageLimit: limit, PageOffset: offset}); err == nil {
			items, more, err = feedRows(got, conv)
		}
	}
	if err != nil {
		return nil, false, 0, err
	}
	total, err := o.feedTotal(whole, func() (int64, error) {
		if o.prefix != "" {
			return s.q.FeedNVDCountByPrefix(ctx, dbq.FeedNVDCountByPrefixParams{IDFrom: o.prefix, IDTo: prefixEnd(o.prefix), Statuses: statuses, Severities: sev})
		}
		return s.q.FeedNVDCount(ctx, dbq.FeedNVDCountParams{Statuses: statuses, Severities: sev})
	})
	return items, more, total, err
}

func (s *Store) kevListPage(ctx context.Context, o feedOrder, whole feedFacetSet, limit, offset int32) (any, bool, int64, error) {
	ransom := jsonArray(o.chosen["ransomware"])
	got, err := s.q.FeedKEVList(ctx, dbq.FeedKEVListParams{Ransomware: ransom, Q: o.text,
		Sort: o.sort, Sign: o.sign, Second: o.second, Secondsign: o.secondSign, PageLimit: limit, PageOffset: offset})
	if err != nil {
		return nil, false, 0, err
	}
	items, more, err := feedRows(got, func(r dbq.FeedKEVListRow) (KEVListRow, error) {
		return KEVListRow{ID: r.ID, Vendor: r.Vendor, Product: r.Product, Name: r.Name, DateAdded: r.DateAdded, DueDate: nonEmpty(r.DueDate), Ransomware: r.Ransomware}, nil
	})
	if err != nil {
		return nil, false, 0, err
	}
	total, err := o.feedTotal(whole, func() (int64, error) {
		return s.q.FeedKEVCount(ctx, dbq.FeedKEVCountParams{Ransomware: ransom, Q: o.text})
	})
	return items, more, total, err
}

func (s *Store) epssListPage(ctx context.Context, o feedOrder, whole feedFacetSet, limit, offset int32) (any, bool, int64, error) {
	bands := jsonInts(o.chosen["band"])
	conv := func(r dbq.FeedEPSSListRow) (EPSSListRow, error) {
		score, err := strconv.ParseFloat(r.Score, 64)
		if err != nil {
			return EPSSListRow{}, err
		}
		pct, err := strconv.ParseFloat(r.Percentile, 64)
		return EPSSListRow{ID: r.ID, Score: score, Percentile: pct}, err
	}
	var items []EPSSListRow
	var more bool
	var err error
	switch {
	case o.prefix != "":
		var got []dbq.FeedEPSSListByPrefixRow
		if got, err = s.q.FeedEPSSListByPrefix(ctx, dbq.FeedEPSSListByPrefixParams{IDFrom: o.prefix, IDTo: prefixEnd(o.prefix), Bands: bands,
			Sort: o.sort, Sign: o.sign, Second: o.second, Secondsign: o.secondSign, PageLimit: limit, PageOffset: offset}); err == nil {
			items, more, err = feedRows(got, func(r dbq.FeedEPSSListByPrefixRow) (EPSSListRow, error) { return conv(dbq.FeedEPSSListRow(r)) })
		}
	case o.byDefault:
		var got []dbq.FeedEPSSListWalkRow
		if got, err = s.q.FeedEPSSListWalk(ctx, dbq.FeedEPSSListWalkParams{Bands: bands, PageLimit: limit, PageOffset: offset}); err == nil {
			items, more, err = feedRows(got, func(r dbq.FeedEPSSListWalkRow) (EPSSListRow, error) { return conv(dbq.FeedEPSSListRow(r)) })
		}
	default:
		var got []dbq.FeedEPSSListRow
		if got, err = s.q.FeedEPSSList(ctx, dbq.FeedEPSSListParams{Bands: bands,
			Sort: o.sort, Sign: o.sign, Second: o.second, Secondsign: o.secondSign, PageLimit: limit, PageOffset: offset}); err == nil {
			items, more, err = feedRows(got, conv)
		}
	}
	if err != nil {
		return nil, false, 0, err
	}
	total, err := o.feedTotal(whole, func() (int64, error) {
		if o.prefix != "" {
			return s.q.FeedEPSSCountByPrefix(ctx, dbq.FeedEPSSCountByPrefixParams{IDFrom: o.prefix, IDTo: prefixEnd(o.prefix), Bands: bands})
		}
		return s.q.FeedEPSSCount(ctx, bands)
	})
	return items, more, total, err
}

func (s *Store) exploitListPage(ctx context.Context, source string, o feedOrder, whole feedFacetSet, limit, offset int32) (any, bool, int64, error) {
	levels := jsonInts(o.chosen["level"])
	conv := func(r dbq.FeedExploitListRow) (ExploitListRow, error) {
		return ExploitListRow{ID: r.ID, SourceID: r.SourceID, Title: r.Title, Published: nonEmpty(r.Published), Level: int(r.Level), URL: r.Url}, nil
	}
	var items []ExploitListRow
	var more bool
	var err error
	switch {
	case o.prefix != "":
		var got []dbq.FeedExploitListByPrefixRow
		if got, err = s.q.FeedExploitListByPrefix(ctx, dbq.FeedExploitListByPrefixParams{Source: source, IDFrom: o.prefix, IDTo: prefixEnd(o.prefix), Levels: levels,
			Sort: o.sort, Sign: o.sign, Second: o.second, Secondsign: o.secondSign, PageLimit: limit, PageOffset: offset}); err == nil {
			items, more, err = feedRows(got, func(r dbq.FeedExploitListByPrefixRow) (ExploitListRow, error) { return conv(dbq.FeedExploitListRow(r)) })
		}
	case o.text != "":
		var got []dbq.FeedExploitListByTitleRow
		if got, err = s.q.FeedExploitListByTitle(ctx, dbq.FeedExploitListByTitleParams{Source: source, Q: o.text, Levels: levels,
			Sort: o.sort, Sign: o.sign, Second: o.second, Secondsign: o.secondSign, PageLimit: limit, PageOffset: offset}); err == nil {
			items, more, err = feedRows(got, func(r dbq.FeedExploitListByTitleRow) (ExploitListRow, error) { return conv(dbq.FeedExploitListRow(r)) })
		}
	default:
		var got []dbq.FeedExploitListRow
		if got, err = s.q.FeedExploitList(ctx, dbq.FeedExploitListParams{Source: source, Levels: levels,
			Sort: o.sort, Sign: o.sign, Second: o.second, Secondsign: o.secondSign, PageLimit: limit, PageOffset: offset}); err == nil {
			items, more, err = feedRows(got, conv)
		}
	}
	if err != nil {
		return nil, false, 0, err
	}
	total, err := o.feedTotal(whole, func() (int64, error) {
		switch {
		case o.prefix != "":
			return s.q.FeedExploitCountByPrefix(ctx, dbq.FeedExploitCountByPrefixParams{Source: source, IDFrom: o.prefix, IDTo: prefixEnd(o.prefix), Levels: levels})
		case o.text != "":
			return s.q.FeedExploitCountByTitle(ctx, dbq.FeedExploitCountByTitleParams{Source: source, Q: o.text, Levels: levels})
		}
		return s.q.FeedExploitCount(ctx, dbq.FeedExploitCountParams{Source: source, Levels: levels})
	})
	return items, more, total, err
}

// FeedLists is the index of the lists: for each key, in FeedListKeys order, its row count and the
// version and time of its last import.
func (s *Store) FeedLists(ctx context.Context) ([]FeedListSummary, error) {
	feeds, err := s.q.SecFeedsAll(ctx)
	if err != nil {
		return nil, db.CleanError(err)
	}
	totals, err := s.q.FeedTotals(ctx)
	if err != nil {
		return nil, db.CleanError(err)
	}
	out := make([]FeedListSummary, 0, len(FeedListKeys))
	for _, key := range FeedListKeys {
		r := FeedListSummary{Key: key}
		switch key {
		case "kev":
			r.Rows = totals.Kev
		case "eol":
			r.Rows = totals.Eol
		case "cvelist", "nvd", "epss":
			set, err := s.feedFacets(ctx, key)
			if err != nil {
				return nil, err
			}
			r.Rows = set.total
		default:
			if r.Rows, err = s.q.FeedExploitTotal(ctx, key); err != nil {
				return nil, db.CleanError(err)
			}
		}
		for _, f := range feeds {
			if f.Name == key {
				r.Version = f.Version
				t := f.ImportedAt.UTC()
				r.ImportedAt = &t
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// nonEmpty is a text, or nil when it is empty (a column that has no value is "" in the table).
func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
