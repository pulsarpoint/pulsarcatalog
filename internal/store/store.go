// Package store is PulsarCatalog's access to its Postgres tables.
package store

import (
	"database/sql"
	"errors"
	"math"
	"slices"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
)

// ErrNotFound is returned when a row asked for by its id does not exist.
var ErrNotFound = errors.New("not found")

// PageSize is the number of rows of a list page.
const PageSize = 50

// lockCatalogue is the advisory transaction lock an import and a merge both take, so the
// two never run at the same time.
const lockCatalogue = 7050201

// lockUnknownNamesClient is the class key for the 2-argument per-client advisory
// transaction lock in ReplaceUnknownNames so concurrent submissions from the same client
// never interleave DELETE and INSERT.
const lockUnknownNamesClient int32 = 7050203

// Store reads and writes the catalogue's tables.
type Store struct {
	db *sql.DB
	q  *dbq.Queries

	// feeds holds the facet counts of the big security lists (security_feed_lists.go); nil in a view.
	feeds *feedCache

	// beforeFeedCount, when set (only by tests), is called right before a list's facets are counted.
	beforeFeedCount func(key string)

	// clock tells the time to the parts that expire what they keep (the security lists' counts); nil is time.Now.
	clock func() time.Time

	// beforeDetections, when set (only by tests), is called inside a merge's transaction
	// before the detections are written; its error fails the merge.
	beforeDetections func() error

	// beforeExportMarks, when set (only by tests), is called inside ExportLocal between
	// reading source_records and reading local_marks to verify snapshot isolation.
	beforeExportMarks func()

	// beforeInsertUnknownNames, when set (only by tests), is called inside
	// ReplaceUnknownNames after DELETE and before INSERT for a client.
	beforeInsertUnknownNames func(client string)

	// beforeNucleiLock, when set (only by tests), is called inside WriteNucleiRead's transaction
	// right before it takes lockNuclei, to see what is left staged for the lock.
	beforeNucleiLock func(tx *sql.Tx)

	// nucleiReadTimeout, when set (only by tests), is the cap of each statement of an import
	// before lockNuclei; 0 is nucleiReadTimeoutDefault.
	nucleiReadTimeout time.Duration

	// nucleiWait is how long a write of the Nuclei templates waits for lockNuclei before it
	// answers ErrNucleiWriting, in nanoseconds; 0 is nucleiWaitDefault. SetNucleiWait shortens it
	// for tests, at any time: writes on other goroutines read it.
	nucleiWait atomic.Int64
}

// New returns a Store on the pool.
func New(d *sql.DB) *Store { return &Store{db: d, q: dbq.New(d), feeds: &feedCache{}} }

// SetClock sets the clock the store's caches expire by (the server's own, so that a test can move it). Call it
// before the store is used by other goroutines.
func (s *Store) SetClock(now func() time.Time) { s.clock = now }

func (s *Store) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

// The caps of a request's values: a search text, name or facet value is at most maxTextBytes bytes; a facet
// (or the vendor filter) takes at most maxFacetValues values.
const (
	maxTextBytes   = 200
	maxFacetValues = 20
)

// notUTF8 says whether any of the texts is not valid UTF-8, which Postgres refuses in a text.
func notUTF8(texts ...string) bool {
	return slices.ContainsFunc(texts, func(t string) bool { return !utf8.ValidString(t) })
}

// Page turns a requested page number into one that is safe to use: below 1 or so large that
// its offset would not fit an int32 it is the first page. The comparison does not multiply,
// so a huge page cannot overflow.
func Page(page int64) int64 {
	if page < 1 || page-1 > math.MaxInt32/PageSize {
		return 1
	}
	return page
}
