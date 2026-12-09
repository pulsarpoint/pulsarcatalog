// Package store is PulsarCatalog's access to its Postgres tables.
package store

import (
	"database/sql"
	"errors"
	"math"

	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
)

// ErrNotFound is returned when a row asked for by its id does not exist.
var ErrNotFound = errors.New("not found")

// PageSize is the number of rows of a list page.
const PageSize = 50

// lockCatalogue is the advisory transaction lock an import and a merge both take, so the
// two never run at the same time.
const lockCatalogue = 7050201

// Store reads and writes the catalogue's tables.
type Store struct {
	db *sql.DB
	q  *dbq.Queries

	// beforeDetections, when set (only by tests), is called inside a merge's transaction
	// before the detections are written; its error fails the merge.
	beforeDetections func() error

	// beforeExportMarks, when set (only by tests), is called inside ExportLocal between
	// reading source_records and reading local_marks to verify snapshot isolation.
	beforeExportMarks func()
}

// New returns a Store on the pool.
func New(d *sql.DB) *Store { return &Store{db: d, q: dbq.New(d)} }

// Page turns a requested page number into one that is safe to use: below 1 or so large that
// its offset would not fit an int32 it is the first page. The comparison does not multiply,
// so a huge page cannot overflow.
func Page(page int64) int64 {
	if page < 1 || page-1 > math.MaxInt32/PageSize {
		return 1
	}
	return page
}
