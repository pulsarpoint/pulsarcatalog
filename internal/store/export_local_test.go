package store

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
)

// Verifies that ExportLocal reads source_records and local_marks from one REPEATABLE READ
// snapshot: a concurrent edit committed between the two reads never yields the old document
// paired with the newly committed edit mark.
func TestExportLocalReadsOneConsistentSnapshot(t *testing.T) {
	ctx := t.Context()
	d, err := db.Open(ctx, dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	st := New(d)
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	v1, err := st.SaveNetworkService(ctx, "redis", local.NetworkService{
		Name:      "Redis",
		Category:  "cache_queue",
		Exposure:  "avoid_public",
		Summary:   "Version one summary.",
		NmapNames: []string{"redis"},
	}, true, "", "admin", now)
	if err != nil {
		t.Fatal(err)
	}

	var v2 NetworkServiceDetail
	var saveErr error
	st.beforeExportMarks = func() {
		v2, saveErr = st.SaveNetworkService(ctx, "redis", local.NetworkService{
			Name:      "Redis",
			Category:  "cache_queue",
			Exposure:  "avoid_public",
			Summary:   "Version two summary.",
			NmapNames: []string{"redis"},
		}, false, v1.Revision, "admin", now.Add(time.Minute))
	}

	exp, err := st.ExportLocal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if saveErr != nil {
		t.Fatalf("concurrent save failed: %v", saveErr)
	}
	if v2.EditMark == v1.EditMark {
		t.Fatalf("expected distinct marks: %q vs %q", v1.EditMark, v2.EditMark)
	}

	// Export must contain v1's document AND v1's mark (never v1's document with v2's mark).
	if !strings.Contains(string(exp.NetworkServices["redis"]), "Version one summary.") {
		t.Fatalf("exported document = %s, want version one", exp.NetworkServices["redis"])
	}
	if got := exp.NetworkServiceMarks["redis"]; got != v1.EditMark {
		t.Fatalf("exported mark = %q, want v1 mark %q (v2 mark was %q)", got, v1.EditMark, v2.EditMark)
	}

	// Writing that export into a checkout leaves Guard flagging the newer v2 edit.
	dir := t.TempDir()
	if err := local.WriteFolder(dir, exp); err != nil {
		t.Fatal(err)
	}
	st.beforeExportMarks = nil
	latest, err := st.ExportLocal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if unpulled := local.Guard(os.DirFS(dir), latest); !slices.Equal(unpulled, []string{"network_service:redis"}) {
		t.Fatalf("guard after stale export = %v, want [network_service:redis]", unpulled)
	}
}
