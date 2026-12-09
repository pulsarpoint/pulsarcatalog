package schedule_test

import (
	"encoding/json"
	"os"
	"testing"

	"gocloud.dev/blob/memblob"

	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
)

// smallDocs are the provider documents of testdata/registry/small.json by slug (acme has four
// address ranges).
func smallDocs(t *testing.T) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(testdata.Path("registry", "small.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Documents []json.RawMessage `json:"documents"`
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, d := range s.Documents {
		var h struct{ Slug string }
		if err := json.Unmarshal(d, &h); err != nil {
			t.Fatal(err)
		}
		out[h.Slug] = string(d)
	}
	return out
}

// A deployment whose registry records were imported before the ranges were kept gets them from
// the poll, with nobody doing anything and the bucket unchanged: the same run is imported
// again once, which changes no record and makes no new version; after that the run is done.
func TestRangesArriveWithoutABucketChange(t *testing.T) {
	r := newRig(t)
	bk := memblob.OpenBucket(nil)
	t.Cleanup(func() { bk.Close() })
	put(t, bk, "changes/index.json", `{"runs":[{"run_id":"r1","published_at":"2026-12-02T00:00:00Z"}],"providers":["acme","beta"]}`)
	for slug, d := range smallDocs(t) {
		put(t, bk, "providers/"+slug+"/latest.json", d)
	}
	cfg := r.config(r.st)
	cfg.RegistryBucket = bk
	s := schedule.New(cfg)
	s.Registry(t.Context())
	if n := r.count(`SELECT count(*) FROM provider_ranges`); n != 4 {
		t.Fatalf("%d ranges after the first import; log: %s", n, r.log.String())
	}
	// the run's result says what the import did to the ranges, not only the Imports page
	if n := r.count(`SELECT count(*) FROM schedule_runs WHERE name = 'registry'
		AND last_result LIKE '%ranges: 4 written for 2 providers, 0 skipped, 0 dates unreadable%'`); n != 1 {
		t.Errorf("the run's result does not say what the import did to the ranges")
	}
	// the database of a deployment before the ranges were kept: the records, no ranges
	if _, err := r.d.ExecContext(t.Context(), `DELETE FROM provider_range_sets`); err != nil {
		t.Fatal(err)
	}
	versions := r.count(`SELECT count(*) FROM published_versions`)
	records := r.count(`SELECT count(*) FROM source_records WHERE source = 'registry' AND import_id = (SELECT min(id) FROM imports WHERE source = 'registry')`)

	s.Registry(t.Context()) // the same run
	if n := r.count(`SELECT count(*) FROM provider_ranges`); n != 4 {
		t.Fatalf("%d ranges after the poll; log: %s", n, r.log.String())
	}
	if n := r.count(`SELECT count(*) FROM imports WHERE source = 'registry'`); n != 2 {
		t.Errorf("%d imports, want the run imported once more", n)
	}
	if n := r.count(`SELECT count(*) FROM source_records WHERE source = 'registry' AND import_id = (SELECT min(id) FROM imports WHERE source = 'registry')`); n != records {
		t.Errorf("the import again rewrote records (%d of %d still from the first import)", n, records)
	}
	if n := r.count(`SELECT count(*) FROM published_versions`); n != versions {
		t.Errorf("%d published versions, was %d", n, versions)
	}
	s.Registry(t.Context())
	if n := r.count(`SELECT count(*) FROM imports WHERE source = 'registry'`); n != 2 {
		t.Errorf("the run was imported a third time (%d imports)", n)
	}
	if n := r.count(`SELECT count(*) FROM schedule_runs WHERE name = 'registry' AND last_result = 'no new run'`); n != 1 {
		t.Errorf("the run is not taken as done; log: %s", r.log.String())
	}
}
