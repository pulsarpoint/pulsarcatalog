package store

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
)

// Verifies Task 2 invariants:
//  1. When Wappalyzer stores "after" (unmerged) and a local import triggers a merge, the
//     published snapshot contains both the new product AND sources["wappalyzer"] == "after",
//     and UnmergedImports drains cleanly.
//  2. When an earlier running import ID commits after a higher import ID of the same source,
//     source_input_heads / LastImport / UnmergedImports / PublishSnapshot reflect the
//     committed order (generation), not imports.id order.
//  3. A failed merge rolls back and leaves catalogue_source_heads at the previous successful
//     merge's provenance while keeping the new input head pending.
func TestMergePublishesExactSourceVersions(t *testing.T) {
	ctx := t.Context()
	d, err := db.Open(ctx, dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	st := New(d)
	now := time.Date(2026, 12, 9, 14, 0, 0, 0, time.UTC)

	wapBatch := func(version string, names ...string) source.Batch {
		recs := make([]source.Record, 0, len(names))
		for _, n := range names {
			recs = append(recs, source.Record{Kind: "technology", Key: n, Document: json.RawMessage(`{}`)})
		}
		return source.Batch{Source: source.Wappalyzer, Version: version, Records: recs}
	}

	// 1. Wappalyzer "before" imported and merged.
	wBefore, err := st.Import(ctx, wapBatch("before", "Alpha"), nil, "cli", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Merge(ctx, wBefore.ID, now); err != nil {
		t.Fatal(err)
	}
	snap1, _, err := st.PublishSnapshot(ctx, publish.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if snap1.Sources[source.Wappalyzer] != "before" {
		t.Fatalf("snap1 wappalyzer = %q, want before", snap1.Sources[source.Wappalyzer])
	}

	// 2. Wappalyzer "after" stored (adds Beta), NOT merged directly.
	if _, err := st.Import(ctx, wapBatch("after", "Alpha", "Beta"), nil, "cli", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	// A local edit triggers a full merge -> Beta is materialized AND sources["wappalyzer"] must be "after".
	if _, err := st.SaveNetworkService(ctx, "redis", local.NetworkService{
		Name:      "Redis",
		Category:  "cache_queue",
		Exposure:  "avoid_public",
		Summary:   "In-memory store.",
		NmapNames: []string{"redis"},
	}, true, "", "admin", now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}

	snap2, _, err := st.PublishSnapshot(ctx, publish.Options{})
	if err != nil {
		t.Fatal(err)
	}
	hasBeta := false
	for _, p := range snap2.Products {
		if p.Name == "Beta" {
			hasBeta = true
		}
	}
	if !hasBeta {
		t.Fatalf("snap2 missing Beta product")
	}
	if snap2.Sources[source.Wappalyzer] != "after" {
		t.Fatalf("snap2 wappalyzer = %q, want after", snap2.Sources[source.Wappalyzer])
	}
	if snap2.Sources[source.Local] == "" {
		t.Fatalf("snap2 missing local source version: %+v", snap2.Sources)
	}
	if unmerged, err := st.UnmergedImports(ctx); err != nil || len(unmerged) != 0 {
		t.Fatalf("UnmergedImports after combined merge = %v (err=%v), want empty", unmerged, err)
	}

	// 3. Interleaved completion: StartImport allocates lower idEarly, then a higher ID commits
	//    and merges ("mid"), then idEarly finishes committing ("late") via ImportInto.
	idEarly, err := st.StartImport(ctx, source.Wappalyzer, "ui", now.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	wMid, err := st.Import(ctx, wapBatch("mid", "Alpha", "Beta"), nil, "cli", now.Add(4*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if wMid.ID <= idEarly {
		t.Fatalf("expected wMid.ID (%d) > idEarly (%d)", wMid.ID, idEarly)
	}
	if _, err := st.Merge(ctx, wMid.ID, now.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ImportInto(ctx, idEarly, wapBatch("late", "Alpha", "Beta", "Gamma"), nil, "ui", now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}

	lastW, ok, err := st.LastImport(ctx, source.Wappalyzer)
	if err != nil || !ok || lastW.ID != idEarly || lastW.Version != "late" || lastW.Merged {
		t.Fatalf("LastImport after out-of-order commit = %+v (ok=%v err=%v), want id=%d version=late merged=false", lastW, ok, err, idEarly)
	}
	if unmerged, err := st.UnmergedImports(ctx); err != nil || !slices.Equal(unmerged, []int64{idEarly}) {
		t.Fatalf("UnmergedImports = %v (err=%v), want [%d]", unmerged, err, idEarly)
	}
	if _, err := st.Merge(ctx, idEarly, now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	snap3, _, err := st.PublishSnapshot(ctx, publish.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if snap3.Sources[source.Wappalyzer] != "late" {
		t.Fatalf("snap3 wappalyzer = %q, want late", snap3.Sources[source.Wappalyzer])
	}

	// 4. Failed merge leaves previous catalogue_source_heads ("late") intact and keeps the new import unmerged.
	wFail, err := st.Import(ctx, wapBatch("broken-merge", "Alpha", "Beta", "Gamma", "Delta"), nil, "cli", now.Add(6*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	st.beforeDetections = func() error { return errors.New("boom") }
	if _, err := st.Merge(ctx, wFail.ID, now.Add(6*time.Minute)); err == nil {
		t.Fatal("expected merge failure")
	}
	st.beforeDetections = nil

	snap4, _, err := st.PublishSnapshot(ctx, publish.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if snap4.Sources[source.Wappalyzer] != "late" {
		t.Fatalf("snap4 wappalyzer after failed merge = %q, want late", snap4.Sources[source.Wappalyzer])
	}
	if unmerged, err := st.UnmergedImports(ctx); err != nil || !slices.Equal(unmerged, []int64{wFail.ID}) {
		t.Fatalf("UnmergedImports after failed merge = %v (err=%v), want [%d]", unmerged, err, wFail.ID)
	}
}
