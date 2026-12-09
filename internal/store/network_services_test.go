package store_test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/definitions"
	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

func TestNetworkServicesApplyMergeListAndDetail(t *testing.T) {
	st, _ := localStore(t)
	ctx := t.Context()

	b, err := local.Read(definitions.FS())
	if err != nil {
		t.Fatal(err)
	}
	pulled, err := local.ReadPulled(definitions.FS())
	if err != nil {
		t.Fatal(err)
	}
	res, err := st.ApplyLocal(ctx, b, pulled, b.Version, at)
	if err != nil || !res.Applied {
		t.Fatalf("ApplyLocal: %+v %v", res, err)
	}
	rep, err := st.Merge(ctx, res.ImportID, at)
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	if rep.Counts["network_services"] < 60 {
		t.Fatalf("merged network_services count = %d, want >= 60", rep.Counts["network_services"])
	}

	// Page 1 returns 50 rows and total >= 68.
	page1, err := st.ListNetworkServices(ctx, store.NetworkServiceFilter{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(page1.Items) != store.NetworkServicesPageSize || page1.Total < 68 {
		t.Fatalf("page1 len=%d total=%d", len(page1.Items), page1.Total)
	}
	// Page 2 returns the rest; past-last-page keeps total accurate.
	page2, err := st.ListNetworkServices(ctx, store.NetworkServiceFilter{}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(page1.Items)+len(page2.Items)) != page1.Total {
		t.Fatalf("page1(%d)+page2(%d) != total(%d)", len(page1.Items), len(page2.Items), page1.Total)
	}
	past, err := st.ListNetworkServices(ctx, store.NetworkServiceFilter{}, 99)
	if err != nil || len(past.Items) != 0 || past.Total != page1.Total {
		t.Fatalf("past page: len=%d total=%d err=%v", len(past.Items), past.Total, err)
	}

	// Search by Nmap alias.
	byAlias, err := st.ListNetworkServices(ctx, store.NetworkServiceFilter{Q: "ms-wbt-server"}, 1)
	if err != nil || len(byAlias.Items) != 1 || byAlias.Items[0].Key != "rdp" {
		t.Fatalf("search by alias ms-wbt-server: %+v %v", byAlias.Items, err)
	}

	// Search by default port.
	byPort, err := st.ListNetworkServices(ctx, store.NetworkServiceFilter{Q: "6379"}, 1)
	if err != nil || len(byPort.Items) != 1 || byPort.Items[0].Key != "redis" {
		t.Fatalf("search by port 6379: %+v %v", byPort.Items, err)
	}

	// Filter by category and exposure.
	filtered, err := st.ListNetworkServices(ctx, store.NetworkServiceFilter{Category: "mail", Exposure: "restricted", Sort: "exposure"}, 1)
	if err != nil || len(filtered.Items) < 2 {
		t.Fatalf("filtered mail+restricted: %+v %v", filtered.Items, err)
	}
	for _, it := range filtered.Items {
		if it.Category != "mail" || it.Exposure != "restricted" {
			t.Fatalf("filter mismatch: %+v", it)
		}
	}

	// Detail resolves linked products (smtp links to exim which exists in definitions/products).
	smtp, err := st.NetworkService(ctx, "smtp")
	if err != nil {
		t.Fatal(err)
	}
	foundExim := false
	for _, lp := range smtp.LinkedProducts {
		if lp.Key == "exim" && lp.Exists && !lp.Retired && lp.Name == "Exim" {
			foundExim = true
		}
	}
	if !foundExim {
		t.Fatalf("smtp linked products missing existing exim: %+v", smtp.LinkedProducts)
	}
}

func TestSaveNetworkServiceValidationAndCollision(t *testing.T) {
	st, _ := localStore(t)
	ctx := t.Context()

	created, err := st.SaveNetworkService(ctx, "custom-db", local.NetworkService{
		Name:      "Custom DB",
		Category:  "database",
		Exposure:  "avoid_public",
		Summary:   "Internal database protocol.",
		NmapNames: []string{"custom-db", "cdb"},
		DefaultPorts: []local.DefaultPort{
			{Port: 5555, Transport: "tcp", TLS: "none"},
		},
		SecurityNotes: []string{"Restrict to private networks."},
	}, true, "", "owner", at)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.Key != "custom-db" || created.EditMark == "" || created.EditedBy != "owner" || created.Revision == "" {
		t.Fatalf("created detail: %+v", created)
	}

	// Duplicate key on create fails with ErrNetworkServiceExists.
	if _, err := st.SaveNetworkService(ctx, "custom-db", local.NetworkService{
		Name:      "Dup",
		Category:  "database",
		Exposure:  "avoid_public",
		Summary:   "Dup.",
		NmapNames: []string{"other-alias"},
	}, true, "", "owner", at); !errors.Is(err, store.ErrNetworkServiceExists) {
		t.Fatalf("duplicate create: %v, want ErrNetworkServiceExists", err)
	}

	// Updating a nonexistent key fails with ErrNotFound.
	if _, err := st.SaveNetworkService(ctx, "missing", local.NetworkService{
		Name:      "Missing",
		Category:  "other",
		Exposure:  "restricted",
		Summary:   "Missing.",
		NmapNames: []string{"missing"},
	}, false, "rev", "owner", at); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("update missing: %v, want ErrNotFound", err)
	}

	// Alias collision with another service is refused.
	if _, err := st.SaveNetworkService(ctx, "other-db", local.NetworkService{
		Name:      "Other DB",
		Category:  "database",
		Exposure:  "avoid_public",
		Summary:   "Claims cdb.",
		NmapNames: []string{"cdb"},
	}, true, "", "owner", at); !errors.Is(err, store.ErrNetworkServiceInvalid) || !strings.Contains(err.Error(), "custom-db") {
		t.Fatalf("alias collision: %v", err)
	}

	// Reserved pseudo-name is refused.
	if _, err := st.SaveNetworkService(ctx, "bad-svc", local.NetworkService{
		Name:      "Bad",
		Category:  "other",
		Exposure:  "avoid_public",
		Summary:   "Bad.",
		NmapNames: []string{"tcpwrapped"},
	}, true, "", "owner", at); !errors.Is(err, store.ErrNetworkServiceInvalid) {
		t.Fatalf("reserved alias: %v", err)
	}

	// Update with empty or stale revision is refused with ErrNetworkServiceStale.
	if _, err := st.SaveNetworkService(ctx, "custom-db", local.NetworkService{
		Name:      "Stale",
		Category:  "database",
		Exposure:  "avoid_public",
		Summary:   "Missing revision.",
		NmapNames: []string{"custom-db", "cdb"},
	}, false, "", "owner", at.Add(time.Minute)); !errors.Is(err, store.ErrNetworkServiceStale) {
		t.Fatalf("missing revision: %v, want ErrNetworkServiceStale", err)
	}

	// Update succeeds with current revision, changes summary/mark/revision, and sets publish pending.
	updated, err := st.SaveNetworkService(ctx, "custom-db", local.NetworkService{
		Name:      "Custom DB v2",
		Category:  "database",
		Exposure:  "avoid_public",
		Summary:   "Updated description.",
		NmapNames: []string{"custom-db", "cdb"},
		Notices: []local.Notice{{
			ID: "2026-01", Title: "Default auth off", Body: "Enable authentication.", Severity: "high", PublishedAt: "2026-12-09",
		}},
	}, false, created.Revision, "owner", at.Add(time.Minute))
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if updated.Name != "Custom DB v2" || updated.EditMark == created.EditMark || updated.Revision == created.Revision || len(updated.Notices) != 1 {
		t.Fatalf("updated: %+v", updated)
	}

	// A second admin submitting with the pre-update revision is rejected and does not overwrite v2.
	if _, err := st.SaveNetworkService(ctx, "custom-db", local.NetworkService{
		Name:      "Concurrent overwrite",
		Category:  "database",
		Exposure:  "avoid_public",
		Summary:   "Should fail.",
		NmapNames: []string{"custom-db", "cdb"},
	}, false, created.Revision, "other-admin", at.Add(2*time.Minute)); !errors.Is(err, store.ErrNetworkServiceStale) {
		t.Fatalf("stale update: %v, want ErrNetworkServiceStale", err)
	}
	still, err := st.NetworkService(ctx, "custom-db")
	if err != nil || still.Name != "Custom DB v2" {
		t.Fatalf("after rejected stale update: %+v %v", still, err)
	}
	pending, _, err := st.PublishState(ctx)
	if err != nil || !pending {
		t.Fatalf("publish pending=%v err=%v", pending, err)
	}
}

// Round-trip test where a product and a network_service share the same key ("redis"):
// editing one leaves the other's edit mark untouched across ApplyLocal, ExportLocal,
// WriteFolder, and Guard.
func TestSameKeyRedisProductAndNetworkServiceRoundTrip(t *testing.T) {
	st, d := localStore(t)
	ctx := t.Context()

	nsV1 := `{"name":"Redis","category":"cache_queue","exposure":"avoid_public","summary":"Initial summary.","nmap_names":["redis"]}`
	b1 := folder(
		rec(local.KindProduct, "redis", `{"name":"Redis"}`),
		rec(local.KindNetworkService, "redis", nsV1),
	)
	res, err := st.ApplyLocal(ctx, b1, local.Pulled{}, "f1", at)
	if err != nil || !res.Applied {
		t.Fatalf("f1: %+v %v", res, err)
	}
	if _, err := st.Merge(ctx, res.ImportID, at); err != nil {
		t.Fatal(err)
	}

	// Admin edits ONLY the network_service "redis".
	beforeRedis, err := st.NetworkService(ctx, "redis")
	if err != nil {
		t.Fatal(err)
	}
	edited, err := st.SaveNetworkService(ctx, "redis", local.NetworkService{
		Name:      "Redis",
		Category:  "cache_queue",
		Exposure:  "avoid_public",
		Summary:   "Admin edited summary.",
		NmapNames: []string{"redis", "redis-server"},
	}, false, beforeRedis.Revision, "admin", at.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}

	exp, err := st.ExportLocal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if exp.NetworkServiceMarks["redis"] != edited.EditMark {
		t.Fatalf("network_service mark: %+v", exp.NetworkServiceMarks)
	}
	if _, ok := exp.Marks["redis"]; ok {
		t.Fatalf("product mark unexpectedly set: %+v", exp.Marks)
	}

	// A newer folder updates product "redis" and tries to overwrite network_service "redis"
	// without having pulled the network_service mark: product updates, network_service stays.
	b2 := folder(
		rec(local.KindProduct, "redis", `{"name":"Redis","website":"https://redis.io"}`),
		rec(local.KindNetworkService, "redis", nsV1),
	)
	res2, err := st.ApplyLocal(ctx, b2, local.Pulled{}, "f2", at.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res2.LeftAlone, []string{"network_service:redis"}) || res2.Changed != 1 {
		t.Fatalf("res2: %+v", res2)
	}

	// WriteFolder writes both files and structured pulled.json; Guard is now clean.
	dir := t.TempDir()
	exp, err = st.ExportLocal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.WriteFolder(dir, exp); err != nil {
		t.Fatal(err)
	}
	if unpulled := local.Guard(os.DirFS(dir), exp); len(unpulled) != 0 {
		t.Fatalf("guard after WriteFolder: %v", unpulled)
	}

	// Now edit ONLY the product "redis" in DB: Guard flags only "redis", never "network_service:redis".
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	prodMark, _, err := st.WriteLocalDefinition(ctx, dbq.New(tx), "redis", json.RawMessage(`{"name":"Redis","website":"https://redis.io/docs"}`), "admin", at.Add(3*time.Minute))
	if err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	exp2, err := st.ExportLocal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if exp2.Marks["redis"] != prodMark || exp2.NetworkServiceMarks["redis"] != edited.EditMark {
		t.Fatalf("marks diverged: prod=%+v ns=%+v", exp2.Marks, exp2.NetworkServiceMarks)
	}
	if unpulled := local.Guard(os.DirFS(dir), exp2); !slices.Equal(unpulled, []string{"redis"}) {
		t.Fatalf("guard after product edit: %v", unpulled)
	}
}

// Tests publish gating, ContentHash sensitivity, and forward-only rollback so an older
// DisallowUnknownFields() reader can load snapshots both before enabling and after rollback.
func TestNetworkServicesPublishGatingAndRollback(t *testing.T) {
	st, _ := localStore(t)
	ctx := t.Context()

	b := folder(
		rec(local.KindProduct, "exim", `{"name":"Exim"}`),
		rec(local.KindNetworkService, "ssh", `{"name":"SSH","category":"remote_access","exposure":"restricted","summary":"Secure shell.","nmap_names":["ssh"]}`),
		rec(local.KindNetworkService, "redis", `{"name":"Redis","category":"cache_queue","exposure":"avoid_public","summary":"In-memory cache.","nmap_names":["redis"]}`),
	)
	res, err := st.ApplyLocal(ctx, b, local.Pulled{}, "f1", at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Merge(ctx, res.ImportID, at); err != nil {
		t.Fatal(err)
	}

	// Legacy reader struct WITHOUT NetworkServices, decoded with DisallowUnknownFields().
	type legacySnapshot struct {
		Format        string             `json:"format"`
		Version       int64              `json:"version"`
		CreatedAt     string             `json:"created_at"`
		ContentSHA256 string             `json:"content_sha256"`
		Sources       map[string]string  `json:"sources"`
		Vendors       []publish.Vendor   `json:"vendors"`
		Categories    []publish.Category `json:"categories"`
		Products      []publish.Product  `json:"products"`
		Services      []publish.Service  `json:"services"`
		Rules         []publish.Rule     `json:"rules"`
		PageRules     publish.PageRules  `json:"page_rules"`
	}
	readPublishedJSON := func() []byte {
		t.Helper()
		pf, ok, err := st.PublishedFile(ctx)
		if err != nil || !ok {
			t.Fatalf("PublishedFile: ok=%v err=%v", ok, err)
		}
		zr, err := gzip.NewReader(bytes.NewReader(pf.File))
		if err != nil {
			t.Fatal(err)
		}
		defer zr.Close()
		raw, err := io.ReadAll(zr)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	decodeStrictLegacy := func(raw []byte) error {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var s legacySnapshot
		return dec.Decode(&s)
	}

	// 1. Gated off (default): version 1 omits "network_services" completely.
	svcOff := catalog.New(st, func() time.Time { return at })
	v1, err := svcOff.Make(ctx)
	if err != nil || v1 != 1 {
		t.Fatalf("v1=%d err=%v", v1, err)
	}
	raw1 := readPublishedJSON()
	if bytes.Contains(raw1, []byte(`"network_services"`)) {
		t.Fatalf("gated-off snapshot unexpectedly contains network_services")
	}
	if err := decodeStrictLegacy(raw1); err != nil {
		t.Fatalf("legacy strict reader rejected gated-off snapshot: %v", err)
	}

	// 2. Gated on: version 2 includes sorted network_services and changes ContentHash.
	svcOn := catalog.New(st, func() time.Time { return at.Add(time.Minute) }, catalog.WithPublishNetworkServices(true))
	v2, err := svcOn.Make(ctx)
	if err != nil || v2 <= v1 {
		t.Fatalf("v2=%d (want > %d) err=%v", v2, v1, err)
	}
	raw2 := readPublishedJSON()
	if err := decodeStrictLegacy(raw2); err == nil {
		t.Fatalf("legacy strict reader unexpectedly accepted snapshot with network_services")
	}
	var snap2 publish.Snapshot
	if err := json.Unmarshal(raw2, &snap2); err != nil {
		t.Fatal(err)
	}
	if snap2.NetworkServices == nil || len(*snap2.NetworkServices) != 2 {
		t.Fatalf("snap2 network_services: %+v", snap2.NetworkServices)
	}
	if (*snap2.NetworkServices)[0].Key != "redis" || (*snap2.NetworkServices)[1].Key != "ssh" {
		t.Fatalf("network_services not sorted: %+v", *snap2.NetworkServices)
	}

	// 3. Editing a security note changes ContentHash and produces version 3.
	redisBefore, err := st.NetworkService(ctx, "redis")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SaveNetworkService(ctx, "redis", local.NetworkService{
		Name:          "Redis",
		Category:      "cache_queue",
		Exposure:      "avoid_public",
		Summary:       "In-memory cache.",
		NmapNames:     []string{"redis"},
		SecurityNotes: []string{"Never expose port 6379 publicly."},
	}, false, redisBefore.Revision, "admin", at.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	v3, err := svcOn.Make(ctx)
	if err != nil || v3 <= v2 {
		t.Fatalf("v3=%d (want > %d) err=%v", v3, v2, err)
	}

	// 4. Forward-only rollback: turning gate back off publishes version 4 (> v3) without network_services.
	v4, err := svcOff.Make(ctx)
	if err != nil || v4 <= v3 {
		t.Fatalf("rollback v4=%d (want > %d) err=%v", v4, v3, err)
	}
	raw4 := readPublishedJSON()
	if bytes.Contains(raw4, []byte(`"network_services"`)) {
		t.Fatalf("rollback snapshot still contains network_services")
	}
	if err := decodeStrictLegacy(raw4); err != nil {
		t.Fatalf("legacy strict reader rejected rollback snapshot: %v", err)
	}
}

// Reproduces and guards against alias collisions across effective definitions:
// 1) retained DB service omitted from a newer folder colliding with a new folder service,
// 2) unpulled local edit left alone by ApplyLocal colliding with a folder service,
// 3) conflicting records reaching Merge directly,
// 4) conflicting rows reaching publish.Build directly.
func TestNetworkServicesAliasUniquenessAcrossEffectiveDefinitions(t *testing.T) {
	st, d := localStore(t)
	ctx := t.Context()

	// 1. Apply folder 1 with svc-a claiming "shared-alias".
	svcA := `{"name":"Service A","category":"other","exposure":"avoid_public","summary":"A.","nmap_names":["svc-a","shared-alias"]}`
	b1 := folder(
		rec(local.KindProduct, "exim", `{"name":"Exim"}`),
		rec(local.KindNetworkService, "svc-a", svcA),
	)
	res1, err := st.ApplyLocal(ctx, b1, local.Pulled{}, "f1", at)
	if err != nil || !res1.Applied {
		t.Fatalf("f1: %+v %v", res1, err)
	}
	if _, err := st.Merge(ctx, res1.ImportID, at); err != nil {
		t.Fatal(err)
	}

	// Folder 2 omits svc-a (so DB retains svc-a) and adds svc-b claiming "shared-alias".
	svcB := `{"name":"Service B","category":"other","exposure":"expected_public","summary":"B.","nmap_names":["svc-b","shared-alias"]}`
	b2 := folder(
		rec(local.KindProduct, "exim", `{"name":"Exim"}`),
		rec(local.KindNetworkService, "svc-b", svcB),
	)
	if _, err := st.ApplyLocal(ctx, b2, local.Pulled{}, "f2", at.Add(time.Minute)); err == nil || !strings.Contains(err.Error(), "shared-alias") || !strings.Contains(err.Error(), "svc-a") {
		t.Fatalf("expected ApplyLocal alias collision error, got: %v", err)
	}
	// svc-b must not have been written into source_records.
	if _, err := st.NetworkService(ctx, "svc-b"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("svc-b unexpectedly present: %v", err)
	}

	// 2. Unpulled edit mark scenario: admin edits svc-a to claim "moved-alias".
	// Folder 3 reverts svc-a (dropping "moved-alias") and gives "moved-alias" to svc-b,
	// without pulling svc-a's mark -> svc-a is left alone, so effective definitions collide.
	beforeA, err := st.NetworkService(ctx, "svc-a")
	if err != nil {
		t.Fatal(err)
	}
	editedA, err := st.SaveNetworkService(ctx, "svc-a", local.NetworkService{
		Name:      "Service A",
		Category:  "other",
		Exposure:  "avoid_public",
		Summary:   "A edited.",
		NmapNames: []string{"svc-a", "shared-alias", "moved-alias"},
	}, false, beforeA.Revision, "admin", at.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	svcBMoved := `{"name":"Service B","category":"other","exposure":"expected_public","summary":"B.","nmap_names":["svc-b","moved-alias"]}`
	b3 := folder(
		rec(local.KindProduct, "exim", `{"name":"Exim"}`),
		rec(local.KindNetworkService, "svc-a", svcA),
		rec(local.KindNetworkService, "svc-b", svcBMoved),
	)
	if _, err := st.ApplyLocal(ctx, b3, local.Pulled{}, "f3", at.Add(3*time.Minute)); err == nil || !strings.Contains(err.Error(), "moved-alias") {
		t.Fatalf("expected unpulled-mark alias collision error, got: %v", err)
	}
	// Once svc-a's edit mark IS pulled, svc-a drops "moved-alias" and ApplyLocal succeeds.
	pulled := local.Pulled{NetworkServices: map[string][]string{"svc-a": {editedA.EditMark}}}
	res3, err := st.ApplyLocal(ctx, b3, pulled, "f3", at.Add(4*time.Minute))
	if err != nil || !res3.Applied {
		t.Fatalf("f3 with pulled mark: %+v %v", res3, err)
	}
	if _, err := st.Merge(ctx, res3.ImportID, at.Add(4*time.Minute)); err != nil {
		t.Fatalf("merge f3: %v", err)
	}

	// 3. Merge rejects conflicting aliases even if inserted into source_records directly (e.g. via Import).
	conflictBatch := folder(
		rec(local.KindProduct, "exim", `{"name":"Exim"}`),
		rec(local.KindNetworkService, "svc-a", svcA),
		rec(local.KindNetworkService, "svc-b", svcB),
	)
	imp, err := st.Import(ctx, conflictBatch, nil, "test", at.Add(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Merge(ctx, imp.ID, at.Add(5*time.Minute)); err == nil || !strings.Contains(err.Error(), "shared-alias") {
		t.Fatalf("expected Merge alias collision error, got: %v", err)
	}

	// 4. Postgres enforces global alias uniqueness and rejects reserved pseudo-names at the table level.
	if _, err := d.ExecContext(ctx, `INSERT INTO network_service_aliases (alias, service_key) VALUES ('shared-alias', 'svc-b')`); err == nil {
		t.Fatal("expected Postgres PRIMARY KEY violation for duplicate alias across services")
	}
	for _, reserved := range []string{"", "unknown", "tcpwrapped"} {
		if _, err := d.ExecContext(ctx, `INSERT INTO network_service_aliases (alias, service_key) VALUES ($1, 'svc-b')`, reserved); err == nil {
			t.Fatalf("expected Postgres CHECK violation for reserved alias %q", reserved)
		}
	}
}

// Reproduces the unmerged-folder-apply scenario: a folder is applied via ApplyLocal but its
// merge never ran (or failed). Saving a network service in the admin UI runs the full merge
// inside its transaction, so the pending folder definitions are materialized rather than
// hidden from UnmergedImports.
func TestSaveNetworkServiceMergesPendingFolderApply(t *testing.T) {
	st, _ := localStore(t)
	ctx := t.Context()

	b := folder(
		rec(local.KindProduct, "pending-prod", `{"name":"Pending Product"}`),
		rec(local.KindNetworkService, "pending-svc", `{"name":"Pending Service","category":"other","exposure":"restricted","summary":"From unmerged folder.","nmap_names":["pending-svc"]}`),
	)
	res, err := st.ApplyLocal(ctx, b, local.Pulled{}, "f1", at)
	if err != nil || !res.Applied {
		t.Fatalf("ApplyLocal: %+v %v", res, err)
	}
	// Deliberately do NOT call st.Merge: simulate a start whose merge failed or was cut off.

	if _, err := st.SaveNetworkService(ctx, "admin-svc", local.NetworkService{
		Name:      "Admin Service",
		Category:  "other",
		Exposure:  "avoid_public",
		Summary:   "Created in admin UI.",
		NmapNames: []string{"admin-svc"},
	}, true, "", "admin", at.Add(time.Minute)); err != nil {
		t.Fatalf("SaveNetworkService: %v", err)
	}

	// Both the pending product and pending network service from the earlier folder apply
	// must now be materialized in the catalogue.
	if _, err := st.Entry(ctx, "pending-product"); err != nil {
		t.Fatalf("pending product missing from catalogue after SaveNetworkService: %v", err)
	}
	if _, err := st.NetworkService(ctx, "pending-svc"); err != nil {
		t.Fatalf("pending network service missing from catalogue after SaveNetworkService: %v", err)
	}
	if _, err := st.NetworkService(ctx, "admin-svc"); err != nil {
		t.Fatalf("admin network service missing: %v", err)
	}
	unmerged, err := st.UnmergedImports(ctx)
	if err != nil || len(unmerged) != 0 {
		t.Fatalf("UnmergedImports = %v, err = %v; want empty", unmerged, err)
	}
}
