package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/definitions"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
)

// oldKey is the name the source custom had before migration 0022.
const oldKey = "company" + "collect"

// publishedHistory are the columns that keep what was published: those bytes are out, so the
// record of them stays as it was.
var publishedHistory = map[string]bool{"published_versions.report": true}

// loadOldState fills a database at migration 0021 with testdata/migrations/0021-before-custom.sql.gz:
// the data-only dump of a database the binary of commit 5875527 (the last with the old key)
// filled with a Wappalyzer import (fork-mini), a registry import (testdata/registry), an import
// of the old source with one more technology (retired by the next), a start (definitions/ and
// the built-in files, merged, version made) and a merge, plus the leftover schedule row of the
// old daily job.
func loadOldState(t *testing.T, dsn string) {
	t.Helper()
	if err := db.MigrateTo(t.Context(), dsn, 21); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(testdata.Path("migrations", "0021-before-custom.sql.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var sqlText strings.Builder
	// the rows the migrations seed are in the dump too
	sqlText.WriteString("DELETE FROM publish_state; DELETE FROM backup_settings;\n")
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), `\`) { // psql's meta-commands (\restrict), not SQL
			continue
		}
		sqlText.WriteString(sc.Text())
		sqlText.WriteByte('\n')
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	conn, err := d.Conn(t.Context()) // the dump sets the session's search_path: one session, closed after
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(t.Context(), sqlText.String()); err != nil {
		t.Fatalf("loading the old state: %v", db.CleanError(err))
	}
}

// oldKeyColumns lists every text, text array and JSON column of the schema that holds the old
// key in some row, as table.column (count).
func oldKeyColumns(t *testing.T, d *sql.DB) []string {
	t.Helper()
	rows, err := d.QueryContext(t.Context(), `SELECT table_name, column_name FROM information_schema.columns
		WHERE table_schema = 'public' AND (data_type IN ('text', 'character varying', 'jsonb', 'json')
			OR (data_type = 'ARRAY' AND udt_name IN ('_text', '_varchar')))
		ORDER BY table_name, column_name`)
	if err != nil {
		t.Fatal(err)
	}
	var cols [][2]string
	for rows.Next() {
		var tb, c string
		if err := rows.Scan(&tb, &c); err != nil {
			t.Fatal(err)
		}
		cols = append(cols, [2]string{tb, c})
	}
	rows.Close()
	var out []string
	for _, c := range cols {
		var n int
		q := fmt.Sprintf(`SELECT count(*) FROM %q WHERE %q::text ILIKE '%%' || $1 || '%%'`, c[0], c[1])
		if err := d.QueryRowContext(t.Context(), q, oldKey).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			out = append(out, fmt.Sprintf("%s.%s (%d)", c[0], c[1], n))
		}
	}
	return out
}

func count(t *testing.T, d *sql.DB, q string) int {
	t.Helper()
	var n int
	if err := d.QueryRowContext(t.Context(), q).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// catalogue is what the content of the catalogue is counted by.
var catalogue = map[string]string{
	"living products":  `SELECT count(*) FROM products WHERE retired_at IS NULL`,
	"retired products": `SELECT count(*) FROM products WHERE retired_at IS NOT NULL`,
	"vendors":          `SELECT count(*) FROM vendors WHERE retired_at IS NULL`,
	"rules":            `SELECT count(*) FROM detections`,
	"categories":       `SELECT count(*) FROM categories`,
	"field values":     `SELECT count(*) FROM field_values`,
	"names":            `SELECT count(*) FROM product_names`,
	"source records":   `SELECT count(*) FROM product_source_records`,
	"icon references":  `SELECT count(*) FROM icon_refs`,
	"raw records":      `SELECT count(*) FROM source_records`,
}

func counts(t *testing.T, d *sql.DB) map[string]int {
	out := map[string]int{}
	for k, q := range catalogue {
		out[k] = count(t, d, q)
	}
	return out
}

func fingerprints(t *testing.T, d *sql.DB) []string {
	t.Helper()
	rows, err := d.QueryContext(t.Context(), `SELECT fingerprint FROM detections ORDER BY fingerprint`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var f string
		if err := rows.Scan(&f); err != nil {
			t.Fatal(err)
		}
		out = append(out, f)
	}
	return out
}

// snapshotOf decodes a published file into a generic value with the fields that differ for
// every version (version, created_at, content_sha256) and the source versions left out, and
// the rules in a fixed order.
func snapshotOf(t *testing.T, file []byte) (map[string]any, map[string]any) {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	var s map[string]any
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	sources, _ := s["sources"].(map[string]any)
	for _, k := range []string{"version", "created_at", "content_sha256", "sources"} {
		delete(s, k)
	}
	// delivery was added in migration 0026 (after the pre-0022 dump's snapshot was published).
	if prods, ok := s["products"].([]any); ok {
		for _, item := range prods {
			if pm, ok := item.(map[string]any); ok {
				delete(pm, "delivery")
			}
		}
	}
	rules, _ := s["rules"].([]any)
	slices.SortFunc(rules, func(a, b any) int {
		ja, _ := json.Marshal(a)
		jb, _ := json.Marshal(b)
		return bytes.Compare(ja, jb)
	})
	return s, sources
}

// A database the version before left, holding imported, merged and published data under the
// old key: after the migration no stored value names the old key outside the published history;
// the rules' fingerprints are the ones the merge gives (a merge after it changes none); and a
// start then imports the built-in files under custom, merges and makes a version whose content
// is the old version's with the old key named custom.
func TestTheMigrationRenamesTheSourceEverywhere(t *testing.T) {
	ctx := t.Context()
	dsn := dbtest.NewEmpty(t)
	loadOldState(t, dsn)
	d, err := db.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if before := oldKeyColumns(t, d); len(before) < 10 {
		t.Fatalf("the old state holds the old key in too few columns to test the migration: %v", before)
	}
	before := counts(t, d)
	var historyBefore string
	if err := d.QueryRowContext(ctx, `SELECT string_agg(version || ':' || file_sha256 || ':' || md5(report::text), ',' ORDER BY version) FROM published_versions`).
		Scan(&historyBefore); err != nil {
		t.Fatal(err)
	}
	st := store.New(d)
	oldFile, ok, err := st.PublishedFile(ctx)
	if err != nil || !ok {
		t.Fatalf("the old state has no published file: %v", err)
	}

	if err := db.Migrate(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, c := range oldKeyColumns(t, d) {
		if !publishedHistory[strings.Fields(c)[0]] {
			left = append(left, c)
		}
	}
	if len(left) != 0 {
		t.Fatalf("after the migration the old key is still stored in %v", left)
	}
	if n := count(t, d, `SELECT count(*) FROM schedule_runs WHERE name = '`+oldKey+`'`); n != 0 {
		t.Error("the old daily job's schedule row is left")
	}
	var historyAfter string
	if err := d.QueryRowContext(ctx, `SELECT string_agg(version || ':' || file_sha256 || ':' || md5(report::text), ',' ORDER BY version) FROM published_versions`).
		Scan(&historyAfter); err != nil {
		t.Fatal(err)
	}
	if historyAfter != historyBefore {
		t.Error("the published history changed")
	}
	if f, _, _ := st.PublishedFile(ctx); !bytes.Equal(f.File, oldFile.File) {
		t.Error("the newest published file changed")
	}
	if got := counts(t, d); !mapsEqual(got, before) {
		t.Fatalf("the migration changed the catalogue: %v, was %v", got, before)
	}
	migrated := fingerprints(t, d)

	// what the merge gives is what the migration wrote
	if _, err := st.Merge(ctx, 0, oldFile.CreatedAt); err != nil {
		t.Fatal(err)
	}
	if got := fingerprints(t, d); !slices.Equal(got, migrated) {
		t.Fatalf("a merge after the migration changed the rules' fingerprints (%d rules, %d before)", len(got), len(migrated))
	}

	// a start: the built-in files (now a flat folder: a new version) under custom, merged, made
	t.Setenv("PC_DATABASE_URL", dsn)
	for _, k := range s3Settings {
		t.Setenv(k, "")
	}
	cfg, st2, closeDB, err := openStore(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDB()
	// Replay the dump's own local definitions and its own technology_vendors.json (not
	// today's live definitions/, which gains new products and vendor links over time) so
	// this migration test isolates the companycollect -> custom rename.
	expLocal, err := st2.ExportLocal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	localDir := t.TempDir()
	if err := local.WriteFolder(localDir, expLocal); err != nil {
		t.Fatal(err)
	}
	customDir := t.TempDir()
	if err := copyFS(customDir, definitions.Custom()); err != nil {
		t.Fatal(err)
	}
	if err := writeDumpTechVendors(t, d, filepath.Join(customDir, "technology_vendors.json")); err != nil {
		t.Fatal(err)
	}
	var errb bytes.Buffer
	applyDefinitions(ctx, st2, os.DirFS(localDir), &errb)
	applyCustom(ctx, st2, os.DirFS(customDir), &errb)
	svc := openCatalog(cfg, st2)
	mergeUnmergedLogged(ctx, svc, func(f string, a ...any) { fmt.Fprintf(&errb, f+"\n", a...) })
	if !strings.Contains(errb.String(), "the technologies and vendors built into the service imported: +0 ~0 -0 =") {
		t.Fatalf("the start did not import the same records under custom: %q", errb.String())
	}
	if n := count(t, d, `SELECT count(*) FROM imports WHERE source = 'custom' AND imported_by = 'start' AND status = 'merged'`); n != 2 {
		t.Fatalf("%d merged custom imports by start, want the migrated one and the new one; log %q", n, errb.String())
	}
	if got := counts(t, d); !mapsEqual(got, before) {
		t.Fatalf("the start changed the catalogue: %v, was %v", got, before)
	}
	if got := fingerprints(t, d); !slices.Equal(got, migrated) {
		t.Fatal("the start's merge changed the rules")
	}
	v, err := svc.Make(ctx)
	if err != nil || v == 0 {
		t.Fatalf("no new version: %d %v", v, err)
	}
	newFile, _, err := st2.PublishedFile(ctx)
	if err != nil {
		t.Fatal(err)
	}
	renamed := bytes.ReplaceAll(gunzip(t, oldFile.File), []byte(oldKey), []byte("custom"))
	oldSnap, oldSources := snapshotOf(t, gzipped(t, renamed))
	newSnap, newSources := snapshotOf(t, newFile.File)
	if !jsonEqual(oldSnap, newSnap) {
		t.Fatal("the new version's content is not the old one's with the source named custom")
	}
	if _, ok := newSources[oldKey]; ok || newSources["custom"] == nil || len(newSources) != len(oldSources) {
		t.Fatalf("sources %v (was %v)", newSources, oldSources)
	}
	if bytes.Contains(gunzip(t, newFile.File), []byte(oldKey)) {
		t.Fatal("the new version names the old key")
	}
}

func mapsEqual(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func jsonEqual(a, b any) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return bytes.Equal(ja, jb)
}

func gunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func gzipped(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func copyFS(dst string, src fs.FS) error {
	return fs.WalkDir(src, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		target := filepath.Join(dst, filepath.FromSlash(p))
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		b, err := fs.ReadFile(src, p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o644)
	})
}

func writeDumpTechVendors(t *testing.T, d *sql.DB, dstPath string) error {
	t.Helper()
	rows, err := d.QueryContext(t.Context(), `SELECT key, document->>'vendor' FROM source_records WHERE source = 'custom' AND kind = 'technology_vendor' ORDER BY key`)
	if err != nil {
		return err
	}
	defer rows.Close()
	m := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return err
		}
		m[k] = v
	}
	if err := rows.Err(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(dstPath, append(b, '\n'), 0o644)
}
