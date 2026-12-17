package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/config"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/secret"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/custom"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/wappalyzer"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
	"gocloud.dev/blob"
	"gocloud.dev/blob/fileblob"
)

var s3Settings = []string{"PC_REGISTRY_S3_ENDPOINT", "PC_REGISTRY_S3_REGION", "PC_REGISTRY_S3_BUCKET",
	"PC_REGISTRY_S3_ACCESS_KEY", "PC_REGISTRY_S3_SECRET_KEY", "PC_SECRET_KEY",
	"PC_BACKUP_S3_ENDPOINT", "PC_BACKUP_S3_REGION", "PC_BACKUP_S3_BUCKET", "PC_BACKUP_S3_ACCESS_KEY", "PC_BACKUP_S3_SECRET_KEY"}

// cli is a fresh database the commands use through PC_DATABASE_URL.
type cli struct {
	t   *testing.T
	dsn string
	d   *sql.DB
}

func newCLI(t *testing.T) *cli {
	t.Helper()
	dsn := dbtest.NewEmpty(t) // the commands migrate it themselves
	t.Setenv("PC_DATABASE_URL", dsn)
	for _, k := range s3Settings {
		t.Setenv(k, "")
	}
	t.Setenv("TMPDIR", t.TempDir())
	return &cli{t: t, dsn: dsn}
}

// run runs one command; no output may carry the database address.
func (c *cli) run(args ...string) (int, string, string) {
	c.t.Helper()
	var out, errb bytes.Buffer
	code := run(c.t.Context(), args, strings.NewReader(""), &out, &errb)
	for _, s := range []string{out.String(), errb.String()} {
		if strings.Contains(s, c.dsn) || strings.Contains(s, "55444") {
			c.t.Fatalf("the output names the database: %q", s)
		}
	}
	return code, out.String(), errb.String()
}

func (c *cli) db() *sql.DB {
	c.t.Helper()
	if c.d == nil {
		d, err := db.Open(c.t.Context(), c.dsn)
		if err != nil {
			c.t.Fatal(err)
		}
		c.t.Cleanup(func() { d.Close() })
		c.d = d
	}
	return c.d
}

func (c *cli) count(query string) int {
	c.t.Helper()
	var n int
	if err := c.db().QueryRowContext(c.t.Context(), query).Scan(&n); err != nil {
		c.t.Fatal(err)
	}
	return n
}

var (
	versionLine = regexp.MustCompile(`^(made version [1-9]\d*|no change, no new version)$`)
	mergedLine  = regexp.MustCompile(`^merged: (\d+) products, \d+ vendors, \d+ services, \d+ evaluated detections and \d+ not evaluated$`)
	listLine    = regexp.MustCompile(`^[a-z_]+: [1-9]\d*$`)
)

// checkOutput checks an import's output: the imported line, the merged line, then report
// lists, each a "<name>: <count>" line and at most 5 indented compact JSON items, and last
// the version line and the line that no target is on (the tests set none up).
func checkOutput(t *testing.T, out, imported string) {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if last := lines[len(lines)-1]; last != noTargetOn {
		t.Fatalf("last line %q, want %q\n%s", last, noTargetOn, out)
	}
	if v := lines[len(lines)-2]; !versionLine.MatchString(v) {
		t.Fatalf("version line %q\n%s", v, out)
	}
	lines = lines[:len(lines)-2]
	if imported != "" {
		if lines[0] != imported {
			t.Fatalf("first line %q, want %q\n%s", lines[0], imported, out)
		}
		lines = lines[1:]
	}
	if m := mergedLine.FindStringSubmatch(lines[0]); m == nil || m[1] == "0" {
		t.Fatalf("merged line %q\n%s", lines[0], out)
	}
	items := 0
	for _, l := range lines[1:] {
		switch {
		case listLine.MatchString(l):
			items = 0
		case strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "   ") && (strings.HasPrefix(l, `  {`) || strings.HasPrefix(l, `  "`) || strings.HasPrefix(l, `  [`)):
			if items++; items > 5 {
				t.Fatalf("more than 5 items under a list:\n%s", out)
			}
		default:
			t.Fatalf("line %q is not a report line\n%s", l, out)
		}
	}
}

func TestImportCustom(t *testing.T) {
	c := newCLI(t)
	dir := testdata.Path("custom")
	b, _, err := custom.Read(os.DirFS(dir))
	if err != nil {
		t.Fatal(err)
	}
	code, out, errb := c.run("import", "custom", "-dir", dir)
	if code != 0 || errb != "" {
		t.Fatalf("exit %d: %s", code, errb)
	}
	checkOutput(t, out, fmt.Sprintf("imported custom %s: +%d ~0 -0 =0", b.Version, len(b.Records)))
	if c.count(`SELECT count(*) FROM source_records`) != len(b.Records) || c.count(`SELECT count(*) FROM products`) == 0 ||
		c.count(`SELECT count(*) FROM imports WHERE source = 'custom' AND status = 'merged'`) != 1 {
		t.Fatal("the database does not hold the import and the merge")
	}

	// the same again: nothing changed
	code, out, _ = c.run("import", "custom", "-dir", dir)
	if code != 0 || !strings.HasPrefix(out, fmt.Sprintf("imported custom %s: +0 ~0 -0 =%d\n", b.Version, len(b.Records))) {
		t.Fatalf("exit %d: %s", code, out)
	}

	code, out, errb = c.run("merge")
	if code != 0 || errb != "" {
		t.Fatalf("exit %d: %s", code, errb)
	}
	checkOutput(t, out, "")
	if c.count(`SELECT count(*) FROM imports WHERE source = 'merge' AND status = 'merged' AND imported_by = 'cli'`) != 1 {
		t.Fatal("merge wrote no imports row")
	}
}

func TestImportRegistryFile(t *testing.T) {
	c := newCLI(t)
	file := testdata.Path("registry", "snapshot.json.gz")
	b, err := registry.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	code, out, errb := c.run("import", "registry", "-file", file)
	if code != 0 || errb != "" {
		t.Fatalf("exit %d: %s", code, errb)
	}
	checkOutput(t, out, fmt.Sprintf("imported registry %s: +%d ~0 -0 =0", b.Version, len(b.Records)))
}

const forkRef = "0123456789abcdef0123456789abcdef01234567"

// forkTarball is testdata/fork-mini as GitHub's codeload serves a commit: a tar.gz with one
// top directory.
func forkTarball(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	root := testdata.Path("fork-mini")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		h := &tar.Header{Name: "webappanalyzer-" + forkRef + "/" + filepath.ToSlash(rel), Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		_, err = tw.Write(body)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// github serves the fork's tarball at the codeload path and its newest commit at the API path.
func github(t *testing.T) *httptest.Server {
	t.Helper()
	tarball := forkTarball(t)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/"+wappalyzer.ForkRepo+"/tar.gz/"+forkRef:
			w.Write(tarball)
		case r.URL.Path == "/repos/"+wappalyzer.ForkRepo+"/commits" && r.URL.Query().Get("sha") == wappalyzer.ForkBranch:
			fmt.Fprintf(w, `[{"sha":%q,"commit":{"message":"newest","committer":{"date":"2026-12-01T00:00:00Z"}}}]`, forkRef)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func TestImportWappalyzer(t *testing.T) {
	c := newCLI(t)
	gh := github(t)
	b, _, err := wappalyzer.Read(os.DirFS(testdata.Path("fork-mini", "src")), forkRef)
	if err != nil {
		t.Fatal(err)
	}
	code, out, errb := c.run("import", "wappalyzer", "-ref", forkRef, "-codeload", gh.URL, "-api", gh.URL)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb)
	}
	checkOutput(t, out, fmt.Sprintf("imported wappalyzer %s: +%d ~0 -0 =0", forkRef, len(b.Records)))

	// without -ref the fork's newest commit is asked
	code, out, errb = c.run("import", "wappalyzer", "-codeload", gh.URL, "-api", gh.URL)
	if code != 0 || !strings.HasPrefix(out, fmt.Sprintf("imported wappalyzer %s: +0 ~0 -0 =%d\n", forkRef, len(b.Records))) {
		t.Fatalf("exit %d: %s %s", code, out, errb)
	}
	if left, _ := os.ReadDir(os.TempDir()); len(left) != 0 {
		t.Fatalf("the download is left in the temporary directory: %v", left)
	}

	// a commit the server does not have
	code, _, errb = c.run("import", "wappalyzer", "-ref", strings.Repeat("f", 40), "-codeload", gh.URL, "-api", gh.URL)
	if code != 1 || !strings.Contains(errb, "404") || strings.Contains(errb, gh.URL) {
		t.Fatalf("exit %d: %s", code, errb)
	}
}

func TestImportUsageErrors(t *testing.T) {
	c := newCLI(t)
	for _, args := range [][]string{
		{"import"},
		{"import", "nope"},
		{"import", "registry"},
		{"import", "registry", "-bucket", "-file", "x.json"},
		{"import", "registry", "-file", "x.json", "extra"},
		{"import", "custom"},
		{"import", "pulsarprotect"},
		{"import", "local"},
		{"import", "wappalyzer", "-nope"},
		{"merge", "extra"},
	} {
		code, out, errb := c.run(args...)
		if code != 2 || out != "" || !strings.Contains(errb, "usage: pulsarcatalog ") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, errb)
		}
	}
	if _, _, errb := c.run("import", "registry"); errb != "usage: pulsarcatalog import registry (-bucket | -file FILE)\n" {
		t.Errorf("registry usage %q", errb)
	}
	if _, _, errb := c.run("import", "wappalyzer", "-h"); strings.Contains(errb, "codeload") || strings.Contains(errb, "-api") {
		t.Errorf("the hidden flags are shown: %q", errb)
	}
}

func TestAUsageErrorTouchesNoDatabase(t *testing.T) {
	c := newCLI(t)
	for _, args := range [][]string{{"import", "registry"}, {"merge", "extra"}} {
		if code, _, _ := c.run(args...); code != 2 {
			t.Fatalf("%v: exit %d", args, code)
		}
	}
	if n := c.count(`SELECT count(*) FROM information_schema.tables WHERE table_name = 'schema_migrations'`); n != 0 {
		t.Fatal("a usage error migrated the database")
	}
}

func TestAnUnreadableDatabaseAddressIsNotPrinted(t *testing.T) {
	c := newCLI(t)
	u, err := url.Parse(c.dsn)
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := u.User.Password()
	// the same key/value setting for the test server, which answers
	live := fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=disable application_name=secret:pw",
		u.Hostname(), u.Port(), u.User.Username(), pw, strings.TrimPrefix(u.Path, "/"))
	for _, dsn := range []string{
		"postgres://secretuser:secretpw@secrethost:badport/secretdb",
		"host=secrethost user=secretuser password=secret:pw dbname=secretdb",
		live,
	} {
		t.Setenv("PC_DATABASE_URL", dsn)
		for _, args := range [][]string{{"merge"}, {"import", "custom", "-dir", testdata.Path("custom")}} {
			var out, errb bytes.Buffer
			code := run(t.Context(), args, strings.NewReader(""), &out, &errb)
			if code != 1 || errb.Len() == 0 {
				t.Errorf("%v: exit %d, stderr %q", args, code, errb.String())
			}
			for _, s := range []string{"secrethost", "secretuser", "secret:pw", "secretpw", "secretdb", "badport", "password",
				"secret", "host=", strings.TrimPrefix(u.Path, "/")} {
				if strings.Contains(out.String()+errb.String(), s) {
					t.Errorf("%v: the output names %q: %q %q", args, s, out.String(), errb.String())
				}
			}
		}
	}
}

func TestImportRegistryBucketNotConfigured(t *testing.T) {
	c := newCLI(t)
	t.Setenv("PC_REGISTRY_S3_ENDPOINT", "https://s3-endpoint-value.example")
	t.Setenv("PC_REGISTRY_S3_BUCKET", "bucket-name-value")
	code, out, errb := c.run("import", "registry", "-bucket")
	if code != 1 || out != "" || !strings.Contains(errb, "registry bucket: not configured (PC_REGISTRY_S3_*)") ||
		strings.Contains(errb, "s3-endpoint-value") || strings.Contains(errb, "bucket-name-value") {
		t.Fatalf("exit %d: %q", code, errb)
	}
}

func TestAFailingImportChangesNothing(t *testing.T) {
	c := newCLI(t)
	code, out, errb := c.run("import", "custom", "-dir", t.TempDir())
	if code != 1 || out != "" || !strings.Contains(errb, "custom: ") {
		t.Fatalf("exit %d: %q %q", code, out, errb)
	}
	if c.count(`SELECT count(*) FROM imports`)+c.count(`SELECT count(*) FROM source_records`) != 0 {
		t.Fatal("the failed import wrote rows")
	}
}

func TestAMergeSkipsARecordItCannotRead(t *testing.T) {
	c := newCLI(t)
	if code, _, errb := c.run("import", "custom", "-dir", testdata.Path("custom")); code != 0 {
		t.Fatal(errb)
	}
	// a record the merge cannot read can only come from the database
	if _, err := c.db().ExecContext(t.Context(), `UPDATE source_records SET document = '{"cats":"web"}' WHERE kind = 'technology'`); err != nil {
		t.Fatal(err)
	}
	n := c.count(`SELECT count(*) FROM source_records WHERE kind = 'technology'`)
	code, out, errb := c.run("merge")
	if code != 0 || errb != "" || !strings.Contains(out, fmt.Sprintf("records_not_read: %d\n", n)) || n == 0 {
		t.Fatalf("exit %d: %q %q", code, out, errb)
	}
	if c.count(`SELECT count(*) FROM imports WHERE source = 'merge' AND status = 'merged'`) != 1 {
		t.Fatal("the merge is not recorded as merged")
	}
}

// The commands make the version, push it to every target that is on and print each target's
// result; a push that fails does not fail the command. Nothing printed names an endpoint, a
// bucket or a key.
func TestTheCommandsPrintEachTargetsResult(t *testing.T) {
	c := newCLI(t)
	t.Setenv("PC_SECRET_KEY", strings.Repeat("0a", 32))
	dirs := map[string]string{"good-bucket-value": t.TempDir()}
	reset := setOpenTarget(func(s3 publish.S3) (*blob.Bucket, error) {
		if s3.AccessKey != "access-key-value" || s3.SecretKey != "secret-key-value" {
			t.Errorf("opened with other keys")
		}
		dir, ok := dirs[s3.Bucket]
		if !ok {
			return nil, errors.New("dial tcp https://dead-endpoint-value.example/dead-bucket-value: refused")
		}
		return fileblob.OpenBucket(dir, nil)
	})
	defer reset()
	if err := db.Migrate(t.Context(), c.dsn); err != nil {
		t.Fatal(err)
	}
	key, err := secret.ParseKey(strings.Repeat("0a", 32))
	if err != nil {
		t.Fatal(err)
	}
	svc := catalog.New(store.New(c.db()), time.Now, catalog.WithKey(key))
	for name, bucket := range map[string]string{"good": "good-bucket-value", "dead": "dead-bucket-value"} {
		id, err := svc.AddTarget(t.Context(), catalog.TargetInput{Name: name, Endpoint: "https://" + name + "-endpoint-value.example",
			Bucket: bucket, AccessKey: "access-key-value", SecretKey: "secret-key-value"}, "owner")
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.SwitchTarget(t.Context(), id, store.KindCatalogue, true, "owner"); err != nil {
			t.Fatal(err)
		}
	}
	code, out, errb := c.run("import", "custom", "-dir", testdata.Path("custom"))
	if code != 0 || !strings.HasSuffix(out, "made version 1\ntarget dead: not pushed: opening its bucket failed\ntarget good: pushed version 1\n") {
		t.Fatalf("exit %d: %q %q", code, out, errb)
	}
	code, out, errb = c.run("merge")
	if code != 0 || !strings.HasSuffix(out, "no change, no new version\ntarget dead: not pushed: opening its bucket failed\ntarget good: holds version 1 already\n") {
		t.Fatalf("exit %d: %q %q", code, out, errb)
	}
	for _, s := range []string{"endpoint-value", "bucket-value", "access-key-value", "secret-key-value"} {
		if strings.Contains(out+errb, s) {
			t.Errorf("%q is printed: %q %q", s, out, errb)
		}
	}
	if _, err := os.Stat(filepath.Join(dirs["good-bucket-value"], "v1", "latest.json")); err != nil {
		t.Fatalf("the good target holds no latest.json: %v", err)
	}
}

func TestPrintPublished(t *testing.T) {
	for _, c := range []struct {
		v    int64
		res  []catalog.PushResult
		want string
	}{
		{0, nil, "no change, no new version\n" + noTargetOn + "\n"},
		{12, nil, "made version 12\n" + noTargetOn + "\n"},
		{12, []catalog.PushResult{{Name: "r2", Outcome: catalog.Pushed, Version: 12}}, "made version 12\ntarget r2: pushed version 12\n"},
	} {
		var b bytes.Buffer
		printVersion(&b, c.v)
		printTargets(&b, c.res)
		if b.String() != c.want {
			t.Errorf("%q, want %q", b.String(), c.want)
		}
	}
}

// The commands check every target before they make the version: a target ahead (a restore of
// an older dump) makes the first number taken above it, so no lower number is made at all.
// The version line is printed before the pushes start.
func TestTheCommandsCheckTheTargetsBeforeTheMake(t *testing.T) {
	c := newCLI(t)
	t.Setenv("PC_SECRET_KEY", strings.Repeat("0a", 32))
	dir := t.TempDir()
	var out bytes.Buffer
	var printedBeforePush []bool
	reset := setOpenTarget(func(publish.S3) (*blob.Bucket, error) {
		printedBeforePush = append(printedBeforePush, strings.Contains(out.String(), "made version"))
		return fileblob.OpenBucket(dir, nil)
	})
	defer reset()
	bk, err := fileblob.OpenBucket(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := bk.WriteAll(t.Context(), publish.VersionKey(7), []byte("seven"), nil); err != nil {
		t.Fatal(err)
	}
	if err := publish.WritePointer(t.Context(), bk, publish.Pointer{Version: 7, SHA256: "x", Bytes: 5, CreatedAt: "2026-12-07T10:00:00.000Z"}); err != nil {
		t.Fatal(err)
	}
	bk.Close()
	if err := db.Migrate(t.Context(), c.dsn); err != nil {
		t.Fatal(err)
	}
	key, err := secret.ParseKey(strings.Repeat("0a", 32))
	if err != nil {
		t.Fatal(err)
	}
	added := catalog.New(store.New(c.db()), time.Now, catalog.WithKey(key))
	id, err := added.AddTarget(t.Context(), catalog.TargetInput{Name: "r2",
		Endpoint: "https://s3.example", Bucket: "b", AccessKey: "a", SecretKey: "s"}, "owner")
	if err != nil {
		t.Fatal(err)
	}
	if err := added.SwitchTarget(t.Context(), id, store.KindCatalogue, true, "owner"); err != nil {
		t.Fatal(err)
	}
	code, o, errb := c.run("import", "custom", "-dir", testdata.Path("custom"))
	if code != 0 || !strings.HasSuffix(o, "made version 8\ntarget r2: pushed version 8\n") {
		t.Fatalf("exit %d: %q %q", code, o, errb)
	}
	if n := c.count(`SELECT count(*) FROM published_versions WHERE version <> 8`); n != 0 {
		t.Fatalf("%d versions below the target's were made", n)
	}
	// the version line comes before the first push opens a bucket
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	svc := openCatalog(cfg, store.New(c.db()))
	if code := pushAndPrint(t.Context(), &out, &out, svc, 8); code != 0 || len(printedBeforePush) == 0 || !printedBeforePush[len(printedBeforePush)-1] {
		t.Fatalf("exit %d, printed before the push: %v; %q", code, printedBeforePush, out.String())
	}
}
