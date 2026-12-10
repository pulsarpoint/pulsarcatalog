package api_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gocloud.dev/blob"
	"gocloud.dev/blob/driver"
	"gocloud.dev/blob/memblob"
	"gocloud.dev/gcerrors"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

const dumpPrefix = "pulsarcatalog/"

type runAnswer struct {
	StartedAt  *time.Time `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
	Running    bool       `json:"running"`
	Result     string     `json:"result"`
	Error      string     `json:"error"`
}

type backupsAnswer struct {
	Configured bool   `json:"configured"`
	Blocked    string `json:"blocked"`
	Settings   struct {
		Enabled    bool       `json:"enabled"`
		EveryHours int        `json:"every_hours"`
		Keep       int        `json:"keep"`
		UpdatedBy  string     `json:"updated_by"`
		UpdatedAt  *time.Time `json:"updated_at"`
	} `json:"settings"`
	LastRun *runAnswer `json:"last_run"`
	Restore struct {
		Run  *runAnswer `json:"run"`
		Last *struct {
			RestoredFrom     string    `json:"restored_from"`
			RestoredAt       time.Time `json:"restored_at"`
			RestoredBy       string    `json:"restored_by"`
			PreviousDatabase string    `json:"previous_database"`
		} `json:"last"`
	} `json:"restore"`
	Items []struct {
		Name  string    `json:"name"`
		Kind  string    `json:"kind"`
		At    time.Time `json:"at"`
		Bytes int64     `json:"bytes"`
	} `json:"items"`
	ItemsError   string `json:"items_error"`
	OldDatabases []struct {
		Name  string `json:"name"`
		Bytes int64  `json:"bytes"`
	} `json:"old_databases"`
	OldDatabasesPage int  `json:"old_databases_page"`
	OldDatabasesMore bool `json:"old_databases_more"`
}

// script writes a shell script standing for pg_dump.
func script(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pg_dump")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// withBackups gives the server a backup on bk, with pgDump for pg_dump.
func (e *env) withBackups(bk *blob.Bucket, pgDump string) *schedule.Schedules {
	e.t.Helper()
	s := schedule.New(schedule.Config{Store: e.st, Clock: e.clk.now, Logf: func(string, ...any) {},
		BackupBucket: bk, BackupPrefix: dumpPrefix, DatabaseURL: e.dsn, PgDump: pgDump, TempDir: e.t.TempDir()})
	e.srv.SetSchedules(s)
	return s
}

func (e *env) owner() *http.Cookie {
	e.t.Helper()
	return sessionCookie(e.t, e.login("owner", goodPassword, ""))
}

func (e *env) backupsPage(c *http.Cookie) backupsAnswer {
	e.t.Helper()
	var a backupsAnswer
	get(e.t, e, c, "/api/backups", &a)
	return a
}

func TestTheBackupsPageWithoutABucket(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	a := e.backupsPage(c)
	if a.Configured || !a.Settings.Enabled || a.Settings.EveryHours != 24 || a.Settings.Keep != 30 || a.LastRun != nil ||
		a.Restore.Run != nil || a.Restore.Last != nil || a.Items == nil || len(a.Items) != 0 || a.OldDatabases == nil {
		t.Errorf("%+v", a)
	}
	w := e.do("POST", "/api/backups", "", "", c)
	errCode(t, w, http.StatusConflict, "conflict")
	if !strings.Contains(w.Body.String(), "PC_BACKUP_S3_") {
		t.Errorf("the answer does not say what is missing: %s", w.Body)
	}
	errCode(t, e.do("POST", "/api/backups/restore", `{"name":"20261201T000000Z-manual.dump","confirm":"20261201T000000Z-manual.dump"}`, "", c),
		http.StatusConflict, "conflict")
	// the settings can be set before the bucket is
	if w := e.do("PUT", "/api/backups/settings", `{"enabled":true,"every_hours":12,"keep":7}`, "", c); w.Code != 200 {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestBackupSettingsAreSavedFromThePage(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	if w := e.do("PUT", "/api/backups/settings", `{"enabled":false,"every_hours":6,"keep":3}`, "", c); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	a := e.backupsPage(c)
	if a.Settings.Enabled || a.Settings.EveryHours != 6 || a.Settings.Keep != 3 || a.Settings.UpdatedBy != "owner" ||
		a.Settings.UpdatedAt == nil || !a.Settings.UpdatedAt.Equal(e.clk.now()) {
		t.Errorf("%+v", a.Settings)
	}
	for _, body := range []string{`{"enabled":true,"every_hours":0,"keep":3}`, `{"enabled":true,"every_hours":1,"keep":0}`,
		`{"enabled":true,"every_hours":-1,"keep":3}`, `{"enabled":true,"keep":3}`, `{"every_hours":1,"keep":3}`, `{"enabled":true,"every_hours":1}`,
		`{"enabled":true,"every_hours":2147483648,"keep":3}`, `{"enabled":true,"every_hours":1.5,"keep":3}`, `not json`} {
		errCode(t, e.do("PUT", "/api/backups/settings", body, "", c), http.StatusBadRequest, "bad_request")
	}
	if a := e.backupsPage(c); a.Settings.EveryHours != 6 || a.Settings.Keep != 3 {
		t.Errorf("a refused save changed the settings: %+v", a.Settings)
	}
	errCode(t, e.do("PUT", "/api/backups/settings", `{"enabled":true,"every_hours":1,"keep":1}`, "", c, "Origin", "https://evil.example"),
		http.StatusForbidden, "forbidden")
}

func TestBackUpNowAnswersAtOnceAndThePageSeesTheRun(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	dir := t.TempDir()
	started, release := filepath.Join(dir, "started"), filepath.Join(dir, "go")
	bk := memblob.OpenBucket(nil)
	t.Cleanup(func() { bk.Close() })
	e.withBackups(bk, script(t, fmt.Sprintf(`touch %q; while [ ! -f %q ]; do sleep 0.02; done; printf PGDMP-fake`, started, release)))
	w := e.do("POST", "/api/backups", "", "", c)
	if w.Code != http.StatusAccepted {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(started); err == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal("pg_dump did not start")
		}
	}
	a := e.backupsPage(c)
	if a.LastRun == nil || !a.LastRun.Running || a.LastRun.FinishedAt != nil {
		t.Fatalf("while it runs: %+v", a.LastRun)
	}
	errCode(t, e.do("POST", "/api/backups", "", "", c), http.StatusConflict, "conflict")
	put := func(key string) {
		if err := bk.WriteAll(t.Context(), key, []byte("PGDMP"), nil); err != nil {
			t.Fatal(err)
		}
	}
	put(dumpPrefix + "20261201T000000Z-manual.dump")
	errCode(t, e.do("POST", "/api/backups/restore", `{"name":"20261201T000000Z-manual.dump","confirm":"20261201T000000Z-manual.dump"}`, "", c),
		http.StatusConflict, "conflict")
	if err := os.WriteFile(release, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	e.srv.Wait()
	a = e.backupsPage(c)
	if a.LastRun == nil || a.LastRun.Running || a.LastRun.FinishedAt == nil || a.LastRun.Error != "" ||
		a.LastRun.Result != "wrote 20261206T100000Z-manual.dump" {
		t.Fatalf("after it: %+v", a.LastRun)
	}
	if len(a.Items) != 2 || a.Items[0].Name != "20261206T100000Z-manual.dump" || a.Items[0].Kind != "manual" || a.Items[0].Bytes != 10 ||
		!a.Items[0].At.Equal(e.clk.now()) || a.Items[1].Name != "20261201T000000Z-manual.dump" {
		t.Errorf("items %+v", a.Items)
	}
}

// A run with a start and no end whose lock nobody holds was cut off by a stop: the page does
// not show it as running.
func TestARunCutOffByAStopIsNotRunning(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	e.withBackups(memblob.OpenBucket(nil), "")
	if err := e.st.ScheduleStarted(t.Context(), "restore", e.clk.now()); err != nil {
		t.Fatal(err)
	}
	a := e.backupsPage(c)
	if a.Restore.Run == nil || a.Restore.Run.Running || a.Restore.Run.FinishedAt != nil {
		t.Errorf("%+v", a.Restore.Run)
	}
}

func TestARestoreNeedsItsNameTypedIn(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	bk := memblob.OpenBucket(nil)
	t.Cleanup(func() { bk.Close() })
	e.withBackups(bk, "")
	name := "20261201T000000Z-manual.dump"
	if err := bk.WriteAll(t.Context(), dumpPrefix+name, []byte("PGDMP"), nil); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{"name":"` + name + `","confirm":"20261201T000000Z-manual"}`,
		`{"name":"` + name + `","confirm":""}`,
		`{"name":"` + name + `"}`,
		`{"name":"","confirm":""}`,
		`not json`,
	} {
		errCode(t, e.do("POST", "/api/backups/restore", body, "", c), http.StatusBadRequest, "bad_request")
	}
	other := "20261130T000000Z-manual.dump"
	errCode(t, e.do("POST", "/api/backups/restore", `{"name":"`+other+`","confirm":"`+other+`"}`, "", c), http.StatusBadRequest, "bad_request")
	if _, ok, _ := e.st.ScheduleRun(t.Context(), "restore"); ok {
		t.Error("a refused restore is recorded as a run")
	}
	if a := e.backupsPage(c); a.Restore.Run != nil {
		t.Errorf("%+v", a.Restore.Run)
	}
}

// Only the databases this test made are touched: they are named after its own database.
func TestAnOldDatabaseIsDeletedWithItsNameTypedIn(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	live, err := e.st.DatabaseName(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	old := store.BeforeName(live, e.clk.now())
	if _, err := e.d.ExecContext(t.Context(), `CREATE DATABASE "`+old+`"`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.d.Exec(`DROP DATABASE IF EXISTS "` + old + `" WITH (FORCE)`) })
	a := e.backupsPage(c)
	if len(a.OldDatabases) != 1 || a.OldDatabases[0].Name != old || a.OldDatabases[0].Bytes <= 0 || a.OldDatabasesPage != 1 || a.OldDatabasesMore {
		t.Fatalf("%+v", a)
	}
	errCode(t, e.do("DELETE", "/api/backups/old-databases/"+old, `{"confirm":"`+live+`"}`, "", c), http.StatusBadRequest, "bad_request")
	errCode(t, e.do("DELETE", "/api/backups/old-databases/"+old, `{}`, "", c), http.StatusBadRequest, "bad_request")
	errCode(t, e.do("DELETE", "/api/backups/old-databases/"+live, `{"confirm":"`+live+`"}`, "", c), http.StatusNotFound, "not_found")
	if w := e.do("DELETE", "/api/backups/old-databases/"+old, `{"confirm":"`+old+`"}`, "", c); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if a := e.backupsPage(c); len(a.OldDatabases) != 0 {
		t.Errorf("after the delete: %+v", a.OldDatabases)
	}
	if n, _ := e.st.DatabaseName(t.Context()); n != live {
		t.Errorf("the live database is %q", n)
	}
}

var backupRoutes = [][2]string{
	{"GET", "/api/backups"},
	{"PUT", "/api/backups/settings"},
	{"POST", "/api/backups"},
	{"POST", "/api/backups/restore"},
	{"DELETE", "/api/backups/old-databases/x_before_20261201t000000"},
}

func TestKeysGetNoBackupRoute(t *testing.T) {
	e := newEnv(t)
	e.withBackups(memblob.OpenBucket(nil), "")
	for name, role := range map[string]string{"c1": "client", "a1": "agent"} {
		if err := e.st.AddKey(t.Context(), name, role, httpx.TokenHash("key-of-"+name), e.clk.now()); err != nil {
			t.Fatal(err)
		}
	}
	for _, rt := range backupRoutes {
		for _, k := range []string{"key-of-c1", "key-of-a1", ""} {
			w := e.do(rt[0], rt[1], `{"enabled":true,"every_hours":1,"keep":1,"name":"x","confirm":"x"}`, "", nil, "Authorization", "Bearer "+k)
			if w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden {
				t.Errorf("%s %s with %q: %d %s", rt[0], rt[1], k, w.Code, w.Body)
			}
		}
	}
	if _, ok, _ := e.st.ScheduleRun(t.Context(), "backup"); ok {
		t.Error("a key started a backup")
	}
}

// leakyBucket fails every call with a text that names the endpoint, the bucket and the keys,
// as an S3 client's error does.
type leakyBucket struct{}

var leaked = []string{"r2-endpoint.example", "secret-bucket-name", "AKIASECRETKEY", "secret-access-value"}

var errLeak = errors.New("operation error S3: https://r2-endpoint.example/secret-bucket-name/x: InvalidAccessKeyId: key AKIASECRETKEY secret secret-access-value")

func (leakyBucket) ErrorCode(error) gcerrors.ErrorCode { return gcerrors.PermissionDenied }
func (leakyBucket) As(any) bool                        { return false }
func (leakyBucket) ErrorAs(error, any) bool            { return false }
func (leakyBucket) Attributes(context.Context, string) (*driver.Attributes, error) {
	return nil, errLeak
}
func (leakyBucket) ListPaged(context.Context, *driver.ListOptions) (*driver.ListPage, error) {
	return nil, errLeak
}
func (leakyBucket) NewRangeReader(context.Context, string, int64, int64, *driver.ReaderOptions) (driver.Reader, error) {
	return nil, errLeak
}
func (leakyBucket) NewTypedWriter(context.Context, string, string, *driver.WriterOptions) (driver.Writer, error) {
	return nil, errLeak
}
func (leakyBucket) Copy(context.Context, string, string, *driver.CopyOptions) error { return errLeak }
func (leakyBucket) Delete(context.Context, string, *driver.DeleteOptions) error     { return errLeak }
func (leakyBucket) SignedURL(context.Context, string, *driver.SignedURLOptions) (string, error) {
	return "", errLeak
}
func (leakyBucket) Close() error { return nil }

func TestNoBackupAnswerCarriesTheBucketOrItsKeys(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	e.withBackups(blob.NewBucket(leakyBucket{}), script(t, `printf PGDMP-fake`))
	check := func(where, body string) {
		t.Helper()
		for _, s := range leaked {
			if strings.Contains(body, s) {
				t.Errorf("%s carries %q: %s", where, s, body)
			}
		}
	}
	w := e.do("GET", "/api/backups", "", "", c)
	if a := e.backupsPage(c); a.ItemsError == "" {
		t.Errorf("the list's failure is not said: %s", w.Body)
	}
	check("GET", w.Body.String())
	if w := e.do("POST", "/api/backups", "", "", c); w.Code != http.StatusAccepted {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	e.srv.Wait()
	w = e.do("GET", "/api/backups", "", "", c)
	if a := e.backupsPage(c); a.LastRun == nil || a.LastRun.Error == "" {
		t.Errorf("the backup's failure is not said: %s", w.Body)
	}
	check("GET after the backup", w.Body.String())
	w = e.do("POST", "/api/backups/restore", `{"name":"20261201T000000Z-manual.dump","confirm":"20261201T000000Z-manual.dump"}`, "", c)
	if w.Code < 400 {
		t.Errorf("the restore did not fail: %d", w.Code)
	}
	check("the restore's answer", w.Body.String())
}

// A backup bucket that is a publish target's: the page says why the backup is off, and the
// button is refused with that reason.
func TestTheBackupsPageSaysWhyABlockedBackupIsOff(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	s := schedule.New(schedule.Config{Store: e.st, Clock: e.clk.now, Logf: func(string, ...any) {}, BackupBucket: memblob.OpenBucket(nil),
		BackupPrefix: dumpPrefix, DatabaseURL: e.dsn, TempDir: t.TempDir(),
		BackupBlocked: func(context.Context) (string, error) { return "its bucket is the bucket of publish target r2", nil }})
	e.srv.SetSchedules(s)
	if a := e.backupsPage(c); !a.Configured || !strings.Contains(a.Blocked, "publish target r2") {
		t.Fatalf("%+v", a)
	}
	w := e.do("POST", "/api/backups", "", "", c)
	errCode(t, w, http.StatusConflict, "conflict")
	if !strings.Contains(w.Body.String(), "publish target r2") {
		t.Fatalf("%s", w.Body)
	}
}
