package main

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"gocloud.dev/blob"
	"gocloud.dev/blob/fileblob"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/secret"
	"github.com/pulsarpoint/pulsarcatalog/internal/secset"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// The tick's early return while an import of templates is written (store.ErrNucleiWriting) does
// not skip the security step: its make runs (here it waits, and says why), and the stored set is
// pushed to the target that takes it.
func TestTheSecurityStepRunsWhileAnImportOfTemplatesIsWritten(t *testing.T) {
	ctx := t.Context()
	d, err := db.Open(ctx, dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	st := store.New(d)
	dir := t.TempDir()
	open := func() *blob.Bucket {
		b, err := fileblob.OpenBucket(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	key, err := secret.ParseKey(strings.Repeat("0a", 32))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	var logs bytes.Buffer
	logf := func(f string, a ...any) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(&logs, f+"\n", a...)
	}
	logged := func() string {
		mu.Lock()
		defer mu.Unlock()
		return logs.String()
	}
	svc := catalog.New(st, func() time.Time { return now }, catalog.WithKey(key), catalog.WithLog(logf),
		catalog.WithOpener(func(publish.S3) (*blob.Bucket, error) { return open(), nil }))
	bg, stop := context.WithCancel(ctx)
	svc.Background(bg)
	t.Cleanup(func() { stop(); svc.Wait() })
	if _, err := svc.AddTarget(ctx, catalog.TargetInput{Name: "r2", Endpoint: "https://s3.example", Bucket: "catalog",
		AccessKey: "a", SecretKey: "s"}, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE publish_targets SET enabled = true, nuclei = true, security = true`); err != nil {
		t.Fatal(err)
	}
	// a set made by hand is stored; no list is recorded, so the make waits and the set stays
	w := secset.NewPartWriter("cves-2024")
	if err := w.Add(secset.CVE{ID: "CVE-2024-0001", State: "PUBLISHED", CWEs: []string{}}); err != nil {
		t.Fatal(err)
	}
	ref, data, err := w.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.KeepSecurityPart(ctx, ref, data, now); err != nil {
		t.Fatal(err)
	}
	f := secset.Feed{Version: "v1", ImportedAt: "2026-12-15T08:00:00.000Z"}
	p := secset.Pointer{Format: secset.Format, MadeAt: "2026-12-15T09:00:00.000Z",
		Feeds:        secset.Feeds{CVEList: f, NVD: f, KEV: f, EPSS: f, ExploitDB: f, Metasploit: f, PoCGitHub: f, EOL: f},
		NamesBuiltAt: "2026-12-15T08:30:00.000Z", Parts: []secset.PartRef{ref}}
	raw, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSecuritySet(ctx, string(raw), p, store.SecSetInputs{}, now); err != nil {
		t.Fatal(err)
	}

	if _, err := d.ExecContext(ctx, `UPDATE nuclei_state SET pending = true`); err != nil { // a change of the templates waits
		t.Fatal(err)
	}
	st.SetNucleiWait(50 * time.Millisecond)
	c, err := d.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.ExecContext(ctx, `SELECT pg_advisory_lock(7050241)`); err != nil { // as an import being written holds it
		t.Fatal(err)
	}
	defer func() { _, _ = c.ExecContext(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock(7050241)`) }()
	publishTick(svc, logf)(ctx)
	svc.Wait()
	if !strings.Contains(logged(), "an import is being written") {
		t.Fatalf("the templates' step did not return early; log %q", logged())
	}
	if n := strings.Count(logged(), "the list cvelist was never imported"); n != 1 {
		t.Errorf("%d lines say why the security set waits; log %q", n, logged())
	}
	bk := open()
	defer bk.Close()
	got, err := bk.ReadAll(ctx, publish.SecurityLatestKey)
	if err != nil || string(got) != string(raw) {
		t.Fatalf("the target's security pointer %q (%v), want the stored set's; log %q", got, err, logged())
	}
}
