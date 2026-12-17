package catalog_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/secset"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// pushSvc is the service with the tests' machine key, buckets and log, and a clock the test moves.
func (e *env) pushSvc(at *time.Time) *catalog.Service {
	return catalog.New(e.st, func() time.Time { return *at }, catalog.WithKey(machineKey(e.t, testKey)), catalog.WithOpener(e.opener),
		catalog.WithLog(e.logf))
}

// addSecurity adds a target named name on the bucket of the same name whose catalogue is on and
// that takes the security set (and not the templates).
func (e *env) addSecurity(svc *catalog.Service, name string) int32 {
	e.t.Helper()
	id := e.add(svc, name, "")
	e.exec(`UPDATE publish_targets SET security = true WHERE id = $1`, id)
	return id
}

// remakeSecurity imports another EPSS list (its n-th: another score, so another epss part) and
// makes the set again at the clock's time plus n minutes.
func (e *env) remakeSecurity(svc *catalog.Service, n int) {
	e.t.Helper()
	scores := slices.Clone(fixtureEPSS)
	scores[3].Score = fmt.Sprintf("0.%05d", 51000+n)
	if err := e.st.ReplaceEPSS(e.t.Context(), fmt.Sprintf("2026-12-15+%d", n), scores, securityAt.Add(time.Duration(n)*time.Hour)); err != nil {
		e.t.Fatal(err)
	}
	makeSecurity(e.t, svc, true)
}

// pushSecurity pushes the security set to target id and wants outcome.
func (e *env) pushSecurity(svc *catalog.Service, id int32, verify bool, want catalog.Outcome) catalog.PushResult {
	e.t.Helper()
	r := svc.PushSecurity(e.t.Context(), id, verify)
	if r.Outcome != want {
		e.t.Fatalf("security push of %d (verify %v): %+v, want %s", id, verify, r, want)
	}
	return r
}

// securityIn reads the bucket named name: its security pointer's text ("" when it has none) and
// every object under v1/security/parts/ with its size.
func (e *env) securityIn(name string) (raw string, parts map[string]int64) {
	e.t.Helper()
	b := e.bucket(name)
	parts = map[string]int64{}
	for _, k := range keys(e.t, b) {
		switch {
		case k == publish.SecurityLatestKey:
			data, err := b.ReadAll(e.t.Context(), k)
			if err != nil {
				e.t.Fatal(err)
			}
			raw = string(data)
		case strings.HasPrefix(k, publish.SecurityPartsPrefix):
			a, err := b.Attributes(e.t.Context(), k)
			if err != nil {
				e.t.Fatal(err)
			}
			parts[k] = a.Size
		}
	}
	return raw, parts
}

// partsOf is what a bucket holds when it holds every part of p, whole.
func partsOf(p secset.Pointer) map[string]int64 {
	m := map[string]int64{}
	for _, ref := range p.Parts {
		m[publish.SecurityPartKey(ref.SHA256)] = ref.Bytes
	}
	return m
}

// holdsSet fails the test unless the bucket named name holds the pointer raw and every part it
// names with the stored bytes.
func (e *env) holdsSet(name string, set secset.Pointer, raw string) {
	e.t.Helper()
	got, parts := e.securityIn(name)
	if got != raw {
		e.t.Fatalf("%s holds the pointer %.80s…, want %.80s…", name, got, raw)
	}
	for _, ref := range set.Parts {
		key := publish.SecurityPartKey(ref.SHA256)
		if parts[key] != ref.Bytes {
			e.t.Fatalf("%s: part %s is %d bytes, want %d", name, ref.Name, parts[key], ref.Bytes)
		}
		data, err := e.bucket(name).ReadAll(e.t.Context(), key)
		if err != nil {
			e.t.Fatal(err)
		}
		if got := sum(data); got != ref.SHA256 {
			e.t.Fatalf("%s: part %s holds bytes of SHA-256 %s, want %s", name, ref.Name, got, ref.SHA256)
		}
	}
}

// securityTarget is what the database records of a target's security set, and of its
// catalogue and templates beside it.
type securityTarget struct {
	pointer, err, lastError, nucleiError string
	pushedAt, verifiedAt                 sql.NullTime
	cleanupFailed                        int
}

func (e *env) securityTarget(name string) securityTarget {
	e.t.Helper()
	var s securityTarget
	if err := e.d.QueryRowContext(e.t.Context(), `SELECT security_pointer, security_error, last_error, nuclei_error, security_pushed_at,
		security_verified_at, security_cleanup_failed FROM publish_targets WHERE name = $1`, name).Scan(&s.pointer, &s.err, &s.lastError,
		&s.nucleiError, &s.pushedAt, &s.verifiedAt, &s.cleanupFailed); err != nil {
		e.t.Fatal(err)
	}
	return s
}

func at(t sql.NullTime, want time.Time) bool { return t.Valid && t.Time.Equal(want) }

// recorder records every call a bucket gets (put, read, list, delete, with its key) and can fail
// one: fail, when set, is called first, and its error fails the call.
type recorder struct {
	mu   sync.Mutex
	ops  []string
	fail func(op, key string) error
}

func (e *env) record(name string) *recorder {
	r := &recorder{}
	h := e.hook(name)
	h.mu.Lock()
	h.write = func(k string) error { return r.do("put", k) }
	h.read = func(_ context.Context, k string) error { return r.do("read", k) }
	h.list = func() error { return r.do("list", publish.SecurityPartsPrefix) }
	h.delete = func(k string) error { return r.do("delete", k) }
	h.mu.Unlock()
	return r
}

func (r *recorder) do(op, key string) error {
	r.mu.Lock()
	r.ops = append(r.ops, op+" "+key)
	fail := r.fail
	r.mu.Unlock()
	if fail != nil {
		return fail(op, key)
	}
	return nil
}

func (r *recorder) failWith(f func(op, key string) error) {
	r.mu.Lock()
	r.fail = f
	r.mu.Unlock()
}

// take returns the calls recorded and forgets them.
func (r *recorder) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	ops := r.ops
	r.ops = nil
	return ops
}

func count(ops []string, prefix string) int {
	n := 0
	for _, op := range ops {
		if strings.HasPrefix(op, prefix) {
			n++
		}
	}
	return n
}

const (
	putPointer = "put " + publish.SecurityLatestKey
	putPart    = "put " + publish.SecurityPartsPrefix
)

// securitySet fills the security lists and makes set A at securityMadeAt, with a service whose
// clock is at.
func securitySet(t *testing.T, e *env, at *time.Time) *catalog.Service {
	t.Helper()
	fillSecurity(t, e, securityAt)
	*at = securityMadeAt
	svc := e.pushSvc(at)
	makeSecurity(t, svc, true)
	return svc
}

func TestAFirstPushWritesEveryPartThenThePointer(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	id := e.addSecurity(svc, "r2")
	rec := e.record("r2")
	now = now.Add(time.Minute)
	e.pushSecurity(svc, id, false, catalog.Pushed)
	set := e.storedSecurity()
	e.holdsSet("r2", set.Pointer, set.Raw)
	if _, parts := e.securityIn("r2"); !maps.Equal(parts, partsOf(set.Pointer)) {
		t.Fatalf("the bucket holds %v, want %v", parts, partsOf(set.Pointer))
	}
	ops := rec.take()
	if len(ops) < 4 || ops[0] != "read "+publish.SecurityLatestKey || ops[1] != "list "+publish.SecurityPartsPrefix ||
		ops[len(ops)-1] != putPointer || count(ops, putPart) != len(set.Pointer.Parts) || count(ops, "put ") != len(set.Pointer.Parts)+1 ||
		count(ops, "delete ") != 0 {
		t.Fatalf("calls %v", ops)
	}
	for _, k := range keys(t, e.bucket("r2")) {
		if !strings.HasPrefix(k, "v1/security/") {
			t.Errorf("the push wrote %s", k)
		}
	}
	if s := e.securityTarget("r2"); s.pointer != set.Raw || s.err != "" || !at(s.pushedAt, now) || !at(s.verifiedAt, now) ||
		s.cleanupFailed != 0 || s.lastError != "" || s.nucleiError != "" {
		t.Fatalf("%+v", s)
	}
}

func TestThePointerIsWrittenAfterItsParts(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	set := e.storedSecurity()
	id := e.addSecurity(svc, "r2")
	last := "put " + publish.SecurityPartKey(set.Pointer.Parts[len(set.Pointer.Parts)-1].SHA256)
	rec := e.record("r2")
	rec.failWith(func(op, key string) error {
		if op+" "+key == last {
			return errors.New("the bucket refused")
		}
		return nil
	})
	if r := e.pushSecurity(svc, id, false, catalog.Failed); r.Err == nil {
		t.Fatalf("%+v", r)
	}
	if raw, _ := e.securityIn("r2"); raw != "" {
		t.Fatal("a pointer without its last part")
	}
	if s := e.securityTarget("r2"); s.err == "" || s.pointer != "" || s.pushedAt.Valid || s.lastError != "" || s.nucleiError != "" {
		t.Fatalf("%+v", s)
	}
	rec.failWith(nil)
	rec.take()
	e.pushSecurity(svc, id, false, catalog.Pushed)
	e.holdsSet("r2", set.Pointer, set.Raw)
	// the parts the failed push wrote were there: only the last one is put now
	if ops := rec.take(); count(ops, putPart) != 1 || !slices.Contains(ops, last) || ops[len(ops)-1] != putPointer {
		t.Fatalf("calls %v", ops)
	}
	if s := e.securityTarget("r2"); s.err != "" || s.pointer != set.Raw {
		t.Fatalf("the error stayed: %+v", s)
	}
}

func TestAPushOfTheSameSetReadsOnlyThePointer(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	id := e.addSecurity(svc, "r2")
	e.pushSecurity(svc, id, false, catalog.Pushed)
	pushed := now
	rec := e.record("r2")
	now = now.Add(time.Hour)
	if r := e.pushSecurity(svc, id, false, catalog.UpToDate); r.Restored != 0 || r.Err != nil {
		t.Fatalf("%+v", r)
	}
	if ops := rec.take(); !slices.Equal(ops, []string{"read " + publish.SecurityLatestKey}) {
		t.Fatalf("calls %v", ops)
	}
	if s := e.securityTarget("r2"); !at(s.pushedAt, pushed) || !at(s.verifiedAt, pushed) || s.err != "" {
		t.Fatalf("%+v", s)
	}
}

func TestAPushRepairsAMissingPart(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	set := e.storedSecurity()
	id := e.addSecurity(svc, "r2")
	e.pushSecurity(svc, id, false, catalog.Pushed)
	pushed := now
	b := e.bucket("r2")
	gone, cut := publish.SecurityPartKey(set.Pointer.Parts[0].SHA256), publish.SecurityPartKey(set.Pointer.Parts[1].SHA256)
	damage := func() {
		t.Helper()
		data, err := b.ReadAll(t.Context(), cut)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Delete(t.Context(), gone); err != nil {
			t.Fatal(err)
		}
		if err := b.WriteAll(t.Context(), cut, data[:10], nil); err != nil {
			t.Fatal(err)
		}
	}
	damage()
	rec := e.record("r2")
	// the tick, an hour on: the cheap path, as it is
	now = now.Add(time.Hour)
	e.pushSecurity(svc, id, false, catalog.UpToDate)
	if ops := rec.take(); count(ops, "put ") != 0 || count(ops, "list ") != 0 {
		t.Fatalf("calls %v", ops)
	}
	// "Publish security data now": checked and put back, the pointer not written again
	r := e.pushSecurity(svc, id, true, catalog.Pushed)
	if r.Restored != 2 {
		t.Fatalf("%+v", r)
	}
	e.holdsSet("r2", set.Pointer, set.Raw)
	if ops := rec.take(); count(ops, putPart) != 2 || count(ops, putPointer) != 0 || count(ops, "list ") != 1 || count(ops, "delete ") != 0 {
		t.Fatalf("calls %v", ops)
	}
	if line := catalog.SecurityLine(r); !strings.Contains(line, "2 parts were put back") || !strings.HasPrefix(line, "r2: ") {
		t.Errorf("the line: %s", line)
	}
	if s := e.securityTarget("r2"); !at(s.pushedAt, pushed) || !at(s.verifiedAt, now) || s.pointer != set.Raw || s.err != "" {
		t.Fatalf("%+v", s)
	}
	// the same by the tick, once the last check is more than a day old
	damage()
	now = now.Add(25 * time.Hour)
	if r := e.pushSecurity(svc, id, false, catalog.Pushed); r.Restored != 2 {
		t.Fatalf("%+v", r)
	}
	e.holdsSet("r2", set.Pointer, set.Raw)
	if ops := rec.take(); count(ops, putPart) != 2 || count(ops, putPointer) != 0 {
		t.Fatalf("calls %v", ops)
	}
	if s := e.securityTarget("r2"); !at(s.pushedAt, pushed) || !at(s.verifiedAt, now) {
		t.Fatalf("%+v", s)
	}
	// every part there: up to date, and the check recorded
	now = now.Add(time.Hour)
	if r := e.pushSecurity(svc, id, true, catalog.UpToDate); r.Restored != 0 {
		t.Fatalf("%+v", r)
	}
	if ops := rec.take(); count(ops, "put ") != 0 || count(ops, "list ") != 1 {
		t.Fatalf("calls %v", ops)
	}
	if s := e.securityTarget("r2"); !at(s.pushedAt, pushed) || !at(s.verifiedAt, now) {
		t.Fatalf("%+v", s)
	}
}

func TestANewPointerNeverNamesAMissingPart(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	a := e.storedSecurity()
	id := e.addSecurity(svc, "r2")
	e.pushSecurity(svc, id, false, catalog.Pushed)
	now = now.Add(time.Hour)
	e.remakeSecurity(svc, 1)
	bset := e.storedSecurity()
	shared, ok := partRef(bset.Pointer, "cves-2099")
	if was, _ := partRef(a.Pointer, "cves-2099"); !ok || was != shared {
		t.Fatalf("cves-2099 is not a part of both: %+v %+v", was, shared)
	}
	if err := e.bucket("r2").Delete(t.Context(), publish.SecurityPartKey(shared.SHA256)); err != nil {
		t.Fatal(err)
	}
	rec := e.record("r2")
	e.pushSecurity(svc, id, false, catalog.Pushed)
	ops := rec.take()
	put, pointer := slices.Index(ops, "put "+publish.SecurityPartKey(shared.SHA256)), slices.Index(ops, putPointer)
	if put < 0 || pointer < 0 || put > pointer {
		t.Fatalf("calls %v", ops)
	}
	e.holdsSet("r2", bset.Pointer, bset.Raw)
}

func TestASetMadeAfterTheLastUploadIsNotOvertaken(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	id := e.addSecurity(svc, "r2")
	rec := e.record("r2")
	made := 0
	defer catalog.SetSecurityBeforeRecheck(func() {
		if made == 0 {
			rec.mu.Lock()
			n := count(rec.ops, putPointer)
			rec.mu.Unlock()
			if n != 0 {
				t.Errorf("the seam ran after %d pointer writes", n)
			}
			made++
			now = now.Add(time.Minute)
			e.remakeSecurity(svc, 1)
		}
	})()
	e.pushSecurity(svc, id, false, catalog.Pushed)
	bset := e.storedSecurity()
	if made != 1 {
		t.Fatalf("the set was made %d times", made)
	}
	// one pointer written, and it is B's: A's never was
	if ops := rec.take(); count(ops, putPointer) != 1 {
		t.Fatalf("calls %v", ops)
	}
	e.holdsSet("r2", bset.Pointer, bset.Raw)
	if s := e.securityTarget("r2"); s.pointer != bset.Raw {
		t.Fatalf("%+v", s)
	}
}

func TestAListingThatFailsWritesNothing(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	id := e.addSecurity(svc, "r2")
	rec := e.record("r2")
	rec.failWith(func(op, _ string) error {
		if op == "list" {
			return errDenied
		}
		return nil
	})
	if r := e.pushSecurity(svc, id, true, catalog.Failed); r.Err == nil {
		t.Fatalf("%+v", r)
	}
	if ops := rec.take(); count(ops, "put ") != 0 || count(ops, "delete ") != 0 {
		t.Fatalf("calls %v", ops)
	}
	if ks := keys(t, e.bucket("r2")); len(ks) != 0 {
		t.Fatalf("%v", ks)
	}
	if s := e.securityTarget("r2"); s.err == "" || s.pointer != "" || s.verifiedAt.Valid {
		t.Fatalf("%+v", s)
	}
}

func TestThePartsOfTheReplacedPointerStay(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	a := e.storedSecurity()
	id := e.addSecurity(svc, "r2")
	e.pushSecurity(svc, id, false, catalog.Pushed)
	now = now.Add(time.Hour)
	e.remakeSecurity(svc, 1)
	b := e.storedSecurity()
	e.pushSecurity(svc, id, false, catalog.Pushed)
	both := partsOf(a.Pointer)
	maps.Copy(both, partsOf(b.Pointer))
	if _, parts := e.securityIn("r2"); !maps.Equal(parts, both) {
		t.Fatalf("after B: %v, want A's and B's %v", parts, both)
	}
	now = now.Add(time.Hour)
	e.remakeSecurity(svc, 2)
	c := e.storedSecurity()
	e.pushSecurity(svc, id, false, catalog.Pushed)
	both = partsOf(b.Pointer)
	maps.Copy(both, partsOf(c.Pointer))
	_, parts := e.securityIn("r2")
	if !maps.Equal(parts, both) {
		t.Fatalf("after C: %v, want B's and C's %v", parts, both)
	}
	aEPSS, _ := partRef(a.Pointer, "epss")
	if _, there := parts[publish.SecurityPartKey(aEPSS.SHA256)]; there {
		t.Fatal("A's epss part stayed")
	}
	e.holdsSet("r2", c.Pointer, c.Raw)
	if s := e.securityTarget("r2"); s.cleanupFailed != 0 || s.err != "" {
		t.Fatalf("%+v", s)
	}
}

func TestAPartThatCannotBeDeletedIsCounted(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	a := e.storedSecurity()
	id := e.addSecurity(svc, "r2")
	e.pushSecurity(svc, id, false, catalog.Pushed)
	now = now.Add(time.Hour)
	e.remakeSecurity(svc, 1)
	e.pushSecurity(svc, id, false, catalog.Pushed)
	now = now.Add(time.Hour)
	e.remakeSecurity(svc, 2)
	rec := e.record("r2")
	rec.failWith(func(op, _ string) error {
		if op == "delete" {
			return errDenied
		}
		return nil
	})
	r := e.pushSecurity(svc, id, false, catalog.Pushed)
	if s := e.securityTarget("r2"); s.cleanupFailed != 1 || s.err != "" || s.pointer != e.storedSecurity().Raw {
		t.Fatalf("%+v", s)
	}
	if line := catalog.SecurityLine(r); !strings.Contains(line, "1 old part could not be deleted") {
		t.Errorf("the line: %s", line)
	}
	aEPSS, _ := partRef(a.Pointer, "epss")
	if ok, _ := e.bucket("r2").Exists(t.Context(), publish.SecurityPartKey(aEPSS.SHA256)); !ok {
		t.Fatal("deleted")
	}
}

func TestAPushStartsAgainWhenTheSetWasMadeAgain(t *testing.T) {
	t.Run("once", func(t *testing.T) {
		e := newEnv(t)
		var now time.Time
		svc := securitySet(t, e, &now)
		id := e.addSecurity(svc, "r2")
		made := 0
		defer catalog.SetSecurityBeforePartRead(func() {
			if made == 0 {
				made++
				now = now.Add(time.Minute)
				e.remakeSecurity(svc, 1)
			}
		})()
		e.pushSecurity(svc, id, false, catalog.Pushed)
		set := e.storedSecurity()
		e.holdsSet("r2", set.Pointer, set.Raw)
		if s := e.securityTarget("r2"); s.pointer != set.Raw || made != 1 {
			t.Fatalf("%+v (made %d)", s, made)
		}
	})
	t.Run("every time", func(t *testing.T) {
		e := newEnv(t)
		var now time.Time
		svc := securitySet(t, e, &now)
		a := e.storedSecurity()
		id := e.addSecurity(svc, "r2")
		e.pushSecurity(svc, id, false, catalog.Pushed)
		now = now.Add(time.Hour)
		e.remakeSecurity(svc, 1)
		made := 1
		defer catalog.SetSecurityBeforePartRead(func() {
			made++
			now = now.Add(time.Minute)
			e.remakeSecurity(svc, made)
		})()
		if r := e.pushSecurity(svc, id, false, catalog.Failed); r.Err == nil || made != 4 {
			t.Fatalf("%+v (made %d)", r, made)
		}
		e.holdsSet("r2", a.Pointer, a.Raw)
		if s := e.securityTarget("r2"); s.pointer != a.Raw {
			t.Fatalf("%+v", s)
		}
	})
}

func TestNothingIsPushedWhileNoSetIsStored(t *testing.T) {
	e := newEnv(t)
	now := securityMadeAt
	svc := e.pushSvc(&now)
	id := e.addSecurity(svc, "r2")
	// a pointer the target held before a restore emptied the sec_ tables
	held := `{"format":"pulsarcatalog-security/v2","an old":"pointer"}`
	if err := e.bucket("r2").WriteAll(t.Context(), publish.SecurityLatestKey, []byte(held), nil); err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE publish_targets SET security_pointer = $1, security_pushed_at = $2, security_verified_at = $2 WHERE id = $3`, held, securityAt, id)
	before := e.securityTarget("r2")
	for _, verify := range []bool{false, true} {
		r := e.pushSecurity(svc, id, verify, catalog.NoSet)
		if r.Err != nil || r.Name != "r2" {
			t.Fatalf("%+v", r)
		}
	}
	if e.opened != 0 {
		t.Fatalf("the bucket was opened %d times", e.opened)
	}
	if s := e.securityTarget("r2"); s != before {
		t.Fatalf("%+v, was %+v", s, before)
	}
	if raw, parts := e.securityIn("r2"); raw != held || len(parts) != 0 {
		t.Fatalf("%q %v", raw, parts)
	}
	// in the background, a NoSet is not logged
	bg, stop := context.WithCancel(t.Context())
	svc.Background(bg)
	t.Cleanup(func() { stop(); svc.Wait() })
	svc.StartSecurityPush(id)
	svc.StartSecurityPushAll()
	svc.Wait()
	if l := e.logged(); l != "" {
		t.Errorf("logged %q", l)
	}
	if e.opened != 0 {
		t.Fatalf("the bucket was opened %d times", e.opened)
	}
	if line := (catalog.PushResult{Name: "r2", Outcome: catalog.NoSet}).Line(); line != "r2: no security set is made yet" {
		t.Errorf("the catalogue's line of a NoSet: %q", line)
	}
}

// A stored pointer that does not parse (a release tightened the format) is a failed push, not
// NoSet: no bucket is opened, nothing is written, and the text names no place.
func TestAStoredSetThatCannotBeReadIsAFailure(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	id := e.addSecurity(svc, "r2")
	e.exec(`UPDATE sec_set SET pointer = replace(pointer, '"format":', '"format" :')`)
	r := e.pushSecurity(svc, id, true, catalog.Failed)
	if r.Err == nil || !strings.Contains(r.Err.Error(), "the stored security set cannot be read") ||
		strings.Count(r.Err.Error(), "the stored security set") != 1 || strings.Contains(r.Err.Error(), "s3.example") {
		t.Fatalf("%+v", r)
	}
	if e.opened != 0 {
		t.Fatalf("the bucket was opened %d times", e.opened)
	}
	if ks := keys(t, e.bucket("r2")); len(ks) != 0 {
		t.Fatalf("%v", ks)
	}
}

func TestAPointerThatCannotBeReadIsNotWrittenOver(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	id := e.addSecurity(svc, "r2")
	held := `{"format":"pulsarcatalog-security/v3"}`
	if err := e.bucket("r2").WriteAll(t.Context(), publish.SecurityLatestKey, []byte(held), nil); err != nil {
		t.Fatal(err)
	}
	rec := e.record("r2")
	for _, verify := range []bool{false, true} {
		if r := e.pushSecurity(svc, id, verify, catalog.Failed); r.Err == nil {
			t.Fatalf("%+v", r)
		}
	}
	if ops := rec.take(); count(ops, "put ") != 0 || count(ops, "delete ") != 0 || count(ops, "list ") != 0 {
		t.Fatalf("calls %v", ops)
	}
	if raw, parts := e.securityIn("r2"); raw != held || len(parts) != 0 {
		t.Fatalf("%q %v", raw, parts)
	}
	if s := e.securityTarget("r2"); s.err == "" || s.pointer != "" {
		t.Fatalf("%+v", s)
	}
}

func TestATargetThatDoesNotTakeSecurityDataIsOff(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	plain := e.add(svc, "plain", "")
	off := e.addSecurity(svc, "off")
	if err := svc.SwitchTarget(t.Context(), off, store.KindSecurity, false, "owner"); err != nil { // its own switch, not the catalogue's
		t.Fatal(err)
	}
	for _, id := range []int32{plain, off} {
		for _, verify := range []bool{false, true} {
			e.pushSecurity(svc, id, verify, catalog.Off)
		}
	}
	if e.opened != 0 {
		t.Fatalf("a bucket was opened %d times", e.opened)
	}
	for _, name := range []string{"plain", "off"} {
		if s := e.securityTarget(name); s != (securityTarget{}) {
			t.Errorf("%s: %+v", name, s)
		}
	}
	// in the background, an Off is not logged (the make's own line is before)
	before := e.logged()
	bg, stop := context.WithCancel(t.Context())
	svc.Background(bg)
	t.Cleanup(func() { stop(); svc.Wait() })
	svc.StartSecurityPush(plain)
	svc.StartSecurityPush(off)
	svc.Wait()
	if l := strings.TrimPrefix(e.logged(), before); l != "" {
		t.Errorf("logged %q", l)
	}
}

func TestASecurityPushRunsBesideTheOthers(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	id := e.addSecurity(svc, "r2")
	cl, taken, err := e.st.TryLockPushTarget(t.Context(), id)
	if err != nil || !taken {
		t.Fatal(taken, err)
	}
	defer cl.Release()
	nl, taken, err := e.st.TryLockNucleiPush(t.Context(), id)
	if err != nil || !taken {
		t.Fatal(taken, err)
	}
	defer nl.Release()
	e.pushSecurity(svc, id, false, catalog.Pushed)
	sl, taken, err := e.st.TryLockSecurityPush(t.Context(), id)
	if err != nil || !taken {
		t.Fatal(taken, err)
	}
	defer sl.Release()
	if r := e.pushSecurity(svc, id, true, catalog.Busy); r.Name != "r2" {
		t.Fatalf("%+v", r)
	}
}

func TestPushAllPushesEveryTargetThatTakesIt(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	set := e.storedSecurity()
	e.addSecurity(svc, "on-with")
	e.add(svc, "on-without", "")
	off := e.addSecurity(svc, "off-with") // takes the set, its catalogue is off: the set is pushed to it all the same
	e.exec(`UPDATE publish_targets SET enabled = false WHERE id = $1`, off)
	bg, stop := context.WithCancel(t.Context())
	svc.Background(bg)
	t.Cleanup(func() { stop(); svc.Wait() })
	svc.StartSecurityPushAll()
	svc.Wait()
	e.holdsSet("on-with", set.Pointer, set.Raw)
	e.holdsSet("off-with", set.Pointer, set.Raw)
	if raw, parts := e.securityIn("on-without"); raw != "" || len(parts) != 0 {
		t.Errorf("on-without: %q %v", raw, parts)
	}
	if !strings.Contains(e.logged(), "on-with: ") {
		t.Errorf("the log: %s", e.logged())
	}
	// the tick, an hour on, does not check the parts again (verify false), and an unchanged set is
	// not logged
	before := e.logged()
	rec := e.record("on-with")
	now = now.Add(time.Hour)
	svc.StartSecurityPushAll()
	svc.Wait()
	if after := e.logged(); after != before {
		t.Errorf("logged %q", strings.TrimPrefix(after, before))
	}
	if ops := rec.take(); !slices.Equal(ops, []string{"read " + publish.SecurityLatestKey}) {
		t.Fatalf("calls %v", ops)
	}
}

func TestAFailureNamesNoPlace(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	const bucket = "secret-bucket-7"
	id := e.addInput(svc, catalog.TargetInput{Name: "r2", Endpoint: "https://s3.example", Region: "auto", Bucket: bucket,
		AccessKey: "access-r2", SecretKey: "secret-r2"}, store.KindSecurity)
	bg, stop := context.WithCancel(t.Context())
	svc.Background(bg)
	t.Cleanup(func() { stop(); svc.Wait() })
	rec := e.record(bucket)
	refused := errors.New("PUT https://s3.example/" + bucket + "/v1/security: access refused by " + bucket)
	for _, failing := range []string{"read", "list", "put"} {
		rec.failWith(func(op, _ string) error {
			if op == failing {
				return refused
			}
			return nil
		})
		before := e.logged()
		svc.StartSecurityPush(id)
		svc.Wait()
		line := strings.TrimPrefix(e.logged(), before)
		s := e.securityTarget("r2")
		if s.err == "" || !strings.Contains(line, "r2: ") {
			t.Fatalf("%s: error %q, log %q", failing, s.err, line)
		}
		for _, place := range []string{"s3.example", bucket, "access refused", "access-r2", "secret-r2"} {
			if strings.Contains(s.err, place) || strings.Contains(line, place) {
				t.Errorf("%s: %q is named: error %q, log %q", failing, place, s.err, line)
			}
		}
	}
}

// killSecurityPushLock ends the session holding a target's security push lock.
func (e *env) killSecurityPushLock() {
	if n := e.count(`SELECT count(*) FROM (SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype = 'advisory' AND granted
		AND classid::bigint = 7050247 AND database = (SELECT oid FROM pg_database WHERE datname = current_database())) x`); n != 1 {
		e.t.Errorf("%d security push lock sessions ended", n)
	}
}

func TestALostSecurityLockWritesNoPointerAndDeletesNothing(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	a := e.storedSecurity()
	id := e.addSecurity(svc, "r2")
	rec := e.record("r2")
	// lost while a part is written: no pointer
	rec.failWith(func(op, key string) error {
		if op == "put" && strings.HasPrefix(key, publish.SecurityPartsPrefix) {
			rec.failWith(nil)
			e.killSecurityPushLock()
		}
		return nil
	})
	e.pushSecurity(svc, id, false, catalog.Failed)
	if raw, _ := e.securityIn("r2"); raw != "" {
		t.Fatal("a pointer was written after the lock was lost")
	}
	if s := e.securityTarget("r2"); s.err == "" || s.pointer != "" {
		t.Fatalf("%+v", s)
	}
	e.pushSecurity(svc, id, false, catalog.Pushed)
	now = now.Add(time.Hour)
	e.remakeSecurity(svc, 1)
	e.pushSecurity(svc, id, false, catalog.Pushed)
	now = now.Add(time.Hour)
	e.remakeSecurity(svc, 2)
	c := e.storedSecurity()
	// lost while the pointer is written: nothing is deleted
	rec.take()
	rec.failWith(func(op, key string) error {
		if op+" "+key == putPointer {
			rec.failWith(nil)
			e.killSecurityPushLock()
		}
		return nil
	})
	e.pushSecurity(svc, id, false, catalog.Failed)
	if ops := rec.take(); count(ops, "delete ") != 0 {
		t.Fatalf("calls %v", ops)
	}
	aEPSS, _ := partRef(a.Pointer, "epss")
	if ok, _ := e.bucket("r2").Exists(t.Context(), publish.SecurityPartKey(aEPSS.SHA256)); !ok {
		t.Fatal("A's epss part was deleted after the lock was lost")
	}
	// the pointer is C's, its record is not: the next tick checks the parts and records it
	e.holdsSet("r2", c.Pointer, c.Raw)
	e.pushSecurity(svc, id, false, catalog.UpToDate)
	if ops := rec.take(); count(ops, "list ") != 1 || count(ops, "put ") != 0 {
		t.Fatalf("calls %v", ops)
	}
	if s := e.securityTarget("r2"); s.pointer != c.Raw || s.err != "" {
		t.Fatalf("%+v", s)
	}
}

// A push that failed (the check found a part missing and could not put it back) is not forgotten
// by the next tick: the target's error sends it past the cheap path, so it lists again.
func TestAFailedCheckIsCheckedAgainByTheNextTick(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	set := e.storedSecurity()
	id := e.addSecurity(svc, "r2")
	e.pushSecurity(svc, id, false, catalog.Pushed)
	checked := now
	gone := publish.SecurityPartKey(set.Pointer.Parts[0].SHA256)
	if err := e.bucket("r2").Delete(t.Context(), gone); err != nil {
		t.Fatal(err)
	}
	rec := e.record("r2")
	refuse := func(what string) {
		rec.failWith(func(op, _ string) error {
			if op == what {
				return errDenied
			}
			return nil
		})
	}
	// "Publish security data now": the put is refused
	refuse("put")
	now = now.Add(time.Hour)
	e.pushSecurity(svc, id, true, catalog.Failed)
	if s := e.securityTarget("r2"); s.err == "" || !at(s.verifiedAt, checked) {
		t.Fatalf("%+v", s)
	}
	// the tick lists again; a listing that still fails keeps its error
	refuse("list")
	rec.take()
	now = now.Add(5 * time.Minute)
	e.pushSecurity(svc, id, false, catalog.Failed)
	if ops := rec.take(); count(ops, "list ") != 1 {
		t.Fatalf("calls %v", ops)
	}
	if s := e.securityTarget("r2"); s.err == "" {
		t.Fatalf("the error was cleared: %+v", s)
	}
	// the next tick puts the part back and clears the error
	rec.failWith(nil)
	now = now.Add(5 * time.Minute)
	if r := e.pushSecurity(svc, id, false, catalog.Pushed); r.Restored != 1 {
		t.Fatalf("%+v", r)
	}
	e.holdsSet("r2", set.Pointer, set.Raw)
	if s := e.securityTarget("r2"); s.err != "" || !at(s.verifiedAt, now) {
		t.Fatalf("%+v", s)
	}
}

// "Publish security data now" checks the parts, however recent the last check.
func TestTheButtonChecksTheParts(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	set := e.storedSecurity()
	id := e.addSecurity(svc, "r2")
	e.pushSecurity(svc, id, false, catalog.Pushed)
	gone := publish.SecurityPartKey(set.Pointer.Parts[0].SHA256)
	if err := e.bucket("r2").Delete(t.Context(), gone); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	bg, stop := context.WithCancel(t.Context())
	svc.Background(bg)
	t.Cleanup(func() { stop(); svc.Wait() })
	svc.StartSecurityPush(id)
	svc.Wait()
	e.holdsSet("r2", set.Pointer, set.Raw)
	if l := e.logged(); !strings.Contains(l, "r2: ") || !strings.Contains(l, "1 part was put back") {
		t.Errorf("the log: %q", l)
	}
}

// The tick's cheap path rests on the target's own latest.json, not on the database's record of
// it: a pointer deleted on the target, or replaced by an older set's, is written again once the
// parts are checked.
func TestTheTickReadsTheTargetsOwnPointer(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	a := e.storedSecurity()
	id := e.addSecurity(svc, "r2")
	e.pushSecurity(svc, id, false, catalog.Pushed)
	now = now.Add(time.Hour)
	e.remakeSecurity(svc, 1)
	bset := e.storedSecurity()
	e.pushSecurity(svc, id, false, catalog.Pushed)
	b := e.bucket("r2")
	rec := e.record("r2")
	for name, damage := range map[string]func() error{
		"deleted":  func() error { return b.Delete(t.Context(), publish.SecurityLatestKey) },
		"replaced": func() error { return b.WriteAll(t.Context(), publish.SecurityLatestKey, []byte(a.Raw), nil) },
	} {
		if err := damage(); err != nil {
			t.Fatal(err)
		}
		rec.take()
		now = now.Add(time.Minute)
		e.pushSecurity(svc, id, false, catalog.Pushed)
		ops := rec.take()
		list, pointer := slices.Index(ops, "list "+publish.SecurityPartsPrefix), slices.Index(ops, putPointer)
		if list < 0 || pointer < list {
			t.Fatalf("%s: calls %v", name, ops)
		}
		e.holdsSet("r2", bset.Pointer, bset.Raw)
	}
}

// A target moved to another place during its push is pushed again where it is now: the new place
// holds the whole set, the switch stays, the record is the new place's.
func TestATargetMovedDuringItsSecurityPushIsPushedWhereItIsNow(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	set := e.storedSecurity()
	id := e.addSecurity(svc, "r2")
	moved := false
	defer catalog.SetSecurityBeforeRecheck(func() {
		if !moved {
			moved = true
			if err := svc.EditTarget(t.Context(), id, catalog.TargetInput{Name: "r2", Endpoint: "https://s3.example", Bucket: "elsewhere"}, "owner"); err != nil {
				t.Error(err)
			}
		}
	})()
	e.pushSecurity(svc, id, false, catalog.Pushed)
	if !moved {
		t.Fatal("the seam did not run")
	}
	e.holdsSet("elsewhere", set.Pointer, set.Raw)
	if s := e.securityTarget("r2"); s.pointer != set.Raw || s.err != "" || !at(s.verifiedAt, now) {
		t.Fatalf("%+v", s)
	}
	if g, err := e.st.PublishTarget(t.Context(), id); err != nil || !g.Security || g.Bucket != "elsewhere" {
		t.Fatalf("%+v %v", g, err)
	}
}

// A target that held no pointer has nothing of ours to clean up: an object of the part form put
// there before the first push stays, and goes with the push of the next new pointer.
func TestTheFirstPushDeletesNothing(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	id := e.addSecurity(svc, "r2")
	stray := publish.SecurityPartKey(sumOf("a part of someone else's"))
	if err := e.bucket("r2").WriteAll(t.Context(), stray, []byte("x"), nil); err != nil {
		t.Fatal(err)
	}
	e.pushSecurity(svc, id, false, catalog.Pushed)
	if ok, _ := e.bucket("r2").Exists(t.Context(), stray); !ok {
		t.Fatal("the first push deleted")
	}
	now = now.Add(time.Hour)
	e.remakeSecurity(svc, 1)
	e.pushSecurity(svc, id, false, catalog.Pushed)
	if ok, _ := e.bucket("r2").Exists(t.Context(), stray); ok {
		t.Fatal("the stray part stayed after the next new pointer")
	}
}

func TestATargetThatHoldsAV1SetIsWrittenOver(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	id := e.addSecurity(svc, "r2")
	v1 := `{"format":"pulsarcatalog-security/v1","made_at":"2026-12-15T09:11:00.000Z","feeds":{"cvelist":{"version":"a","imported_at":"2026-12-15T09:00:00.000Z"},"nvd":{"version":"b","imported_at":"2026-12-15T09:01:00.000Z"},"kev":{"version":"c","imported_at":"2026-12-15T09:02:00.000Z"},"epss":{"version":"d","imported_at":"2026-12-15T09:03:00.000Z"},"exploitdb":{"version":"e","imported_at":"2026-12-15T09:04:00.000Z"},"metasploit":{"version":"f","imported_at":"2026-12-15T09:05:00.000Z"},"pocgithub":{"version":"g","imported_at":"2026-12-15T09:06:00.000Z"}},"names_built_at":"2026-12-15T09:10:00.000Z","parts":[{"name":"cves-2024","sha256":"%s","bytes":10,"rows":1}]}`
	v1 = fmt.Sprintf(v1, strings.Repeat("a", 64))
	oldPart := publish.SecurityPartKey(strings.Repeat("a", 64))
	ctx := t.Context()
	if err := e.bucket("r2").WriteAll(ctx, publish.SecurityLatestKey, []byte(v1), nil); err != nil {
		t.Fatal(err)
	}
	if err := e.bucket("r2").WriteAll(ctx, oldPart, []byte("old part"), nil); err != nil {
		t.Fatal(err)
	}
	first := e.storedSecurity()
	if r := e.pushSecurity(svc, id, false, catalog.Pushed); r.Err != nil {
		t.Fatalf("%+v", r)
	}
	raw, parts := e.securityIn("r2")
	if raw != first.Raw {
		t.Fatalf("the pointer is %q", raw)
	}
	if _, ok := parts[oldPart]; !ok {
		t.Error("the v1 part was deleted by the first push")
	}
	// the set changes: the next push cleans up
	scores := slices.Clone(fixtureEPSS)
	scores[3].Score = "0.99000"
	if err := e.st.ReplaceEPSS(ctx, "2026-12-15", scores, securityAt.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	makeSecurity(t, svc, true)
	next := e.storedSecurity()
	if next.Raw == first.Raw {
		t.Fatal("the set did not change")
	}
	if r := e.pushSecurity(svc, id, false, catalog.Pushed); r.Err != nil {
		t.Fatalf("%+v", r)
	}
	raw, parts = e.securityIn("r2")
	if raw != next.Raw {
		t.Fatalf("the pointer is %q", raw)
	}
	if _, ok := parts[oldPart]; ok {
		t.Error("the v1 part is still there")
	}
	// the clean-up keeps what either pointer names: the parts of the pointer before and of the
	// new one are all there
	for _, p := range []secset.Pointer{first.Pointer, next.Pointer} {
		for k, size := range partsOf(p) {
			if got, ok := parts[k]; !ok || got != size {
				t.Errorf("part %s: %d %v, want %d", k, got, ok, size)
			}
		}
	}
}

// The upgrade as a whole. As the release before leaves it: the lists imported without
// end-of-life (no import of it, feeds.eol has no version), a v1 pointer stored in sec_set, and
// the same v1 pointer and its parts on the target. The v1 pointer names the real parts of the
// fixture's set that are not end-of-life (the 26 other parts, whose rows and so names do not
// change). With this release a make waits, and the push fails and changes nothing on the target;
// once end-of-life is imported a v2 set is made and pushed with nothing done by hand: the puts
// are the three eol parts and the pointer, and nothing is deleted.
func TestTheUpgradeFromV1HealsWhenEndOfLifeIsImported(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now) // the lists as the fixture's helper imports them, and a v2 set from them
	ctx := t.Context()
	id := e.addSecurity(svc, "r2")
	v2 := e.storedSecurity()

	// the v1 text: v2's without feeds.eol and the eol parts, its format v1
	var doc map[string]json.RawMessage
	if err := json.Unmarshal([]byte(v2.Raw), &doc); err != nil {
		t.Fatal(err)
	}
	var feeds map[string]json.RawMessage
	if err := json.Unmarshal(doc["feeds"], &feeds); err != nil {
		t.Fatal(err)
	}
	delete(feeds, "eol")
	var refs []secset.PartRef
	for _, ref := range v2.Pointer.Parts {
		if !strings.HasPrefix(ref.Name, "eol-") {
			refs = append(refs, ref)
		}
	}
	if len(refs) != len(v2.Pointer.Parts)-3 {
		t.Fatalf("%d parts of %d are not end-of-life", len(refs), len(v2.Pointer.Parts))
	}
	var err error
	if doc["feeds"], err = json.Marshal(feeds); err != nil {
		t.Fatal(err)
	}
	if doc["parts"], err = json.Marshal(refs); err != nil {
		t.Fatal(err)
	}
	doc["format"] = json.RawMessage(`"pulsarcatalog-security/v1"`)
	v1b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	v1 := string(v1b)

	// the database as the release before left it: no end-of-life import, the v1 pointer stored
	e.exec(`DELETE FROM sec_eol_products`)
	e.exec(`DELETE FROM sec_feeds WHERE name = 'eol'`)
	e.exec(`UPDATE sec_set SET pointer = $1`, v1)
	// the target holds the v1 pointer and its parts
	bucket := e.bucket("r2")
	if err := bucket.WriteAll(ctx, publish.SecurityLatestKey, []byte(v1), nil); err != nil {
		t.Fatal(err)
	}
	for _, ref := range refs {
		data, ok, err := e.st.SecurityPartData(ctx, ref.SHA256)
		if err != nil || !ok {
			t.Fatalf("part %s: %v %v", ref.Name, ok, err)
		}
		if err := bucket.WriteAll(ctx, publish.SecurityPartKey(ref.SHA256), data, nil); err != nil {
			t.Fatal(err)
		}
	}
	rawBefore, partsBefore := e.securityIn("r2")
	if rawBefore != v1 || len(partsBefore) != len(refs) {
		t.Fatalf("the target holds %.60s… and %d parts", rawBefore, len(partsBefore))
	}

	// this release: the make waits, the push fails, the bucket is untouched
	rec := e.record("r2")
	made, waits, err := svc.MakeSecuritySet(ctx)
	if err != nil || made || !strings.Contains(waits, "the list eol was never imported") {
		t.Fatalf("MakeSecuritySet = %v, %q, %v", made, waits, err)
	}
	r := e.pushSecurity(svc, id, false, catalog.Failed)
	if r.Err == nil || !strings.Contains(r.Err.Error(), "the stored security set cannot be read") {
		t.Fatalf("%+v", r)
	}
	if ops := rec.take(); count(ops, "put ") != 0 || count(ops, "delete ") != 0 {
		t.Fatalf("calls %v", ops)
	}
	if raw, parts := e.securityIn("r2"); raw != rawBefore || !maps.Equal(parts, partsBefore) {
		t.Fatalf("the target changed: %.60s… %d parts", raw, len(parts))
	}
	if st := e.securityTarget("r2"); st.err != "" || st.pointer != "" {
		t.Fatalf("the failure is recorded on the target: %+v", st)
	}

	// end-of-life is imported: a v2 set is made and the push succeeds
	if err := e.st.ReplaceEOL(ctx, strings.Repeat("0e0f", 16), fixtureEOL, 0, 0, securityAt.Add(7*time.Minute)); err != nil {
		t.Fatal(err)
	}
	makeSecurity(t, svc, true)
	set := e.storedSecurity()
	if set.Pointer.Format != secset.Format || len(set.Pointer.Parts) != len(refs)+3 {
		t.Fatalf("the set made: %s with %d parts", set.Pointer.Format, len(set.Pointer.Parts))
	}
	rec.take()
	e.pushSecurity(svc, id, false, catalog.Pushed)
	ops := rec.take()
	if count(ops, "put ") != 4 || count(ops, putPointer) != 1 || count(ops, putPart) != 3 || count(ops, "delete ") != 0 {
		t.Fatalf("calls %v", ops)
	}
	e.holdsSet("r2", set.Pointer, set.Raw)
	if _, parts := e.securityIn("r2"); !maps.Equal(parts, partsOf(set.Pointer)) {
		t.Fatalf("the target holds %d parts, the set names %d", len(parts), len(set.Pointer.Parts))
	}
}
