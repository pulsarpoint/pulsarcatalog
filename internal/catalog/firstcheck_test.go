package catalog_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// pointerAt puts latest.json naming v (with the file of v holding file) into bucket name.
func (e *env) pointerAt(name string, v int64, file string) {
	e.t.Helper()
	e.writeAhead(name, publish.Pointer{Version: v, SHA256: sum([]byte(file)), Bytes: int64(len(file)), CreatedAt: "2026-12-07T10:00:00.000Z"}, v, []byte(file))
}

// settled waits until a version above above is the newest and every target named holds it.
func (e *env) settled(above int64, names ...string) int64 {
	e.t.Helper()
	var v int64
	waitFor(e.t, "every target to hold the same newest version", func() bool {
		f, ok, err := e.st.PublishedFileInfo(e.t.Context())
		if err != nil || !ok || f.Version <= above {
			return false
		}
		for _, n := range names {
			if got, _ := e.pushed(n); got != f.Version {
				return false
			}
		}
		v = f.Version
		return true
	})
	return v
}

// Scenario A: R2 holds 4 (the restored newest); RustFS holds a 5 the restored database never
// made. A change is pending, so the restored database would take 5. After the start both hold
// a version above 5 with the same bytes, and R2 never receives a "5".
func TestTheStartChecksEveryTargetBeforeTheFirstMake(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.add(svc, "r2", "")
	e.add(svc, "rustfs", "")
	for i, b := range [][]string{{"Nginx"}, {"Nginx", "Caddy"}, {"Nginx", "Caddy", "Lighttpd"}, {"Nginx", "Lighttpd"}} {
		e.storeImport(batch(string(rune('a'+i)), b...))
		if v, res, err := svc.MakeAndPush(t.Context()); err != nil || v != int64(i+1) || outcomes(res) != "r2=pushed rustfs=pushed" {
			t.Fatalf("%d %+v %v", v, res, err)
		}
	}
	e.pointerAt("rustfs", 5, "the live database's version 5")
	e.storeImport(batch("e", "Nginx")) // pending: the restored database would take 5
	e.hook("r2").wrote = nil
	start := e.svc()
	bg, stop := context.WithCancel(t.Context())
	start.Background(bg)
	t.Cleanup(func() { stop(); start.Wait() })
	start.CheckFirst(bg)
	v := e.settled(4, "r2", "rustfs")
	if v <= 5 {
		t.Fatalf("the version after the start is %d", v)
	}
	if !slices.Equal(file(t, e.bucket("r2"), "", v), file(t, e.bucket("rustfs"), "", v)) {
		t.Fatal("the two targets hold other bytes under one number")
	}
	if slices.Contains(e.hook("r2").written(), publish.VersionKey(5)) {
		t.Fatalf("r2 received a 5: %v", e.hook("r2").written())
	}
}

// Scenario B: two targets ahead by different amounts (8 and 10): the next version is above 10
// on both, and the one at 8 never receives a 9 or a 10.
func TestTargetsAheadByDifferentAmountsGetAVersionAboveBoth(t *testing.T) {
	for _, start := range []bool{true, false} {
		name := "a background push"
		if start {
			name = "the start"
		}
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			svc := e.svc()
			e.add(svc, "eight", "")
			e.add(svc, "ten", "")
			e.storeImport(batch("a", "Nginx"))
			if _, err := svc.Make(t.Context()); err != nil {
				t.Fatal(err)
			}
			e.pointerAt("eight", 8, "eight")
			e.pointerAt("ten", 10, "ten")
			// "ten" answers only after "eight" was found ahead and a version above 1 was made, or
			// half a second after "eight" was found ahead when none is (a make that ran before the
			// whole batch was checked would have run by then)
			var mu sync.Mutex
			var since time.Time
			released := false
			e.hook("ten").set(nil, func(ctx context.Context, _ string) error {
				mu.Lock()
				defer mu.Unlock()
				for !released {
					if _, last := e.pushed("eight"); last != "" {
						if since.IsZero() {
							since = time.Now()
						}
						if e.count(`SELECT count(*) FROM published_versions`) > 1 || time.Since(since) > 500*time.Millisecond {
							released = true // only the first read waits
						}
					}
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-time.After(10 * time.Millisecond):
					}
				}
				return nil
			})
			s := e.svc()
			bg, stop := context.WithCancel(t.Context())
			s.Background(bg)
			t.Cleanup(func() { stop(); s.Wait() })
			if start {
				s.CheckFirst(bg)
			} else {
				s.StartPushAll(false)
			}
			v := e.settled(1, "eight", "ten")
			if v <= 10 {
				t.Fatalf("version %d", v)
			}
			for _, k := range []string{publish.VersionKey(9), publish.VersionKey(10)} {
				if slices.Contains(e.hook("eight").written(), k) {
					t.Fatalf("eight received %s: %v", k, e.hook("eight").written())
				}
			}
		})
	}
}

// A first check that hangs holds the first make: a request's make answers busy, the waiting
// make says so, the page names the target; switching its catalogue off (or removing it) releases it.
func TestAFirstCheckThatHangsHoldsTheFirstMakeUntilTheTargetIsOff(t *testing.T) {
	for _, how := range []string{"off", "removed"} {
		t.Run(how, func(t *testing.T) {
			e := newEnv(t)
			svc := e.svc()
			hangs := e.add(svc, "hangs", "")
			e.add(svc, "fine", "")
			e.hook("hangs").set(nil, func(ctx context.Context, _ string) error { <-ctx.Done(); return ctx.Err() })
			s := e.svc()
			bg, stop := context.WithCancel(t.Context())
			s.Background(bg)
			t.Cleanup(func() { stop(); s.Wait() })
			s.CheckFirst(bg)
			e.storeImport(batch("a", "Nginx"))
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			waitFor(t, "the fine target's check", func() bool { return slices.Equal(s.WaitingFor(), []string{"hangs"}) })
			if v, err := s.MakeNow(ctx); !errors.Is(err, catalog.ErrPublishBusy) || v != 0 {
				t.Fatalf("a request's make: %d %v", v, err)
			}
			if v, err := s.MakeIfPending(ctx); err != nil || v != 0 {
				t.Fatalf("the tick's make: %d %v", v, err)
			}
			if v, err := s.Make(ctx); !errors.Is(err, catalog.ErrChecksPending) || v != 0 || !strings.Contains(err.Error(), "first check") {
				t.Fatalf("a waiting make: %d %v", v, err)
			}
			if p, _ := e.state(); !p {
				t.Fatal("pending was taken")
			}
			if n := e.count(`SELECT count(*) FROM published_versions`); n != 0 {
				t.Fatalf("%d versions made", n)
			}
			switch how {
			case "off":
				if err := s.SwitchTarget(ctx, hangs, store.KindCatalogue, false, "owner"); err != nil {
					t.Fatal(err)
				}
			case "removed":
				if err := s.RemoveTarget(ctx, hangs); err != nil {
					t.Fatal(err)
				}
			}
			if w := s.WaitingFor(); len(w) != 0 {
				t.Fatalf("still waiting for %v", w)
			}
			if v := e.settled(0, "fine"); v != 1 {
				t.Fatalf("version %d", v)
			}
		})
	}
}

// The hold is on from the moment CheckFirst is called: a make tried before it has read the
// targets is held (a request's answers busy), and none is made.
func TestTheHoldIsOnBeforeTheTargetsAreRead(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.add(svc, "r2", "")
	e.storeImport(batch("a", "Nginx"))
	s := e.svc()
	bg, stop := context.WithCancel(t.Context())
	s.Background(bg)
	t.Cleanup(func() { stop(); s.Wait() })
	reset := catalog.SetBeforeTargetsRead(func() {
		if v, err := s.MakeNow(t.Context()); !errors.Is(err, catalog.ErrPublishBusy) || v != 0 {
			t.Errorf("a request's make before the read: %d %v", v, err)
		}
		if v, err := s.Make(t.Context()); !errors.Is(err, catalog.ErrChecksPending) || v != 0 {
			t.Errorf("a waiting make before the read: %d %v", v, err)
		}
	})
	defer reset()
	s.CheckFirst(bg)
	if v := e.settled(0, "r2"); v != 1 {
		t.Fatalf("version %d", v)
	}
}

// A check that finds a push of its target running waits for it and then reads the pointer
// itself: a busy target does not count as checked.
func TestABusyTargetIsCheckedWhenItsPushEnds(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	busy := e.add(svc, "busy", "")
	e.add(svc, "free", "")
	lock, taken, err := e.st.TryLockPushTarget(t.Context(), busy) // a push of it runs
	if err != nil || !taken {
		t.Fatal(taken, err)
	}
	s := e.svc()
	bg, stop := context.WithCancel(t.Context())
	s.Background(bg)
	t.Cleanup(func() { stop(); s.Wait() })
	s.CheckFirst(bg)
	waitFor(t, "the free target's check", func() bool { return slices.Equal(s.WaitingFor(), []string{"busy"}) })
	time.Sleep(200 * time.Millisecond) // a busy check counted as done would have opened the hold by now
	if w := s.WaitingFor(); !slices.Equal(w, []string{"busy"}) {
		t.Fatalf("waiting for %v while the busy target's push runs", w)
	}
	lock.Release()
	waitFor(t, "the hold to open", func() bool { return len(s.WaitingFor()) == 0 })
}
