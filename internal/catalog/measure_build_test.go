//go:build fixtures && measure

package catalog_test

// The measurement of one real version with its icons (docs/superpowers/specs/
// 2026-12-08-icons-published-design.md, "Measured (2026-12-08, with icons)"): a throwaway
// database of the tests' Postgres imports and merges a real Wappalyzer archive, a real
// companycollect checkout (its six files and the logos) and definitions/, as serve does, and
// makes one version. Run it with
//
//	PC_MEASURE_FORK_SRC=<the archive's src/, unpacked> PC_MEASURE_FORK_COMMIT=<its commit> \
//	PC_MEASURE_COMPANYCOLLECT=<a companycollect checkout> [PC_MEASURE_REGISTRY=<a registry file>] \
//	go test -count=1 -tags fixtures,measure -run '^TestMeasureARealVersionWithIcons$' -v ./internal/catalog/
//
// It reads the inputs only and writes nothing outside the throwaway database.

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/companycollect"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/wappalyzer"
)

func TestMeasureARealVersionWithIcons(t *testing.T) {
	src, commit, cc := os.Getenv("PC_MEASURE_FORK_SRC"), os.Getenv("PC_MEASURE_FORK_COMMIT"), os.Getenv("PC_MEASURE_COMPANYCOLLECT")
	if src == "" || commit == "" || cc == "" {
		t.Fatal("PC_MEASURE_FORK_SRC, PC_MEASURE_FORK_COMMIT and PC_MEASURE_COMPANYCOLLECT are required")
	}
	f := newFixture(t)
	ctx := t.Context()
	size := func(q string) int64 {
		var n int64
		if err := f.d.QueryRowContext(ctx, q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	dbSize := `SELECT pg_database_size(current_database())`
	iconTables := `SELECT pg_total_relation_size('icon_blobs') + pg_total_relation_size('icon_refs')`
	f.d.ExecContext(ctx, `CHECKPOINT`)
	before := size(dbSize)

	start := time.Now()
	fork, warnings, err := wappalyzer.Read(os.DirFS(src), commit)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("wappalyzer read in %v: %d records, %d icons, %d warnings %q", time.Since(start).Round(time.Millisecond), len(fork.Records), len(fork.Icons),
		len(warnings), warnings)
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	heapBefore, sysBefore := ms.HeapAlloc, ms.Sys
	peak := heapPeak(t)
	start = time.Now()
	res, err := f.st.Import(ctx, fork, nil, "m", fixtureTime)
	if err != nil {
		t.Fatal(err)
	}
	heapMax, sysMax := peak()
	t.Logf("import alone %v; Go heap in use %d bytes before it (the batch read), at most %d during it; memory from the OS %d before, at most %d during",
		time.Since(start).Round(time.Millisecond), heapBefore, heapMax, sysBefore, sysMax)
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err == nil {
		t.Logf("the process's peak resident size so far: %d (ru_maxrss: bytes on macOS, KiB on Linux)", ru.Maxrss)
	}
	if _, err := f.st.Merge(ctx, res.ID, fixtureTime); err != nil {
		t.Fatal(err)
	}
	t.Logf("wappalyzer imported and merged in %v", time.Since(start).Round(time.Millisecond))
	ccb, warnings, err := companycollect.Read(os.DirFS(cc))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("companycollect: %d records, %d logos, %d warnings %q", len(ccb.Records), len(ccb.Icons), len(warnings), warnings)
	f.importBatch(ccb)
	if reg := os.Getenv("PC_MEASURE_REGISTRY"); reg != "" {
		rb, err := registry.ReadFile(reg)
		if err != nil {
			t.Fatal(err)
		}
		f.importBatch(rb)
		t.Logf("registry: %d records", len(rb.Records))
	}
	f.definitions()

	var bytesIn int64
	for _, ic := range append(append([]source.Icon{}, fork.Icons...), ccb.Icons...) {
		bytesIn += int64(len(ic.Data))
	}
	f.d.ExecContext(ctx, `CHECKPOINT`)
	t.Logf("icon tables: %d bytes (icon_blobs %d rows, %d bytes of data); the database grew %d bytes over the imports (%d before)",
		size(iconTables), size(`SELECT count(*) FROM icon_blobs`), size(`SELECT COALESCE(sum(bytes), 0) FROM icon_blobs`), size(dbSize)-before, before)

	svc := catalog.New(f.st, func() time.Time { return fixtureTime })
	start = time.Now()
	snap, _, err := f.st.PublishSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	built := time.Since(start)
	js, err := snap.Encode()
	if err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	v, err := svc.Make(ctx)
	if err != nil || v != 1 {
		t.Fatalf("made %d: %v", v, err)
	}
	made := time.Since(start)
	file, ok, err := f.st.PublishedFile(ctx)
	if err != nil || !ok {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(file.File))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	objects := map[string]bool{}
	var listed int64
	for _, ic := range snap.Icons {
		if !objects[ic.SHA256] {
			listed += ic.Bytes
		}
		objects[ic.SHA256] = true
	}
	without := snap
	without.Icons = []publish.Icon{}
	jsWithout, _ := without.Encode()
	t.Logf("products %d (retired counted in), vendors %d, icons in the list %d (%d objects, %d bytes), icons brought %d bytes",
		len(snap.Products), len(snap.Vendors), len(snap.Icons), len(objects), listed, bytesIn)
	t.Logf("JSON %d bytes (%d of them the icon list; the same snapshot without it %d); version file (gzip level %d) %d bytes; the made file's JSON %d bytes",
		len(js), len(js)-len(jsWithout), len(jsWithout), publish.GzipLevel, file.Bytes, len(plain))
	t.Logf("build (PublishSnapshot) %v; make (build, compare, gzip, record) %v", built.Round(time.Millisecond), made.Round(time.Millisecond))
	f.d.ExecContext(ctx, `CHECKPOINT`)
	t.Logf("database after the make: %d bytes (grew %d over the empty one)", size(dbSize), size(dbSize)-before)
}

// heapPeak samples the Go heap in use and the memory taken from the OS every millisecond until
// the returned function is called, which gives their highest values.
func heapPeak(t *testing.T) func() (heap, sys uint64) {
	stop, done := make(chan struct{}), make(chan struct{})
	var heap, sys uint64
	go func() {
		defer close(done)
		var ms runtime.MemStats
		for {
			runtime.ReadMemStats(&ms)
			heap, sys = max(heap, ms.HeapAlloc), max(sys, ms.Sys)
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	t.Cleanup(func() {
		select {
		case <-done:
		default:
			close(stop)
			<-done
		}
	})
	return func() (uint64, uint64) {
		close(stop)
		<-done
		return heap, sys
	}
}
