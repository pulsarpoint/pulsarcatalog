package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/config"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/merge"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/custom"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/nmap"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/wappalyzer"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// importedBy is who the command line's imports and merges are recorded as.
const importedBy = "cli"

// reportItems is how many items of each report list the commands print; the whole report
// is in the imports row.
const reportItems = 5

var importUsage = map[string]string{
	"":                "usage: pulsarcatalog import (wappalyzer | registry | custom | nmap) [flags]",
	source.Wappalyzer: "usage: pulsarcatalog import wappalyzer [-ref COMMIT]",
	source.Registry:   "usage: pulsarcatalog import registry (-bucket | -file FILE)",
	source.Custom:     "usage: pulsarcatalog import custom -dir DIR",
	source.Nmap:       "usage: pulsarcatalog import nmap [-ref COMMIT | -file FILE]",
}

const mergeUsage = "usage: pulsarcatalog merge"

// usageError is a command line that is not understood (exit status 2).
type usageError string

func (u usageError) Error() string { return string(u) }

// reader reads one source's batch; the warnings are printed, the batch is imported.
type reader func(ctx context.Context, cfg *config.Config, svc *catalog.Service) (source.Batch, []string, error)

// runImport is `import <source> [flags]`: read the source, store its records, merge, make the
// version, push it to every target and print each target's result.
func runImport(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	read, err := importReader(args)
	if err != nil {
		return fail(stderr, err)
	}
	cfg, st, closeDB, err := openStore(ctx)
	if err != nil {
		return fail(stderr, err)
	}
	defer closeDB()
	svc := openCatalog(cfg, st)
	if args[0] == source.Wappalyzer {
		lock, taken, err := st.TryLockSchedule(ctx, source.Wappalyzer)
		if err != nil {
			return fail(stderr, err)
		}
		if !taken {
			return fail(stderr, store.ErrImportRunning)
		}
		defer lock.Release()
	}
	b, warnings, err := read(ctx, cfg, svc)
	if err != nil {
		return fail(stderr, err)
	}
	for _, w := range warnings {
		fmt.Fprintf(stderr, "warning: %s\n", w)
	}
	if err := checkTargets(ctx, svc); err != nil {
		return fail(stderr, err)
	}
	res, rep, v, err := svc.Import(ctx, b, warnings, importedBy)
	if res.ID != 0 { // the import is stored, whatever happened after it
		fmt.Fprintf(stdout, "imported %s %s: +%d ~%d -%d =%d\n", b.Source, b.Version, res.Added, res.Changed, res.Removed, res.Unchanged)
	}
	if err != nil && !errors.Is(err, catalog.ErrNotPublished) {
		return fail(stderr, err)
	}
	printReport(stdout, rep)
	if err != nil {
		return fail(stderr, err)
	}
	return pushAndPrint(ctx, stdout, stderr, svc, v)
}

// runMerge is `merge`: merge the stored records again, then make the version and push it as
// runImport does.
func runMerge(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		return fail(stderr, usageError(mergeUsage))
	}
	cfg, st, closeDB, err := openStore(ctx)
	if err != nil {
		return fail(stderr, err)
	}
	defer closeDB()
	svc := openCatalog(cfg, st)
	rep, err := st.Merge(ctx, 0, time.Now())
	if err != nil {
		return fail(stderr, err)
	}
	printReport(stdout, rep)
	if err := checkTargets(ctx, svc); err != nil {
		return fail(stderr, err)
	}
	v, err := svc.Make(ctx)
	if err != nil {
		return fail(stderr, fmt.Errorf("%w: %w", errMergedNotMade, err))
	}
	return pushAndPrint(ctx, stdout, stderr, svc, v)
}

// errMergedNotMade is the merge command's error when only the make of the version failed.
var errMergedNotMade = errors.New("merged, no version made (retried while pending)")

// openTarget opens a publish target's bucket; tests replace it.
var openTarget = publish.OpenBucket

// openCatalog returns the catalogue service on st: the machine's key, the backup bucket (never
// a target) and the targets' buckets.
func openCatalog(cfg *config.Config, st *store.Store, opts ...catalog.Option) *catalog.Service {
	return catalog.New(st, time.Now, append([]catalog.Option{
		catalog.WithKey(cfg.SecretKey),
		catalog.WithOpener(openTarget),
		catalog.WithPublishOptions(publish.Options{NonApplicationCPEs: cfg.PublishOSCPEs}),
		catalog.WithBackupBucket(cfg.BackupS3.Endpoint, cfg.BackupS3.Bucket),
	}, opts...)...)
}

// checkTargets is the first check of every target, before the command makes a
// version: a target ahead of the database (a restore of an older dump) raises the floor first,
// so no number at or below the one it names is made. A check that fails does not stop the
// command (its push will say so).
func checkTargets(ctx context.Context, svc *catalog.Service) error {
	_, err := svc.CheckTargets(ctx)
	return err
}

// pushAndPrint prints the version the command made (before the pushes: a stop during them
// leaves the import and the version committed, and serve's tick pushes), pushes the newest
// version to every target, waits for the pushes and prints each target's result. A
// push that fails is printed and does not fail the command.
func pushAndPrint(ctx context.Context, stdout, stderr io.Writer, svc *catalog.Service, v int64) int {
	printVersion(stdout, v)
	res, made, err := svc.PushEverywhere(ctx, catalog.ByCLI)
	if made != 0 {
		fmt.Fprintf(stdout, "made version %d above a target that was ahead\n", made)
	}
	printTargets(stdout, res)
	if err != nil {
		return fail(stderr, err)
	}
	return 0
}

// noTargetOn is the line printed when no publish target is on.
const noTargetOn = "no publish target has its catalogue on: the version is kept in the database and pushed when one has"

// printVersion prints the version a command made (0: none).
func printVersion(w io.Writer, v int64) {
	if v == 0 {
		fmt.Fprintln(w, "no change, no new version")
	} else {
		fmt.Fprintf(w, "made version %d\n", v)
	}
}

// printTargets prints each target's result.
func printTargets(w io.Writer, res []catalog.PushResult) {
	if len(res) == 0 {
		fmt.Fprintln(w, noTargetOn)
	}
	for _, r := range res {
		fmt.Fprintf(w, "target %s\n", r.Line())
	}
}

// importReader parses `<source> [flags]` into the reader of that source.
func importReader(args []string) (reader, error) {
	if len(args) == 0 || args[0] == "" || importUsage[args[0]] == "" {
		return nil, usageError(importUsage[""])
	}
	src, usage := args[0], importUsage[args[0]]
	fs := flag.NewFlagSet("import "+src, flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the usage line is printed instead, so the hidden flags stay hidden
	var (
		r     reader
		valid func() bool // whether the flags given go together
	)
	switch src {
	case source.Wappalyzer:
		ref := fs.String("ref", "", "")
		codeload := fs.String("codeload", wappalyzer.CodeloadBase, "")
		api := fs.String("api", wappalyzer.GitHubAPI, "")
		valid = func() bool { return true }
		r = func(ctx context.Context, _ *config.Config, svc *catalog.Service) (source.Batch, []string, error) {
			remote, err := svc.WappalyzerRemote(ctx)
			if err != nil {
				return source.Batch{}, nil, err
			}
			remote, err = remote.WithEndpoints(*api, *codeload)
			if err != nil {
				return source.Batch{}, nil, err
			}
			return remote.Download(ctx, *ref)
		}
	case source.Registry:
		bucket := fs.Bool("bucket", false, "")
		file := fs.String("file", "", "")
		valid = func() bool { return *bucket != (*file != "") }
		r = func(ctx context.Context, cfg *config.Config, _ *catalog.Service) (source.Batch, []string, error) {
			if *file != "" {
				b, err := registry.ReadFile(*file)
				return b, nil, err
			}
			bk, err := registry.OpenBucket(cfg.RegistryS3)
			if err != nil {
				return source.Batch{}, nil, err
			}
			defer bk.Close()
			b, err := registry.ReadBucket(ctx, bk)
			return b, nil, err
		}
	case source.Custom:
		dir := fs.String("dir", "", "")
		valid = func() bool { return *dir != "" }
		r = func(context.Context, *config.Config, *catalog.Service) (source.Batch, []string, error) {
			return custom.Read(os.DirFS(*dir))
		}
	case source.Nmap:
		ref := fs.String("ref", "", "")
		file := fs.String("file", "", "")
		rawBase := fs.String("raw", nmap.RawBase, "")
		apiBase := fs.String("api", nmap.GitHubAPI, "")
		valid = func() bool { return *ref == "" || *file == "" }
		r = func(ctx context.Context, _ *config.Config, _ *catalog.Service) (source.Batch, []string, error) {
			if *file != "" {
				b, err := nmap.ReadFile(*file)
				return b, nil, err
			}
			b, err := nmap.Download(ctx, *ref, *rawBase, *apiBase)
			return b, nil, err
		}
	}
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || !valid() {
		return nil, usageError(usage)
	}
	return r, nil
}

// openStore loads the settings, migrates the database and opens it.
func openStore(ctx context.Context) (*config.Config, *store.Store, func(), error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, nil, nil, err
	}
	if err := db.Migrate(ctx, cfg.DatabaseURL); err != nil {
		return nil, nil, nil, err
	}
	d, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, nil, nil, err
	}
	return cfg, store.New(d), func() { d.Close() }, nil
}

// printReport prints the merged line, then every report list that is not empty: its name
// and length, and its first items as compact JSON.
func printReport(w io.Writer, rep merge.Report) {
	c := rep.Counts
	fmt.Fprintf(w, "merged: %d products, %d vendors, %d services, %d evaluated detections and %d not evaluated\n",
		c["products"], c["vendors"], c["services"], c["detections"], c["not_evaluated"])
	v := reflect.ValueOf(rep)
	for i := range v.NumField() {
		f := v.Field(i)
		if f.Kind() != reflect.Slice || f.Len() == 0 {
			continue
		}
		name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("json"), ",")
		fmt.Fprintf(w, "%s: %d\n", name, f.Len())
		for j := range min(f.Len(), reportItems) {
			b, err := json.Marshal(f.Index(j).Interface())
			if err != nil {
				b = []byte(fmt.Sprintf("%q", err.Error()))
			}
			fmt.Fprintf(w, "  %s\n", b)
		}
	}
}

// fail prints the error and gives the exit status: 2 for a usage error, else 1.
func fail(stderr io.Writer, err error) int {
	var u usageError
	if errors.As(err, &u) {
		fmt.Fprintln(stderr, string(u))
		return 2
	}
	fmt.Fprintf(stderr, "pulsarcatalog: %v\n", err)
	return 1
}
