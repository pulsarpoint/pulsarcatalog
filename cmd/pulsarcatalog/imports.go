package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/config"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/merge"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/companycollect"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/pulsarprotect"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/wappalyzer"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// codeloadBase is the production address the fork's tarballs are downloaded from.
const codeloadBase = "https://codeload.github.com"

// importedBy is who the command line's imports and merges are recorded as.
const importedBy = "cli"

// reportItems is how many items of each report list the commands print; the whole report
// is in the imports row.
const reportItems = 5

var importUsage = map[string]string{
	"":                    "usage: pulsarcatalog import (wappalyzer | registry | companycollect | pulsarprotect) [flags]",
	source.Wappalyzer:     "usage: pulsarcatalog import wappalyzer [-ref COMMIT]",
	source.Registry:       "usage: pulsarcatalog import registry (-bucket | -file FILE)",
	source.CompanyCollect: "usage: pulsarcatalog import companycollect -dir DIR",
	source.PulsarProtect:  "usage: pulsarcatalog import pulsarprotect -dir DIR",
}

const mergeUsage = "usage: pulsarcatalog merge"

// usageError is a command line that is not understood (exit status 2).
type usageError string

func (u usageError) Error() string { return string(u) }

// reader reads one source's batch; the warnings are printed, the batch is imported.
type reader func(ctx context.Context, cfg *config.Config) (source.Batch, []string, error)

// runImport is `import <source> [flags]`: read the source, store its records, merge.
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
	b, warnings, err := read(ctx, cfg)
	if err != nil {
		return fail(stderr, err)
	}
	for _, w := range warnings {
		fmt.Fprintf(stderr, "warning: %s\n", w)
	}
	res, err := st.Import(ctx, b, warnings, importedBy, time.Now())
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "imported %s %s: +%d ~%d -%d =%d\n", b.Source, b.Version, res.Added, res.Changed, res.Removed, res.Unchanged)
	rep, err := st.Merge(ctx, res.ID, time.Now())
	if err != nil {
		return fail(stderr, err)
	}
	printReport(stdout, rep)
	return 0
}

// runMerge is `merge`: merge the stored records again.
func runMerge(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		return fail(stderr, usageError(mergeUsage))
	}
	_, st, closeDB, err := openStore(ctx)
	if err != nil {
		return fail(stderr, err)
	}
	defer closeDB()
	rep, err := st.Merge(ctx, 0, time.Now())
	if err != nil {
		return fail(stderr, err)
	}
	printReport(stdout, rep)
	return 0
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
		codeload := fs.String("codeload", codeloadBase, "")
		api := fs.String("api", wappalyzer.GitHubAPI, "")
		valid = func() bool { return true }
		r = func(ctx context.Context, _ *config.Config) (source.Batch, []string, error) {
			return readWappalyzer(ctx, *ref, *codeload, *api)
		}
	case source.Registry:
		bucket := fs.Bool("bucket", false, "")
		file := fs.String("file", "", "")
		valid = func() bool { return *bucket != (*file != "") }
		r = func(ctx context.Context, cfg *config.Config) (source.Batch, []string, error) {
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
	case source.CompanyCollect, source.PulsarProtect:
		dir := fs.String("dir", "", "")
		valid = func() bool { return *dir != "" }
		r = func(context.Context, *config.Config) (source.Batch, []string, error) {
			read := companycollect.Read
			if src == source.PulsarProtect {
				read = pulsarprotect.Read
			}
			b, err := read(*dir)
			return b, nil, err
		}
	}
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || !valid() {
		return nil, usageError(usage)
	}
	return r, nil
}

// readWappalyzer downloads a commit of the fork (the newest when ref is empty) into a
// temporary directory, reads it and removes the directory. The HTTP client has no timeout
// of its own: no largest download is measured, so the wait ends with ctx.
func readWappalyzer(ctx context.Context, ref, codeload, api string) (source.Batch, []string, error) {
	client := &http.Client{}
	if ref == "" {
		c, err := wappalyzer.Newest(ctx, client, api)
		if err != nil {
			return source.Batch{}, nil, withoutURL(err)
		}
		ref = c.SHA
	}
	tmp, err := os.MkdirTemp("", "pulsarcatalog-wappalyzer-")
	if err != nil {
		return source.Batch{}, nil, err
	}
	defer os.RemoveAll(tmp)
	fsys, err := wappalyzer.Fetch(ctx, client, codeload, ref, tmp)
	if err != nil {
		return source.Batch{}, nil, withoutURL(err)
	}
	return wappalyzer.Read(fsys, ref)
}

// withoutURL drops the address an HTTP client error quotes.
func withoutURL(err error) error {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	return errors.New(strings.Replace(err.Error(), ue.Error(), ue.Op+": "+ue.Err.Error(), 1))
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
