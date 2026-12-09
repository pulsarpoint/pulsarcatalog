package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
)

func readExport(stdin io.Reader) (local.LocalExport, error) {
	var e local.LocalExport
	if err := json.NewDecoder(stdin).Decode(&e); err != nil {
		return e, fmt.Errorf("reading the export from stdin: %w", err)
	}
	return e, nil
}

func dirFlag(name string, args []string, stderr io.Writer) (string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "the checkout")
	if err := fs.Parse(args); err != nil {
		return "", usageError("usage: pulsarcatalog " + name + " -dir CHECKOUT")
	}
	if *dir == "" || fs.NArg() != 0 {
		return "", usageError("usage: pulsarcatalog " + name + " -dir CHECKOUT")
	}
	return *dir, nil
}

// runExportLocal is `export-local`: the database's local definitions as JSON on stdout.
func runExportLocal(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		return fail(stderr, usageError("usage: pulsarcatalog export-local"))
	}
	_, st, closeDB, err := openStore(ctx)
	if err != nil {
		return fail(stderr, err)
	}
	defer closeDB()
	e, err := st.ExportLocal(ctx)
	if err != nil {
		return fail(stderr, err)
	}
	if err := json.NewEncoder(stdout).Encode(e); err != nil {
		return fail(stderr, err)
	}
	return 0
}

// runWriteLocal is `write-local -dir CHECKOUT`: the export on stdin written into the folder.
func runWriteLocal(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	dir, err := dirFlag("write-local", args, stderr)
	if err != nil {
		return fail(stderr, err)
	}
	e, err := readExport(stdin)
	if err != nil {
		return fail(stderr, err)
	}
	if err := local.WriteFolder(dir, e); err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "wrote %d products, %d network services, %d protocols\n", len(e.Definitions), len(e.NetworkServices), len(e.Protocols))
	return 0
}

// runGuard is `guard -dir CHECKOUT`: exit 1, naming the keys, when the database holds an
// edit the checkout has not pulled.
func runGuard(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	dir, err := dirFlag("guard", args, stderr)
	if err != nil {
		return fail(stderr, err)
	}
	e, err := readExport(stdin)
	if err != nil {
		return fail(stderr, err)
	}
	keys := local.Guard(os.DirFS(dir), e)
	if len(keys) == 0 {
		fmt.Fprintln(stdout, "guard: every edit made here is in the checkout")
		return 0
	}
	fmt.Fprintln(stderr, "guard: edits made in the catalogue are not in the checkout; run pull-prod first. Products:")
	for _, k := range keys {
		fmt.Fprintf(stderr, "  %s\n", k)
	}
	return 1
}
