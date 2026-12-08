package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

const (
	keyAddUsage    = "usage: pulsarcatalog key-add NAME -role client|agent"
	keyRemoveUsage = "usage: pulsarcatalog key-remove NAME"
	keyListUsage   = "usage: pulsarcatalog key-list"
)

// runKeyAdd is `key-add NAME -role client|agent`: makes a key (store.MakeKey, the same as the
// admin's Keys page) and prints it once, as the only thing on standard output.
func runKeyAdd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	// the name comes first, the flag after it
	if len(args) == 0 {
		return fail(stderr, usageError(keyAddUsage))
	}
	fs := flag.NewFlagSet("key-add", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	role := fs.String("role", "", "client or agent")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return fail(stderr, usageError(keyAddUsage))
	}
	name := args[0]
	if err := store.CheckKey(name, *role); err != nil {
		return fail(stderr, usageError(keyAddUsage+"\n"+err.Error()))
	}
	_, st, closeDB, err := openStore(ctx)
	if err != nil {
		return fail(stderr, err)
	}
	defer closeDB()
	_, key, err := st.MakeKey(ctx, name, *role, time.Now())
	if err != nil {
		if errors.Is(err, store.ErrKeyExists) {
			return fail(stderr, fmt.Errorf("key %s exists", name))
		}
		return fail(stderr, err)
	}
	fmt.Fprintln(stderr, "The key is shown once; it cannot be read again.")
	fmt.Fprintln(stdout, key)
	return 0
}

// runKeyRemove is `key-remove NAME`.
func runKeyRemove(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	name, err := userName(args, keyRemoveUsage)
	if err != nil {
		return fail(stderr, err)
	}
	_, st, closeDB, err := openStore(ctx)
	if err != nil {
		return fail(stderr, err)
	}
	defer closeDB()
	if err := st.RemoveKey(ctx, name); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fail(stderr, fmt.Errorf("key %s does not exist", name))
		}
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "key %s removed\n", name)
	return 0
}

// runKeyList is `key-list`: name, role and creation time of each key, never the hash.
func runKeyList(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		return fail(stderr, usageError(keyListUsage))
	}
	_, st, closeDB, err := openStore(ctx)
	if err != nil {
		return fail(stderr, err)
	}
	defer closeDB()
	keys, err := st.Keys(ctx)
	if err != nil {
		return fail(stderr, err)
	}
	for _, k := range keys {
		fmt.Fprintf(stdout, "%s\t%s\t%s\n", k.Name, k.Role, k.CreatedAt.UTC().Format(time.RFC3339))
	}
	return 0
}
