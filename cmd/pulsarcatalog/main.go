// Command pulsarcatalog is the central catalogue of vendors, products and detection rules.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

const usage = `usage: pulsarcatalog <command> [arguments]

commands:
  serve          run the HTTP server (API and admin)
  import         import one source (wappalyzer, registry, companycollect)
  merge          merge the stored source records into the catalogue
  export-local   print the definitions edited here as JSON
  write-local    write an export (stdin) into a checkout (-dir)
  guard          fail when an export (stdin) holds edits the checkout lacks (-dir)
  user-add       add an admin user
  user-password  change an admin user's password
  key-add        make a client or agent key (printed once)
  key-remove     remove a key
  key-list       list the keys (never the key itself)
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run executes one command and returns the process's exit status: 0 on success, 1 on a
// failure, 2 for a command line that is not understood.
func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "import":
		return runImport(ctx, args[1:], stdout, stderr)
	case "serve":
		return runServe(ctx, args[1:], stdout, stderr)
	case "user-add":
		return runUserAdd(ctx, args[1:], stdin, stdout, stderr)
	case "user-password":
		return runUserPassword(ctx, args[1:], stdin, stdout, stderr)
	case "key-add":
		return runKeyAdd(ctx, args[1:], stdout, stderr)
	case "key-remove":
		return runKeyRemove(ctx, args[1:], stdout, stderr)
	case "key-list":
		return runKeyList(ctx, args[1:], stdout, stderr)
	case "merge":
		return runMerge(ctx, args[1:], stdout, stderr)
	case "export-local":
		return runExportLocal(ctx, args[1:], stdout, stderr)
	case "write-local":
		return runWriteLocal(args[1:], stdin, stdout, stderr)
	case "guard":
		return runGuard(args[1:], stdin, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "pulsarcatalog: unknown command %q\n", args[0])
		return 2
	}
}
