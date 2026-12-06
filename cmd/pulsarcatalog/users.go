package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// usernameRule is PulsarProtect's rule for a key name.
var usernameRule = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,39}$`)

// minPassword is the least length of a password, in characters; there is no other rule.
const minPassword = 12

const (
	userAddUsage      = "usage: pulsarcatalog user-add NAME"
	userPasswordUsage = "usage: pulsarcatalog user-password NAME"
)

// runUserAdd is `user-add NAME`: the password is read twice (see readPassword).
func runUserAdd(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	name, err := userName(args, userAddUsage)
	if err != nil {
		return fail(stderr, err)
	}
	_, st, closeDB, err := openStore(ctx)
	if err != nil {
		return fail(stderr, err)
	}
	defer closeDB()
	if _, err := st.UserByName(ctx, name); err == nil {
		return fail(stderr, fmt.Errorf("user %s exists", name))
	} else if !errors.Is(err, store.ErrNotFound) {
		return fail(stderr, err)
	}
	hash, err := readNewPassword(stdin, stderr)
	if err != nil {
		return fail(stderr, err)
	}
	if err := st.AddUser(ctx, name, hash, time.Now()); err != nil {
		if errors.Is(err, store.ErrUserExists) {
			return fail(stderr, fmt.Errorf("user %s exists", name))
		}
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "user %s created\n", name)
	return 0
}

// runUserPassword is `user-password NAME`: replaces the hash and signs the user out
// everywhere.
func runUserPassword(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	name, err := userName(args, userPasswordUsage)
	if err != nil {
		return fail(stderr, err)
	}
	_, st, closeDB, err := openStore(ctx)
	if err != nil {
		return fail(stderr, err)
	}
	defer closeDB()
	if _, err := st.UserByName(ctx, name); errors.Is(err, store.ErrNotFound) {
		return fail(stderr, fmt.Errorf("user %s does not exist", name))
	} else if err != nil {
		return fail(stderr, err)
	}
	hash, err := readNewPassword(stdin, stderr)
	if err != nil {
		return fail(stderr, err)
	}
	if err := st.SetPassword(ctx, name, hash); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fail(stderr, fmt.Errorf("user %s does not exist", name))
		}
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "password of user %s changed\n", name)
	return 0
}

func userName(args []string, usage string) (string, error) {
	if len(args) != 1 {
		return "", usageError(usage)
	}
	if !usernameRule.MatchString(args[0]) {
		return "", usageError(usage + "\nthe name must match " + usernameRule.String())
	}
	return args[0], nil
}

// readNewPassword reads the password twice, checks them and returns the argon2id hash. The
// password itself is never printed or logged.
func readNewPassword(stdin io.Reader, stderr io.Writer) (string, error) {
	var first, second string
	var err error
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		// prompts go to stderr, the typed password is not echoed
		if first, err = promptPassword(f, stderr, "Password: "); err != nil {
			return "", err
		}
		if second, err = promptPassword(f, stderr, "Password again: "); err != nil {
			return "", err
		}
	} else {
		r := bufio.NewReader(stdin)
		if first, err = readLine(r); err != nil {
			return "", err
		}
		if second, err = readLine(r); err != nil {
			return "", err
		}
	}
	if first != second {
		return "", errors.New("the passwords differ")
	}
	if utf8.RuneCountInString(first) < minPassword {
		return "", fmt.Errorf("the password must be at least %d characters", minPassword)
	}
	return httpx.HashPassword(first)
}

func promptPassword(f *os.File, stderr io.Writer, prompt string) (string, error) {
	fmt.Fprint(stderr, prompt)
	b, err := term.ReadPassword(int(f.Fd()))
	fmt.Fprintln(stderr)
	if err != nil {
		return "", fmt.Errorf("reading the password: %w", err)
	}
	return string(b), nil
}

func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		return "", errors.New("the password was not given twice on standard input")
	}
	return strings.TrimRight(line, "\r\n"), nil
}
