// Package db opens PulsarCatalog's Postgres pool and owns the schema migrations.
package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib" // also registers the "pgx" database/sql driver
)

// Open returns the one pool of the service. Every connection works in UTC, whatever the
// server, the database or the DSN says. No statement or lock timeout is set: an import or a
// merge is one long transaction and no measured largest case justifies a limit.
//
// dsn must be a postgres:// or postgresql:// URL; anything else is refused before anything
// is tried. An error never carries the DSN, a host, a user or a password; see CleanError.
func Open(ctx context.Context, dsn string) (*sql.DB, error) {
	if !isURL(dsn) {
		return nil, errUnreadableAddress
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, CleanError(err)
	}
	cfg.RuntimeParams["TimeZone"] = "UTC"
	for name := range cfg.RuntimeParams { // a DSN's timezone=... is another key for the same setting
		if strings.EqualFold(name, "TimeZone") && name != "TimeZone" {
			delete(cfg.RuntimeParams, name)
		}
	}
	d := sql.OpenDB(stdlib.GetConnector(*cfg))
	if err := d.PingContext(ctx); err != nil {
		d.Close()
		return nil, CleanError(err)
	}
	return d, nil
}

// errUnreadableAddress is the whole text of a database address that is not a postgres URL
// or that pgx cannot parse: pgx's own message quotes the address with only the password
// hidden, and golang-migrate's quotes a setting that is not a URL whole.
var errUnreadableAddress = errors.New("postgres: the database address cannot be read")

// isURL says whether the database setting is a postgres URL, the only form accepted (pgx
// also reads key/value settings, but golang-migrate does not, and repeats them in its error).
func isURL(dsn string) bool {
	return strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://")
}

// errConnectionLost is the whole text of an error whose chain holds a socket error: a
// *net.OpError (or another net.Error, such as a DNS timeout) names both ends' addresses.
var errConnectionLost = errors.New("postgres: the connection to the database was lost")

// CleanError turns a failure to reach the database, or to read its address, into an error
// without the connection's host, port, user or database name (pgx puts them in its
// message); an error whose chain holds a socket error becomes one fixed phrase, which
// still wraps context.Canceled or DeadlineExceeded when the chain held one. Any other
// error is returned as "postgres: " plus its own text.
func CleanError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, errUnreadableAddress) {
		return errUnreadableAddress
	}
	var pe *pgconn.ParseConfigError
	if errors.As(err, &pe) {
		return errUnreadableAddress
	}
	var ce *pgconn.ConnectError
	if errors.As(err, &ce) {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("postgres: connecting: %w", ctxErr(err))
		}
		return errors.New("postgres: cannot connect to the database")
	}
	if socketError(err) {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("%w: %w", errConnectionLost, ctxErr(err))
		}
		return errConnectionLost
	}
	return fmt.Errorf("postgres: %w", err)
}

// socketError says whether any error in the chain (both kinds of Unwrap) is a net.Error
// other than context.DeadlineExceeded, which also has that method set but names no address.
func socketError(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := err.(net.Error); ok && err != context.DeadlineExceeded {
		return true
	}
	switch u := err.(type) {
	case interface{ Unwrap() error }:
		return socketError(u.Unwrap())
	case interface{ Unwrap() []error }:
		for _, e := range u.Unwrap() {
			if socketError(e) {
				return true
			}
		}
	}
	return false
}

func ctxErr(err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	return context.DeadlineExceeded
}
