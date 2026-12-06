package httpx

import (
	"context"
	"time"
)

// TokenStore is the part of the store the limit uses: a token bucket per key kept in
// Postgres.
type TokenStore interface {
	TakeToken(ctx context.Context, key string, perHour, burst float64, now time.Time) (bool, error)
}

// Allow takes one token from the bucket key (refilled at perHour up to burst). When the
// store fails it returns the error and false: the limit fails closed, so a broken
// database never opens a brute-force path.
func Allow(ctx context.Context, st TokenStore, key string, perHour, burst float64, now time.Time) (bool, error) {
	return st.TakeToken(ctx, key, perHour, burst, now)
}
