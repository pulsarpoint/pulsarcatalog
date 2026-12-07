package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

type keyCtxKey struct{}

// KeyName is the name of the key of a request that went through keyed; "" otherwise.
func KeyName(ctx context.Context) string {
	n, _ := ctx.Value(keyCtxKey{}).(string)
	return n
}

// keyed runs h for a request that carries "Authorization: Bearer <key>" with a key of the
// given role ("client" or "agent") and puts the key's name into its context. No key, an
// unknown or removed key, or a malformed header is 401; a key of the other role is 403.
// A session cookie is not looked at.
func (s *Server) keyed(role string, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || tok == "" {
			httpx.WriteErr(w, http.StatusUnauthorized, "unauthorized", "a key is needed")
			return
		}
		k, err := s.st.KeyByHash(r.Context(), httpx.TokenHash(tok))
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteErr(w, http.StatusUnauthorized, "unauthorized", "a key is needed")
			return
		}
		if err != nil {
			slog.Error("key lookup failed", "err", err)
			httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not check the key")
			return
		}
		if k.Role != role {
			httpx.WriteErr(w, http.StatusForbidden, "forbidden", "this key may not use this route")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), keyCtxKey{}, k.Name)))
	})
}
