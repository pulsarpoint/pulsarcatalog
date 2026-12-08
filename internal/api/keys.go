package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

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

// keyView is a key as the admin's answers show it: never its hash. Key is filled only in the
// answer of the POST that made it.
type keyView struct {
	Name      string    `json:"name"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
	Key       string    `json:"key,omitempty"`
}

// keys answers GET /api/keys: {"items": [...]}, every key by name.
func (s *Server) keys(w http.ResponseWriter, r *http.Request) {
	rows, err := s.st.Keys(r.Context())
	if err != nil {
		slog.Error("keys list failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the keys")
		return
	}
	items := make([]keyView, len(rows))
	for i, k := range rows {
		items[i] = keyView{Name: k.Name, Role: k.Role, CreatedAt: k.CreatedAt.UTC()}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

// addKey answers POST /api/keys with {name, role}: 201 with the key, the only answer that
// ever holds it. The checks are key-add's (store.MakeKey); a taken name is a 409.
func (s *Server) addKey(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Name string `json:"name"`
		Role string `json:"role"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "the body must be {name, role}")
		return
	}
	now := s.clock()
	key, err := s.st.MakeKey(r.Context(), b.Name, b.Role, now)
	switch {
	case errors.Is(err, store.ErrBadKeyName), errors.Is(err, store.ErrBadKeyRole):
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", capitalized(err.Error()))
		return
	case errors.Is(err, store.ErrKeyExists):
		httpx.WriteErr(w, http.StatusConflict, "conflict", "A key named "+b.Name+" exists: remove it first or choose another name.")
		return
	case err != nil:
		slog.Error("making a key failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not make the key")
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, keyView{Name: b.Name, Role: b.Role, CreatedAt: now.Truncate(time.Millisecond).UTC(), Key: key})
}

// removeKey answers DELETE /api/keys/{name}: the key is refused from the next request on (a
// request's key is looked up in the table every time; nothing holds keys).
func (s *Server) removeKey(w http.ResponseWriter, r *http.Request) {
	err := s.st.RemoveKey(r.Context(), r.PathValue("name"))
	switch {
	case errors.Is(err, store.ErrNotFound):
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such key")
	case err != nil:
		slog.Error("removing a key failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not remove the key")
	default:
		httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// capitalized is the text with its first letter upper case, for a sentence shown on a page.
func capitalized(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:] + "."
}
