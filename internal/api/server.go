// Package api is the HTTP API of PulsarCatalog: sign-in and, on top of it, the data API.
package api

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// maxBody is the limit of a request body. The largest body this API takes is the sign-in's
// two short fields; 1 MiB is PulsarProtect's limit for its admin API.
const maxBody = 1 << 20

// Server is the API. The clock is injected so tests need no sleeping.
type Server struct {
	st    *store.Store
	clock func() time.Time
}

// New returns the API on the store.
func New(st *store.Store, clock func() time.Time) *Server {
	return &Server{st: st, clock: clock}
}

// Handler returns the API's routes. Every handler of a later task is registered here and
// wrapped in authed.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("POST /api/logout", s.logout)
	mux.Handle("GET /api/me", s.authed(s.me))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such API path")
	})
	return s.sameOrigin(mux)
}

// sameOrigin refuses a state-changing request whose Origin header names another host than
// the request's Host. A request without an Origin header (command-line clients) passes.
func (s *Server) sameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			if o := r.Header.Get("Origin"); o != "" {
				u, err := url.Parse(o)
				if err != nil || u.Host == "" || u.Host != r.Host {
					httpx.WriteErr(w, http.StatusForbidden, "forbidden", "the request comes from another origin")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

type ctxKey struct{}

// Username is the signed-in user of a request that went through authed; "" otherwise.
func Username(ctx context.Context) string {
	u, _ := ctx.Value(ctxKey{}).(string)
	return u
}
