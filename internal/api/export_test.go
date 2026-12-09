package api

import (
	"context"
	"net/http"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"

	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// AuthedForTest exposes authed to the external test package.
func (s *Server) AuthedForTest(h http.HandlerFunc) http.Handler { return s.authed(h) }

// CountLookupsForTest counts the user lookups of sign-ins into n.
func (s *Server) CountLookupsForTest(n *int) {
	s.userByName = func(ctx context.Context, name string) (store.User, error) {
		*n++
		return s.st.UserByName(ctx, name)
	}
}

// KeyedForTest exposes keyed to the external test package.
func (s *Server) KeyedForTest(role string, h http.HandlerFunc) http.Handler { return s.keyed(role, h) }

// WappalyzerForTest replaces the download of the fork.
func (s *Server) WappalyzerForTest(f func(ctx context.Context, ref string) (source.Batch, []string, error)) {
	s.wappalyzer = f
}

// NmapForTest replaces the download of nmap-service-probes.
func (s *Server) NmapForTest(f func(ctx context.Context, ref string) (source.Batch, error)) {
	s.nmap = f
}
