package api

import "net/http"

// AuthedForTest exposes authed to the external test package.
func (s *Server) AuthedForTest(h http.HandlerFunc) http.Handler { return s.authed(h) }
