package api

import (
	"log/slog"
	"net/http"
	"regexp"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
)

// shaRE is how an icon file is named: the 64 lowercase hex digits of its sha256.
var shaRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// The headers of an icon file. The files are SVG or PNG from outside sources: nosniff keeps a
// browser to the stored type, and the policy lets an SVG opened on its own run nothing (no
// script, no request, sandboxed), as PulsarProtect serves the same files
// (internal/httpapi/softwareicons.go). The pages show them through <img> only. The bytes of a
// sha never change, so a signed-in browser keeps them for good, for itself only.
const (
	iconCSP   = "default-src 'none'; style-src 'unsafe-inline'; sandbox"
	iconCache = "private, max-age=31536000, immutable"
)

// icon answers GET /api/icons/{sha256}: one stored icon file (a product's icon or a vendor's
// logo) with its stored type. 400 for a name that is not a sha256, 404 for a content not stored.
func (s *Server) icon(w http.ResponseWriter, r *http.Request) {
	sha := r.PathValue("sha256")
	w.Header().Set("Cache-Control", "no-store") // a refusal is not kept; the file's answer replaces it
	if !shaRE.MatchString(sha) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "an icon file is named by the 64 lowercase hex digits of its sha256")
		return
	}
	data, contentType, ok, err := s.st.IconFile(r.Context(), sha)
	if err != nil {
		slog.Error("reading an icon file failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the icon file")
		return
	}
	if !ok {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such icon file")
		return
	}
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", iconCSP)
	h.Set("Cache-Control", iconCache)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
