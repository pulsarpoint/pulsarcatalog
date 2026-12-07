package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"unicode/utf8"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/names"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// sampleMax is the longest sample, in characters: the table's CHECK.
const sampleMax = 500

// errBody is a body the client got wrong; its text names the entry and is safe to send back.
type errBody string

func (e errBody) Error() string { return string(e) }

// readUnknownNames reads {"names":[...]} as a stream: the entries are decoded and checked
// one at a time, no size is capped. The first bad entry ends the read, named by its index.
func readUnknownNames(body io.Reader) ([]store.UnknownName, error) {
	dec := json.NewDecoder(body)
	bad := errBody("the body must be {\"names\": [...]}")
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, bad
	}
	out := []store.UnknownName{}
	seen := map[string]bool{}
	got := false
	for dec.More() {
		k, err := dec.Token()
		if err != nil || k != "names" || got {
			return nil, bad
		}
		got = true
		if t, err := dec.Token(); err != nil || t != json.Delim('[') {
			return nil, errBody("names must be a list")
		}
		for dec.More() {
			i := len(out)
			var n store.UnknownName
			if err := decodeStrict(dec, &n); err != nil {
				return nil, errBody(fmt.Sprintf("names[%d] is not valid: %s", i, err))
			}
			if msg := checkUnknown(n); msg != "" {
				return nil, errBody(fmt.Sprintf("names[%d] %s", i, msg))
			}
			if seen[n.Normalized] {
				return nil, errBody(fmt.Sprintf("names[%d] repeats the name of an earlier entry", i))
			}
			seen[n.Normalized] = true
			out = append(out, n)
		}
		if _, err := dec.Token(); err != nil { // the closing ]
			return nil, errBody("names is cut short")
		}
	}
	if _, err := dec.Token(); err != nil { // the closing }
		return nil, errBody("the body is cut short")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errBody("the body has data after the object")
	}
	if !got {
		return nil, bad
	}
	return out, nil
}

// decodeStrict decodes the next value into v and refuses a field v does not have. The stream's
// own decoder cannot be told to, so the value is read raw and decoded again.
func decodeStrict(dec *json.Decoder, v any) error {
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

func checkUnknown(n store.UnknownName) string {
	switch {
	case n.Name == "":
		return "has no name"
	case n.Normalized != names.Normalize(n.Name):
		return "has a normalized that is not the normalized name"
	case n.Domains < 0:
		return "has a negative domains"
	case n.FirstSeen.IsZero() || n.LastSeen.IsZero():
		return "needs first_seen and last_seen"
	case n.LastSeen.Before(n.FirstSeen):
		return "has last_seen before first_seen"
	case utf8.RuneCountInString(n.Sample) > sampleMax:
		return "has a sample longer than 500 characters"
	}
	for _, p := range n.Places {
		if !slices.Contains(store.UnknownPlaces, p) {
			return fmt.Sprintf("has a place that is not allowed: %q", p)
		}
	}
	return ""
}

// postUnknownNames answers POST /api/v1/unknown-names: it replaces the sending client's list.
func (s *Server) postUnknownNames(w http.ResponseWriter, r *http.Request) {
	list, err := readUnknownNames(r.Body)
	var eb errBody
	if errors.As(err, &eb) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", eb.Error())
		return
	}
	if err != nil {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "the body could not be read")
		return
	}
	if err := s.st.ReplaceUnknownNames(r.Context(), KeyName(r.Context()), list, s.clock()); err != nil {
		slog.Error("unknown names store failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not store the names")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]int{"stored": len(list)})
}

// unknownNames answers GET /api/unknown-names.
func (s *Server) unknownNames(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.UnknownFilter{Search: q.Get("q"), Place: q.Get("place"), Sort: q.Get("sort")}
	page := pageParam(r)
	rows, more, err := s.st.UnknownNames(r.Context(), f, page)
	var total int64
	if err == nil {
		total, err = s.st.CountUnknownNames(r.Context(), f)
	}
	if errors.Is(err, store.ErrBadFilter) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "a filter is not valid")
		return
	}
	if err != nil {
		slog.Error("unknown names list failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the names")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, listFrame(rows, page, more, total))
}

// unknownName answers GET /api/unknown-names/{normalized}.
func (s *Server) unknownName(w http.ResponseWriter, r *http.Request) {
	d, err := s.st.UnknownName(r.Context(), r.PathValue("normalized"))
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such name")
		return
	}
	if err != nil {
		slog.Error("unknown name failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the name")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, d)
}
