package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// What agents proposed, for a person to accept or reject; and a client's switch sending the
// proposals it had.

// proposalID is the {id} of the path; ok false (answered 404) when it is no number.
func proposalID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such proposal")
		return 0, false
	}
	return id, true
}

// proposals answers GET /api/proposals?state=&q=&page=: the open ones first, then the newest.
func (s *Server) proposals(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.ProposalFilter{State: q.Get("state"), Search: q.Get("q")}
	page := pageParam(r)
	rows, more, err := s.st.Proposals(r.Context(), f, page)
	var total int64
	if err == nil {
		total, err = s.st.CountProposals(r.Context(), f)
	}
	if errors.Is(err, store.ErrBadFilter) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "a filter is not valid")
		return
	}
	if err != nil {
		slog.Error("proposals list failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the proposals")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, listFrame(rows, page, more, total))
}

// proposal answers GET /api/proposals/{id}: the whole proposal, and for an open one whether
// its product changed since it was made (stale: an accept is refused).
func (s *Server) proposal(w http.ResponseWriter, r *http.Request) {
	id, ok := proposalID(w, r)
	if !ok {
		return
	}
	p, err := s.st.Proposal(r.Context(), id)
	stale := false
	if err == nil && p.State == store.ProposalOpen {
		stale, err = s.st.ProposalStale(r.Context(), p)
	}
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such proposal")
		return
	}
	if err != nil {
		slog.Error("proposal failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the proposal")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		store.Proposal
		Stale bool `json:"stale"`
	}{p, stale})
}

// acceptProposal answers POST /api/proposals/{id}/accept: the proposal is written, marked
// accepted and merged in one transaction, then the version is made (published: its number);
// its pushes run in the background, so the request never waits for a bucket. A make that
// fails does not undo the accept: the answer is 200 with a note, and serve's ticker makes it.
// The request never waits for the publish lock: while another make holds it the answer is
// 200 with a note that the running make includes the accept.
func (s *Server) acceptProposal(w http.ResponseWriter, r *http.Request) {
	id, ok := proposalID(w, r)
	if !ok {
		return
	}
	v, err := s.cat.Accept(r.Context(), id, Username(r.Context()))
	switch {
	case errors.Is(err, catalog.ErrPublishBusy):
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "published": 0, "busy": true, "note": "accepted; another publish is running and includes it"})
	case errors.Is(err, catalog.ErrAcceptedNotPublished):
		slog.Error("publishing after an accept failed; retried while pending", "proposal", id, "err", err)
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "published": 0, "note": "accepted; publishing will be retried"})
	case errors.Is(err, store.ErrNotFound):
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such proposal")
	case errors.Is(err, store.ErrProposalDecided):
		httpx.WriteErr(w, http.StatusConflict, "conflict", "This proposal was decided before.")
	case errors.Is(err, store.ErrProposalStale):
		httpx.WriteErr(w, http.StatusConflict, "conflict",
			"The product changed since the agent made this proposal. Reject it with that reason; the agent then proposes again from the product as it is now.")
	case errors.Is(err, store.ErrProposalCannotApply):
		httpx.WriteErr(w, http.StatusConflict, "conflict", err.Error())
	case err != nil:
		slog.Error("accept failed", "proposal", id, "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not accept the proposal")
	default:
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "published": v})
	}
}

// rejectProposal answers POST /api/proposals/{id}/reject with {"reason": "..."}: the reason is
// required, the agent reads it before it proposes again.
func (s *Server) rejectProposal(w http.ResponseWriter, r *http.Request) {
	id, ok := proposalID(w, r)
	if !ok {
		return
	}
	var b struct {
		Reason *string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&b); err != nil || b.Reason == nil {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "the body must be {\"reason\": \"...\"}")
		return
	}
	err := s.st.Reject(r.Context(), id, Username(r.Context()), *b.Reason, s.clock())
	switch {
	case errors.Is(err, store.ErrProposalNoReason):
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "Give a reason. The agent reads it before it proposes again.")
	case errors.Is(err, store.ErrNotFound):
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such proposal")
	case errors.Is(err, store.ErrProposalDecided):
		httpx.WriteErr(w, http.StatusConflict, "conflict", "This proposal was decided before.")
	case err != nil:
		slog.Error("reject failed", "proposal", id, "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not reject the proposal")
	default:
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}

// importProposals answers POST /api/v1/proposals/import with {"proposals": [...]}: a client's
// switch sends the proposals it had, once; a row sent before is skipped. The body is not
// capped (like the unknown names', the client sends its whole list once); a field a row does
// not have is refused.
func (s *Server) importProposals(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Proposals []store.ImportedProposal `json:"proposals"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil || b.Proposals == nil || dec.More() {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "the body must be {\"proposals\": [...]} with the fields of a proposal")
		return
	}
	n, err := s.st.ImportProposals(r.Context(), KeyName(r.Context()), b.Proposals)
	var refused *store.ProposalRefused
	if errors.As(err, &refused) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", refused.Error())
		return
	}
	if err != nil {
		slog.Error("proposals import failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not store the proposals")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]int{"imported": n, "skipped": len(b.Proposals) - n})
}
