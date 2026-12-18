package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	namerules "github.com/pulsarpoint/pulsarcatalog/internal/names" // the package's tests have a names of their own
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
)

// What an agent proposes for the catalogue (PulsarProtect's software proposals, moved here):
// one definition of a product, in the format of the files of definitions/products/, or a
// replacement link. A person accepts or rejects it; only an accepted one is written.

// The kinds and the states of a proposal.
const (
	ProposalDefinition  = "definition"
	ProposalReplacement = "replacement"

	ProposalOpen     = "open"
	ProposalAccepted = "accepted"
	ProposalRejected = "rejected"
)

var (
	// ErrProposalOpen is the error of a proposal for a product (or a new product's name) that
	// has an open one.
	ErrProposalOpen = errors.New("the product has an open proposal")
	// ErrProposalDecided is the error of a decision on a proposal that was decided before.
	ErrProposalDecided = errors.New("the proposal was decided before")
	// ErrProposalStale is the error of accepting a proposal whose product is no longer what
	// the agent saw: its `local` record or its edit mark changed since.
	ErrProposalStale = errors.New("the product changed since the proposal was made")
	// ErrProposalNoReason is the error of a rejection without a reason.
	ErrProposalNoReason = errors.New("a rejection needs a reason")
	// ErrProposalCannotApply wraps why the catalogue refuses an open proposal now: a pattern
	// Go cannot compile, a definition that is no product document, a replacement the rules of
	// replaced_by refuse.
	ErrProposalCannotApply = errors.New("the catalogue refuses this proposal now")
)

// ProposalRefused is the error of a proposal (or an imported one) that is not taken; Reason
// is a line the agent or the client can act on.
type ProposalRefused struct{ Reason string }

func (e *ProposalRefused) Error() string { return e.Reason }

func refused(format string, args ...any) error {
	return &ProposalRefused{Reason: fmt.Sprintf(format, args...)}
}

// NewProposal is what an agent sends.
type NewProposal struct {
	Kind string // ProposalDefinition or ProposalReplacement
	// ProductKey is the entry's key; "" for a new product (a definition only: the merge gives
	// the product its key). A replacement names the retired entry.
	ProductKey string
	// Definition is a definition's product document, in the format of
	// definitions/products/<key>.json; its name is the proposal's name.
	Definition json.RawMessage
	// ReplacedBy is a replacement's living entry.
	ReplacedBy string
	Reason     string // why
	SourceURL  string // the page that supports it (http or https)
}

// ProposalRow is a proposal as the list shows it.
type ProposalRow struct {
	ID           int64      `json:"id"`
	Kind         string     `json:"kind"`
	ProductKey   string     `json:"product_key"` // "" for a new product
	Name         string     `json:"name"`        // a definition's product name
	ReplacedBy   string     `json:"replaced_by"` // a replacement's living entry
	Reason       string     `json:"reason"`
	SourceURL    string     `json:"source_url"`
	ProposedBy   string     `json:"proposed_by"` // the agent key's name
	CreatedAt    time.Time  `json:"created_at"`
	State        string     `json:"state"`
	DecidedBy    string     `json:"decided_by"`
	DecidedAt    *time.Time `json:"decided_at"` // null while open
	RejectReason string     `json:"reject_reason"`
	ImportedFrom string     `json:"imported_from"` // the client whose switch sent it; "" for one made here
}

// Proposal is one proposal whole.
type Proposal struct {
	ProposalRow
	NormalizedName string `json:"normalized_name"`
	Definition     string `json:"definition"`      // the proposed document; "" for a replacement
	SeenDefinition string `json:"seen_definition"` // the product's `local` record then; "" when it had none
	SeenMark       string `json:"seen_mark"`       // its edit mark then; "" when it had none
	ImportedID     *int64 `json:"imported_id"`     // the id it had in the client's database
}

func proposalFrom(r dbq.Proposal) Proposal {
	p := Proposal{
		ProposalRow: ProposalRow{ID: r.ID, Kind: r.Kind, ProductKey: r.ProductKey, Name: r.Name, ReplacedBy: r.ReplacedBy,
			Reason: r.Reason, SourceURL: r.SourceUrl, ProposedBy: r.ProposedBy, CreatedAt: r.CreatedAt.UTC(), State: r.State,
			DecidedBy: r.DecidedBy, DecidedAt: nullTime(r.DecidedAt), RejectReason: r.RejectReason, ImportedFrom: r.ImportedFrom},
		NormalizedName: r.NormalizedName, Definition: r.Definition, SeenDefinition: r.SeenDefinition, SeenMark: r.SeenMark,
	}
	if r.ImportedID.Valid {
		p.ImportedID = &r.ImportedID.Int64
	}
	return p
}

// checkSourceURL is why source is no page a proposal may cite: an http or https address with
// a host and without user info. "" when it is one.
func checkSourceURL(source string) string {
	if source == "" {
		return "source_url is required: the page that supports the proposal, best the product's own site"
	}
	u, err := url.Parse(source)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return "source_url must be an http or https address without user info"
	}
	return ""
}

// checkDefinition reads a proposed product document: a JSON object that is a product with a
// name, whose Go patterns compile. It returns the product and the document compacted.
func checkDefinition(doc json.RawMessage) (local.Product, string, error) {
	var compact bytes.Buffer
	if len(doc) == 0 {
		return local.Product{}, "", refused("definition is required: the product's document")
	}
	if err := json.Compact(&compact, doc); err != nil || compact.Len() == 0 || compact.Bytes()[0] != '{' {
		return local.Product{}, "", refused("definition must be a JSON object")
	}
	p, err := local.DecodeProduct(compact.Bytes())
	if err != nil {
		return local.Product{}, "", refused("definition: %s", err)
	}
	if strings.TrimSpace(p.Name) == "" {
		return local.Product{}, "", refused("definition has no name")
	}
	if err := local.CheckProduct(p); err != nil {
		return local.Product{}, "", refused("definition: %s", err)
	}
	return p, compact.String(), nil
}

// localRecordOf is the `local` product record of the entry key: its record key, its document
// in jsonb's text form and its edit mark; all "" when it has none.
func localRecordOf(ctx context.Context, q *dbq.Queries, key string) (dbq.ProductLocalRecordRow, error) {
	if key == "" {
		return dbq.ProductLocalRecordRow{}, nil
	}
	r, err := q.ProductLocalRecord(ctx, key)
	if errors.Is(err, sql.ErrNoRows) {
		return dbq.ProductLocalRecordRow{}, nil
	}
	return r, db.CleanError(err)
}

// isUniqueOn says whether err is a unique violation of one of the indexes.
func isUniqueOn(err error, indexes ...string) bool {
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "23505" {
		return false
	}
	for _, i := range indexes {
		if pe.ConstraintName == i {
			return true
		}
	}
	return false
}

// Propose checks a proposal and stores it open, made by the agent key by. It writes nothing to
// the catalogue. A proposal is refused (ProposalRefused) without a reason or a source, for a
// kind not known, for a definition that is no product document with a name or has a pattern
// Go cannot compile, for an entry that does not exist, for a definition of an entry whose name
// is none of the entry's names or aliases (normalised), and for a replacement the rules of
// replaced_by refuse. A product (or a new product's normalised name) with an open proposal
// takes no second one (ErrProposalOpen). The product's `local` record and edit mark now are
// kept as what the agent saw.
func (s *Store) Propose(ctx context.Context, p NewProposal, by string, now time.Time) (int64, error) {
	reason, source := strings.TrimSpace(p.Reason), strings.TrimSpace(p.SourceURL)
	switch {
	case by == "":
		return 0, refused("no agent key")
	case reason == "":
		return 0, refused("reason is required: say why this is proposed")
	}
	if msg := checkSourceURL(source); msg != "" {
		return 0, refused("%s", msg)
	}
	row := dbq.InsertProposalParams{Kind: p.Kind, ProductKey: p.ProductKey, Reason: reason, SourceUrl: source, ProposedBy: by,
		CreatedAt: now.UTC().Truncate(time.Millisecond)}
	switch p.Kind {
	case ProposalDefinition:
		if p.ReplacedBy != "" {
			return 0, refused("a definition names no replaced_by")
		}
		prod, doc, err := checkDefinition(p.Definition)
		if err != nil {
			return 0, err
		}
		row.Definition, row.Name, row.NormalizedName = doc, prod.Name, namerules.Normalize(prod.Name)
		if p.ProductKey != "" {
			if _, err := s.q.ProductForReplace(ctx, p.ProductKey); errors.Is(err, sql.ErrNoRows) {
				return 0, refused("no entry has the key %q; a new product's proposal names no product_key", p.ProductKey)
			} else if err != nil {
				return 0, db.CleanError(err)
			}
			if ok, err := entryHasName(ctx, s.q, p.ProductKey, row.NormalizedName); err != nil {
				return 0, err
			} else if !ok {
				return 0, refused("%s", otherName(prod.Name, p.ProductKey))
			}
		} else if key, err := entryNamed(ctx, s.q, row.NormalizedName); err != nil {
			return 0, err
		} else if key != "" {
			return 0, refused("the name %q belongs to the entry %q: propose the definition with product_key %q", prod.Name, key, key)
		}
	case ProposalReplacement:
		if len(p.Definition) > 0 {
			return 0, refused("a replacement has no definition")
		}
		if p.ProductKey == "" || p.ReplacedBy == "" {
			return 0, refused("a replacement names the retired entry (product_key) and the living one that replaced it (replaced_by)")
		}
		_, err := checkReplacement(ctx, s.q, p.ProductKey, p.ReplacedBy)
		switch {
		case errors.Is(err, ErrNotFound):
			return 0, refused("no entry has the key %q", p.ProductKey)
		case errors.Is(err, ErrNotRetired), errors.Is(err, ErrTargetNotLiving), errors.Is(err, ErrChain):
			return 0, refused("%s", err)
		case err != nil:
			return 0, err
		}
		row.ReplacedBy = p.ReplacedBy
	default:
		return 0, refused("kind must be %q or %q", ProposalDefinition, ProposalReplacement)
	}
	seen, err := localRecordOf(ctx, s.q, p.ProductKey)
	if err != nil {
		return 0, err
	}
	row.SeenDefinition, row.SeenMark = seen.Document, seen.EditMark
	id, err := s.q.InsertProposal(ctx, row)
	if isUniqueOn(err, "proposals_one_open", "proposals_one_open_new") {
		return 0, ErrProposalOpen
	}
	return id, db.CleanError(err)
}

// Proposal returns the proposal id, or ErrNotFound.
func (s *Store) Proposal(ctx context.Context, id int64) (Proposal, error) {
	r, err := s.q.ProposalByID(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return Proposal{}, ErrNotFound
	}
	if err != nil {
		return Proposal{}, db.CleanError(err)
	}
	return proposalFrom(r), nil
}

// ProposalStale says whether p's product is no longer what the agent saw: its `local` record
// or its edit mark changed since. A new product's proposal is never stale.
func (s *Store) ProposalStale(ctx context.Context, p Proposal) (bool, error) {
	cur, err := localRecordOf(ctx, s.q, p.ProductKey)
	if err != nil {
		return false, err
	}
	return cur.Document != p.SeenDefinition || cur.EditMark != p.SeenMark, nil
}

// ProposalFilter is the list's state ("" all) and search (in the key, the name, the
// replacement and the agent key's name; "" off).
type ProposalFilter struct{ State, Search string }

func (f ProposalFilter) check() error {
	switch f.State {
	case "", ProposalOpen, ProposalAccepted, ProposalRejected:
		return nil
	}
	return ErrBadFilter
}

// Proposals lists one page of the proposals that match the filter, the open ones first, then
// the newest first; the bool says whether more pages follow.
func (s *Store) Proposals(ctx context.Context, f ProposalFilter, page int64) ([]ProposalRow, bool, error) {
	if err := f.check(); err != nil {
		return nil, false, err
	}
	rows, err := s.q.ListProposals(ctx, dbq.ListProposalsParams{State: f.State, Search: f.Search, PageLimit: PageSize + 1,
		PageOffset: int32((Page(page) - 1) * PageSize)})
	if err != nil {
		return nil, false, db.CleanError(err)
	}
	more := len(rows) > PageSize
	if more {
		rows = rows[:PageSize]
	}
	out := make([]ProposalRow, len(rows))
	for i, r := range rows {
		out[i] = ProposalRow{ID: r.ID, Kind: r.Kind, ProductKey: r.ProductKey, Name: r.Name, ReplacedBy: r.ReplacedBy, Reason: r.Reason,
			SourceURL: r.SourceUrl, ProposedBy: r.ProposedBy, CreatedAt: r.CreatedAt.UTC(), State: r.State, DecidedBy: r.DecidedBy,
			DecidedAt: nullTime(r.DecidedAt), RejectReason: r.RejectReason, ImportedFrom: r.ImportedFrom}
	}
	return out, more, nil
}

// CountProposals is the number of proposals that match the filter, whatever the page.
func (s *Store) CountProposals(ctx context.Context, f ProposalFilter) (int64, error) {
	if err := f.check(); err != nil {
		return 0, err
	}
	n, err := s.q.CountProposals(ctx, dbq.CountProposalsParams{State: f.State, Search: f.Search})
	return n, db.CleanError(err)
}

// AcceptProposal writes the open proposal id to the catalogue, marks it accepted by by and
// merges, in one transaction under the catalogue lock: all of it is committed or nothing. It
// does not publish (catalog.Service.Accept does, after the commit).
//
// A definition is written with WriteLocalDefinition (a new edit mark) as the `local` record
// of its entry; a new product's, or an entry's with no `local` record, under the first record
// key no `local` record has among base, base-2, base-3, … (base: the slug of the name for a
// new product, the entry's key otherwise), so it never overwrites another product's record.
// A replacement is written with SetReplacedBy. Nothing is written when the proposal was
// decided before (ErrProposalDecided), when the product is no longer what the agent saw
// (ErrProposalStale), and when the catalogue refuses it now (ErrProposalCannotApply: the
// patterns are compiled again).
func (s *Store) AcceptProposal(ctx context.Context, id int64, by string, now time.Time) error {
	now = now.UTC().Truncate(time.Millisecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return db.CleanError(err)
	}
	defer tx.Rollback()
	// the lock ApplyLocal, an import and a merge take: the record and the mark read here are
	// the ones the write replaces
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockCatalogue); err != nil {
		return db.CleanError(err)
	}
	q := s.q.WithTx(tx)
	row, err := q.ProposalForUpdate(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return db.CleanError(err)
	}
	if row.State != ProposalOpen {
		return ErrProposalDecided
	}
	cur, err := localRecordOf(ctx, q, row.ProductKey)
	if err != nil {
		return err
	}
	if cur.Document != row.SeenDefinition || cur.EditMark != row.SeenMark {
		return ErrProposalStale
	}
	var importID int64
	var acceptedProd *local.Product
	switch row.Kind {
	case ProposalDefinition:
		prod, err := local.DecodeProduct(json.RawMessage(row.Definition))
		if err == nil && strings.TrimSpace(prod.Name) == "" {
			err = errors.New("the product has no name")
		}
		if err == nil {
			err = local.CheckProduct(prod)
		}
		if err != nil {
			return fmt.Errorf("%w: %v", ErrProposalCannotApply, err)
		}
		acceptedProd = &prod
		// Refuse claiming an application CPE or Nmap alias already owned by another living product.
		if cpes, err := local.ProductCPEKeys(prod); err == nil {
			for _, k := range cpes {
				if k.Part() != "a" {
					continue // the owner query is by vendor and product, so it knows application names only
				}
				owner, err := q.LivingProductCPEOwner(ctx, dbq.LivingProductCPEOwnerParams{
					CpeVendor: k.Vendor(), CpeProduct: k.Product(),
				})
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return db.CleanError(err)
				}
				if err == nil && owner != row.ProductKey {
					return fmt.Errorf("%w: CPE %q is already claimed by product %q", ErrProposalCannotApply, k.FormattedString(), owner)
				}
			}
		}
		for _, raw := range prod.NmapAliases {
			norm := namerules.Normalize(strings.TrimSpace(raw))
			owner, err := q.LivingProductNmapAliasOwner(ctx, norm)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return db.CleanError(err)
			}
			if err == nil && owner != row.ProductKey {
				return fmt.Errorf("%w: nmap_alias %q is already claimed by product %q", ErrProposalCannotApply, raw, owner)
			}
		}
		if row.ProductKey != "" { // an imported proposal was not checked, and the entry's names change with merges
			ok, err := entryHasName(ctx, q, row.ProductKey, namerules.Normalize(prod.Name))
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: %s", ErrProposalCannotApply, otherName(prod.Name, row.ProductKey))
			}
		}
		if row.ProductKey == "" { // an entry may have got the name since the proposal was made
			entry, err := entryNamed(ctx, q, namerules.Normalize(prod.Name))
			if err != nil {
				return err
			}
			if entry != "" {
				return fmt.Errorf("%w: the name %q belongs to the entry %q now; the agent proposes it again with that product_key",
					ErrProposalCannotApply, prod.Name, entry)
			}
		}
		key := cur.RecordKey
		if key == "" {
			base := row.ProductKey
			if base == "" {
				base = namerules.Slug(row.Name)
			}
			if key, err = freeLocalKey(ctx, q, base); err != nil {
				return err
			}
		}
		if _, importID, err = s.WriteLocalDefinition(ctx, q, key, json.RawMessage(row.Definition), by, now); err != nil {
			return fmt.Errorf("accept: %w", err)
		}
	case ProposalReplacement:
		err := s.SetReplacedBy(ctx, q, row.ProductKey, row.ReplacedBy, by, now)
		switch {
		case errors.Is(err, ErrNotFound), errors.Is(err, ErrNotRetired), errors.Is(err, ErrTargetNotLiving), errors.Is(err, ErrChain):
			return fmt.Errorf("%w: %v", ErrProposalCannotApply, err)
		case err != nil:
			return err
		}
	default:
		return fmt.Errorf("%w: a kind not known: %q", ErrProposalCannotApply, row.Kind)
	}
	if _, err := q.DecideProposal(ctx, dbq.DecideProposalParams{ID: id, State: ProposalAccepted, DecidedBy: by, DecidedAt: now}); err != nil {
		return db.CleanError(err)
	}
	if importID != 0 {
		rep, err := s.mergeIn(ctx, q, importID, now)
		if err != nil {
			return fmt.Errorf("accept: %w", err)
		}
		// Verify effective claims after mergeIn before committing so a proposal cannot
		// introduce or join an already-contested CPE or Nmap-alias collision.
		if acceptedProd != nil {
			if err := verifyClaimedProductIdentifiers(rep, *acceptedProd); err != nil {
				return fmt.Errorf("%w: %v", ErrProposalCannotApply, err)
			}
		}
	}
	return db.CleanError(tx.Commit())
}

// entryNamed is the key of a living entry one of whose names or aliases has the normalised
// form normalized, or "" (the lowest key when several have it). Every name is read and
// normalised here: names.Normalize (NFKC, case folding) has no equal in SQL.
func entryNamed(ctx context.Context, q *dbq.Queries, normalized string) (string, error) {
	rows, err := q.LivingProductNames(ctx)
	if err != nil {
		return "", db.CleanError(err)
	}
	for _, r := range rows {
		if namerules.Normalize(r.Name) == normalized {
			return r.ProductKey, nil
		}
	}
	return "", nil
}

// entryHasName says whether one of the names or aliases of the entry key has the normalised
// form normalized. The merge joins a `local` record to an entry by its name, so a definition
// for the entry under another name would make or join another product.
func entryHasName(ctx context.Context, q *dbq.Queries, key, normalized string) (bool, error) {
	names, err := q.EntryAllNames(ctx, key)
	if err != nil {
		return false, db.CleanError(err)
	}
	for _, n := range names {
		if namerules.Normalize(n) == normalized {
			return true, nil
		}
	}
	return false, nil
}

// otherName is the refusal of a definition for the entry key whose name is none of the entry's.
func otherName(name, key string) string {
	return fmt.Sprintf("the name %q is none of the names or aliases of the entry %q: a definition for an entry keeps one of "+
		"its names (the merge joins by name); a new product is proposed without product_key", name, key)
}

// freeLocalKey is the first of base, base-2, base-3, … that no `local` product record has.
func freeLocalKey(ctx context.Context, q *dbq.Queries, base string) (string, error) {
	keys, err := q.LocalProductKeys(ctx)
	if err != nil {
		return "", db.CleanError(err)
	}
	used := make(map[string]bool, len(keys))
	for _, k := range keys {
		used[k] = true
	}
	key := base
	for n := 2; used[key]; n++ {
		key = fmt.Sprintf("%s-%d", base, n)
	}
	return key, nil
}

// Reject marks the open proposal id rejected by by, with the reason an agent reads before it
// proposes again (required: ErrProposalNoReason). The catalogue is not touched.
func (s *Store) Reject(ctx context.Context, id int64, by, reason string, now time.Time) error {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return ErrProposalNoReason
	}
	n, err := s.q.DecideProposal(ctx, dbq.DecideProposalParams{ID: id, State: ProposalRejected, DecidedBy: by,
		DecidedAt: now.UTC().Truncate(time.Millisecond), RejectReason: reason})
	if err != nil {
		return db.CleanError(err)
	}
	if n == 1 {
		return nil
	}
	if _, err := s.Proposal(ctx, id); err != nil {
		return err
	}
	return ErrProposalDecided
}

// ImportedProposal is a proposal a client's switch sends (PulsarProtect sends its own once),
// with the state, the times and the decision it has there. ProductKey is the central key
// (the client translates its own keys); "" for a new product.
type ImportedProposal struct {
	ID             int64           `json:"id"`   // its id in the client's database
	Kind           string          `json:"kind"` // "" is a definition
	ProductKey     string          `json:"product_key"`
	Definition     json.RawMessage `json:"definition"`
	ReplacedBy     string          `json:"replaced_by"`
	SeenDefinition json.RawMessage `json:"seen_definition"` // absent or null: the product had none
	SeenMark       string          `json:"seen_mark"`
	Reason         string          `json:"reason"`
	SourceURL      string          `json:"source_url"`
	ProposedBy     string          `json:"proposed_by"`
	CreatedAt      time.Time       `json:"created_at"`
	State          string          `json:"state"`
	DecidedBy      string          `json:"decided_by"`
	DecidedAt      *time.Time      `json:"decided_at"`
	RejectReason   string          `json:"reject_reason"`
}

func isNull(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || string(t) == "null"
}

// ImportProposals stores the proposals client's switch sends, in one transaction, each as it
// is there (its state, times, decided_by and reject_reason), with imported_from = client. A
// row imported before (the same client and original id) is skipped; it returns how many were
// stored. A row the store or the table refuses (an id below 1 or twice in the batch, an open
// one beside an open proposal of the same product here) fails the whole import with a
// ProposalRefused that names the row's index; nothing is stored then.
//
// An open proposal is re-based: what the client's product was is no `local` record here, so
// its seen_definition and seen_mark are the product's `local` record and mark here now (” when
// none), and it can be accepted while the product stays that. A decided one keeps them as sent.
func (s *Store) ImportProposals(ctx context.Context, client string, ps []ImportedProposal) (int, error) {
	if client == "" {
		return 0, refused("no client key")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, db.CleanError(err)
	}
	defer tx.Rollback()
	q := s.q.WithTx(tx)
	stored := 0
	ids := make(map[int64]bool, len(ps))
	for i, p := range ps {
		bad := func(format string, args ...any) error {
			return refused("proposals[%d] %s", i, fmt.Sprintf(format, args...))
		}
		if p.ID < 1 {
			return 0, bad("needs its id (1 or more)")
		}
		if ids[p.ID] {
			return 0, bad("has the id of an earlier row")
		}
		ids[p.ID] = true
		row := dbq.ImportProposalParams{Kind: p.Kind, ProductKey: p.ProductKey, ReplacedBy: p.ReplacedBy, SeenMark: p.SeenMark,
			Reason: p.Reason, SourceUrl: p.SourceURL, ProposedBy: p.ProposedBy, CreatedAt: p.CreatedAt.UTC().Truncate(time.Millisecond),
			State: p.State, DecidedBy: p.DecidedBy, RejectReason: p.RejectReason, ImportedFrom: client,
			ImportedID: sql.NullInt64{Int64: p.ID, Valid: true}}
		if row.Kind == "" {
			row.Kind = ProposalDefinition
		}
		switch row.Kind {
		case ProposalDefinition:
			var compact bytes.Buffer
			if isNull(p.Definition) || json.Compact(&compact, p.Definition) != nil {
				return 0, bad("has no definition")
			}
			prod, err := local.DecodeProduct(compact.Bytes())
			if err != nil || strings.TrimSpace(prod.Name) == "" {
				return 0, bad("has a definition that is no product document with a name")
			}
			row.Definition, row.Name, row.NormalizedName = compact.String(), prod.Name, namerules.Normalize(prod.Name)
		case ProposalReplacement:
			if !isNull(p.Definition) {
				return 0, bad("is a replacement with a definition")
			}
		default:
			return 0, bad("has a kind that is not known: %q", p.Kind)
		}
		switch row.State {
		case ProposalOpen, ProposalAccepted, ProposalRejected:
		default:
			return 0, bad("has a state that is not known: %q", p.State)
		}
		if p.CreatedAt.IsZero() {
			return 0, bad("needs created_at")
		}
		if !isNull(p.SeenDefinition) {
			var compact bytes.Buffer
			if err := json.Compact(&compact, p.SeenDefinition); err != nil {
				return 0, bad("has a seen_definition that is not JSON")
			}
			row.SeenDefinition = compact.String()
		}
		if p.DecidedAt != nil {
			row.DecidedAt = sql.NullTime{Time: p.DecidedAt.UTC().Truncate(time.Millisecond), Valid: true}
		}
		done, err := q.ProposalImported(ctx, dbq.ProposalImportedParams{ImportedFrom: client, ImportedID: row.ImportedID})
		if err != nil {
			return 0, db.CleanError(err)
		}
		if done {
			continue
		}
		if row.State == ProposalOpen {
			other, err := q.OpenProposalOf(ctx, dbq.OpenProposalOfParams{ProductKey: row.ProductKey, NormalizedName: row.NormalizedName})
			switch {
			case err == nil && row.ProductKey != "":
				return 0, bad("is open for the product %q, which has the open proposal %d here", row.ProductKey, other.ID)
			case err == nil:
				return 0, bad("is open for the new product %q, which has the open proposal %d here", other.Name, other.ID)
			case !errors.Is(err, sql.ErrNoRows):
				return 0, db.CleanError(err)
			}
			cur, err := localRecordOf(ctx, q, row.ProductKey)
			if err != nil {
				return 0, err
			}
			row.SeenDefinition, row.SeenMark = cur.Document, cur.EditMark
		}
		n, err := q.ImportProposal(ctx, row)
		var pe *pgconn.PgError
		switch {
		case isUniqueOn(err, "proposals_one_open", "proposals_one_open_new"): // a statement of another call between the look and the write
			return 0, bad("is open for a product that has an open proposal")
		case errors.As(err, &pe) && pe.Code == "23514":
			return 0, bad("breaks a rule of the table (%s): an open one has no decision, a rejected one has a reason", pe.ConstraintName)
		case err != nil:
			return 0, db.CleanError(err)
		}
		stored += int(n)
	}
	if err := tx.Commit(); err != nil {
		return 0, db.CleanError(err)
	}
	return stored, nil
}
