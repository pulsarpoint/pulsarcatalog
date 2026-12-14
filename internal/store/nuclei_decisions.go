package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/nuclei"
)

// ErrNucleiStale is returned, with nothing written, when what a decision was made on is no
// longer what is stored.
var ErrNucleiStale = errors.New("what was decided on has changed; look again")

// ErrNucleiWriting is returned, with nothing written, when an import held lockNuclei for longer
// than a write of this feature waits for it.
var ErrNucleiWriting = errors.New("an import is being written")

// ErrNucleiWorkflow is returned for an allow of a workflow: a workflow is never published.
var ErrNucleiWorkflow = errors.New("a workflow cannot be allowed")

// The refusals of a save of a source that are the person's to fix.
var (
	ErrNucleiSlugUsed = errors.New("a source has this slug already")
	ErrNucleiNameUsed = errors.New("a source has this name already")
)

// nucleiSaveError turns a unique violation of nuclei_sources into its refusal.
func nucleiSaveError(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		switch pe.ConstraintName {
		case "nuclei_sources_slug_key":
			return ErrNucleiSlugUsed
		case "nuclei_sources_name_key":
			return ErrNucleiNameUsed
		}
	}
	return db.CleanError(err)
}

// stateRows is how many template states, or decisions, one statement writes. Not a cap: a
// change of WordPress's rules wrote 86,307 states in 18 statements, about 2 s of a 2.3 to 6 s
// save (measured 2026-12-14).
const stateRows = 5000

// The actions of a decision. "reset" removes the decision: the template is back to its
// source's rules.
const (
	nucleiAllow    = "allow"
	nucleiDisallow = "disallow"
	nucleiReset    = "reset"
)

// NucleiSeen is what a person looked at when they decided: the revision always; for one
// template the fingerprint and the sorted kinds (nuclei.Kinds) its page showed; for a list the
// import counter, the count of templates the filter matched and, for each source the filter
// covers (the one named by Source, or every source), the commit of its read ("" for a source
// with no read).
type NucleiSeen struct {
	Revision int64
	// one template:
	Fingerprint string
	Reasons     []string
	// a filtered list:
	Imports int64 // the import counter the list showed
	Count   int64
	Reads   map[int32]string // source id -> the commit its list showed
}

// NucleiFilter is a filter of the template list. An empty value does not filter. Reason
// matches a code, or every code that starts with it and ":" ("runs" matches "runs:code");
// Query is a prefix of the id or of the name, case-insensitive; Folder a prefix of the path;
// Changed keeps the templates whose check changed in the last read. Sort ("id" | "changed")
// and Dir order the list and do not change what matches.
type NucleiFilter struct {
	Source, State, Reason, Severity, Runs, Tag, Folder, CVE, Query string
	Changed                                                        bool
	Sort, Dir                                                      string
}

func (f NucleiFilter) params() dbq.CountNucleiTemplatesParams {
	return dbq.CountNucleiTemplatesParams{Source: f.Source, State: f.State, Reason: f.Reason, Severity: f.Severity,
		Runs: f.Runs, Tag: f.Tag, Folder: f.Folder, Cve: f.CVE, Query: f.Query, Changed: f.Changed}
}

// NucleiRevision is the revision of the decisions and the sources' rules: a person's decision
// or change of a source raises it, an import never does.
func (s *Store) NucleiRevision(ctx context.Context) (int64, error) {
	r, err := s.q.NucleiRevision(ctx)
	return r, db.CleanError(err)
}

// NucleiImports is the count of applied imports, which a list's action is bound to. It is not
// published and means nothing across a restore.
func (s *Store) NucleiImports(ctx context.Context) (int64, error) {
	n, err := s.q.NucleiImports(ctx)
	return n, db.CleanError(err)
}

// DecideNucleiTemplate allows, disallows or resets ("reset") one file's template id. An allow
// records the file's fingerprint and its kinds; a workflow cannot be allowed
// (ErrNucleiWorkflow). ErrNotFound when the source has no such file; ErrNucleiStale when seen
// is not what is stored.
func (s *Store) DecideNucleiTemplate(ctx context.Context, sourceID int32, path, action string, seen NucleiSeen, by string, now time.Time) error {
	if err := checkNucleiAction(action); err != nil {
		return err
	}
	return s.inNucleiTx(ctx, func(q *dbq.Queries) error {
		rev, err := q.NucleiRevision(ctx)
		if err != nil {
			return db.CleanError(err)
		}
		if rev != seen.Revision {
			return ErrNucleiStale
		}
		t, err := nucleiTemplateOf(ctx, q, sourceID, path)
		if err != nil {
			return err
		}
		if t.facts.Fingerprint != seen.Fingerprint || !slices.Equal(t.kinds, sortedCopy(seen.Reasons)) {
			return ErrNucleiStale
		}
		if action == nucleiAllow && t.facts.Workflow {
			return ErrNucleiWorkflow
		}
		d := nucleiDecisionRow{SourceID: sourceID, TemplateID: t.templateID, Decision: action, Fingerprint: "", Reasons: []string{}}
		if action == nucleiAllow {
			d.Fingerprint, d.Reasons = t.facts.Fingerprint, t.kinds
		}
		if err := writeNucleiDecisions(ctx, q, action, []nucleiDecisionRow{d}, by, now); err != nil {
			return err
		}
		if err := q.RaiseNucleiRevision(ctx); err != nil {
			return db.CleanError(err)
		}
		return rebuildNucleiStates(ctx, q, []int32{sourceID}, []string{t.templateID})
	})
}

// DecideNucleiTemplates does the same for every template the filter matches. A workflow is
// never allowed; an id shared by files with different checks is left out of an allow (an
// allow is of one check); and an allow leaves out every template whose id is disallowed in its
// source, unless f.State is exactly "disallowed" (the person is looking at the disallowed list
// and undoes those on purpose): a broad allow never quietly undoes a disallow. A disallow and a
// reset of a list cover every match. done and leftOut count template files. An allow of an id
// records the kinds of every matched file of it. Nothing is written when nothing matches.
func (s *Store) DecideNucleiTemplates(ctx context.Context, f NucleiFilter, action string, seen NucleiSeen, by string, now time.Time) (done, leftOut int64, err error) {
	if err := checkNucleiAction(action); err != nil {
		return 0, 0, err
	}
	err = s.inNucleiTx(ctx, func(q *dbq.Queries) error {
		current, err := nucleiSeenOfList(ctx, q, f)
		if err != nil {
			return err
		}
		if current.Revision != seen.Revision || current.Imports != seen.Imports || current.Count != seen.Count ||
			!maps.Equal(current.Reads, seen.Reads) {
			return ErrNucleiStale
		}
		matches, err := q.NucleiFilterTemplates(ctx, dbq.NucleiFilterTemplatesParams(f.params()))
		if err != nil {
			return db.CleanError(err)
		}
		if len(matches) == 0 {
			return nil
		}
		matched := map[nucleiKey]map[string]bool{}
		var keys []nucleiKey
		sourceSet, idSet := map[int32]bool{}, map[string]bool{}
		for _, m := range matches {
			k := nucleiKey{m.SourceID, m.TemplateID}
			if matched[k] == nil {
				matched[k] = map[string]bool{}
				keys = append(keys, k)
			}
			matched[k][m.Path] = true
			sourceSet[m.SourceID], idSet[m.TemplateID] = true, true
		}
		sourceIDs, templateIDs := slices.Sorted(maps.Keys(sourceSet)), slices.Sorted(maps.Keys(idSet))

		var decisions []nucleiDecisionRow
		if action != nucleiAllow {
			for _, k := range keys {
				decisions = append(decisions, nucleiDecisionRow{SourceID: k.source, TemplateID: k.id, Decision: action, Reasons: []string{}})
				done += int64(len(matched[k]))
			}
		} else {
			files, err := nucleiFilesOf(ctx, q, sourceIDs, templateIDs)
			if err != nil {
				return err
			}
			disallowed := map[nucleiKey]bool{}
			if f.State != nuclei.Disallowed {
				stored, err := q.NucleiDecisions(ctx, dbq.NucleiDecisionsParams{SourceIds: jsonIDs(sourceIDs), TemplateIds: jsonList(templateIDs)})
				if err != nil {
					return db.CleanError(err)
				}
				for _, d := range stored {
					disallowed[nucleiKey{d.SourceID, d.TemplateID}] = d.Decision == nucleiDisallow
				}
			}
			for _, k := range keys {
				if disallowed[k] {
					leftOut += int64(len(matched[k]))
					continue
				}
				fingerprints := map[string]bool{}
				for _, file := range files[k] {
					fingerprints[file.facts.Fingerprint] = true
				}
				if len(fingerprints) != 1 {
					leftOut += int64(len(matched[k]))
					continue
				}
				kinds := map[string]bool{}
				allowed := int64(0)
				for _, file := range files[k] {
					switch {
					case !matched[k][file.facts.Path]:
					case file.facts.Workflow:
						leftOut++
					default:
						allowed++
						for _, c := range file.kinds {
							kinds[c] = true
						}
					}
				}
				if allowed == 0 {
					continue
				}
				done += allowed
				decisions = append(decisions, nucleiDecisionRow{SourceID: k.source, TemplateID: k.id, Decision: nucleiAllow,
					Fingerprint: files[k][0].facts.Fingerprint, Reasons: slices.Sorted(maps.Keys(kinds))})
			}
		}
		if len(decisions) == 0 {
			return nil
		}
		if err := writeNucleiDecisions(ctx, q, action, decisions, by, now); err != nil {
			return err
		}
		if err := q.RaiseNucleiRevision(ctx); err != nil {
			return db.CleanError(err)
		}
		return rebuildNucleiStates(ctx, q, sourceIDs, templateIDs)
	})
	if err != nil {
		return 0, 0, err
	}
	return done, leftOut, nil
}

// SaveNucleiSource changes a source's settings (keepToken as SaveWappalyzerSettings has it)
// and works out the states of its templates under them. The slug never changes: a v.Slug that
// is not empty and not the stored one is refused with ErrBadInput, nothing written. A change of
// folder or helper folders is applied by the next import. ErrNucleiStale when the revision is
// not seenRevision; ErrNotFound when there is no such source.
func (s *Store) SaveNucleiSource(ctx context.Context, v NucleiSource, keepToken bool, seenRevision int64) error {
	return s.inNucleiTx(ctx, func(q *dbq.Queries) error {
		rev, err := q.NucleiRevision(ctx)
		if err != nil {
			return db.CleanError(err)
		}
		if rev != seenRevision {
			return ErrNucleiStale
		}
		stored, err := q.GetNucleiSource(ctx, v.ID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return db.CleanError(err)
		}
		if v.Slug != "" && v.Slug != stored.Slug {
			return fmt.Errorf("%w: the slug of a source does not change", ErrBadInput)
		}
		n, err := q.UpdateNucleiSource(ctx, dbq.UpdateNucleiSourceParams{Name: v.Name, Repository: v.Repository, Branch: v.Branch,
			Folder: v.Folder, KeepToken: keepToken, Token: v.SealedToken, AutoImport: v.AutoImport, Publishing: v.Publishing,
			DefaultPublish: v.DefaultPublish, RunsMode: v.RunsMode, Runs: jsonList(v.Runs), HoldTags: jsonList(v.HoldTags),
			HoldFolders: jsonList(v.HoldFolders), HelperFolders: jsonList(v.HelperFolders), LicenceNote: v.LicenceNote,
			UpdatedBy: v.UpdatedBy, ID: v.ID})
		if err != nil {
			return nucleiSaveError(err)
		}
		if n == 0 {
			return ErrNotFound
		}
		if err := q.RaiseNucleiRevision(ctx); err != nil {
			return db.CleanError(err)
		}
		// Only this source: what it is to the others (its id, its slug) does not change.
		return rebuildNucleiStates(ctx, q, []int32{v.ID}, nil)
	})
}

// AddNucleiSource adds a source with v's settings (v.SealedToken as it is) and returns its id.
func (s *Store) AddNucleiSource(ctx context.Context, v NucleiSource) (int32, error) {
	var id int32
	err := s.inNucleiTx(ctx, func(q *dbq.Queries) error {
		var err error
		id, err = q.InsertNucleiSource(ctx, dbq.InsertNucleiSourceParams{Slug: v.Slug, Name: v.Name, Repository: v.Repository,
			Branch: v.Branch, Folder: v.Folder, Token: v.SealedToken, AutoImport: v.AutoImport, Publishing: v.Publishing,
			DefaultPublish: v.DefaultPublish, RunsMode: v.RunsMode, Runs: jsonList(v.Runs), HoldTags: jsonList(v.HoldTags),
			HoldFolders: jsonList(v.HoldFolders), HelperFolders: jsonList(v.HelperFolders), LicenceNote: v.LicenceNote,
			UpdatedBy: v.UpdatedBy})
		if err != nil {
			return nucleiSaveError(err)
		}
		return db.CleanError(q.RaiseNucleiRevision(ctx))
	})
	if err != nil {
		return 0, err
	}
	return id, nil
}

// RemoveNucleiSource removes a source with its templates, files, read, archive and decisions,
// and works out the states of the others (an id-in: reason can go with it).
func (s *Store) RemoveNucleiSource(ctx context.Context, id int32) error {
	return s.inNucleiTx(ctx, func(q *dbq.Queries) error {
		n, err := q.DeleteNucleiSource(ctx, id)
		if err != nil {
			return db.CleanError(err)
		}
		if n == 0 {
			return ErrNotFound
		}
		if err := q.RaiseNucleiRevision(ctx); err != nil {
			return db.CleanError(err)
		}
		return rebuildNucleiStates(ctx, q, nil, nil)
	})
}

// PreviewNucleiRules says how many templates of source v.ID are published now and how many
// would be under v's rules (with the ignore lists of its last read). It writes nothing.
func (s *Store) PreviewNucleiRules(ctx context.Context, v NucleiSource) (now, then int64, err error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return 0, 0, db.CleanError(err)
	}
	defer tx.Rollback()
	q := s.q.WithTx(tx)
	stored, err := nucleiSourceWith(ctx, q, v.ID)
	if err != nil {
		return 0, 0, err
	}
	v.Read = stored.Read
	rules := map[int32]nuclei.Rules{v.ID: nucleiRulesOf(v)}
	err = workOutNucleiStates(ctx, q, rules, []int32{v.ID}, nil, func(r dbq.NucleiFactsRow, state string, _ []string) {
		if r.State == nuclei.Published {
			now++
		}
		if state == nuclei.Published {
			then++
		}
	})
	if err != nil {
		return 0, 0, err
	}
	return now, then, nil
}

// nucleiWaitDefault is how long a write of the Nuclei templates (a decision, a source's save,
// add or removal, "Publish anyway", the make's writes) waits for lockNuclei while an import holds
// it: within the 22 s the HTTP server gives an answer, with room for the write itself.
const nucleiWaitDefault = 10 * time.Second

// SetNucleiWait sets how long a write of the Nuclei templates waits for an import being written
// before it answers ErrNucleiWriting. Tests shorten it; serve keeps nucleiWaitDefault.
func (s *Store) SetNucleiWait(d time.Duration) { s.nucleiWait.Store(int64(d)) }

// inNucleiTx runs fn in a transaction under lockNuclei, taken before anything is read. The lock
// is waited for at most nucleiWait (SET LOCAL lock_timeout, then the setting is back to its
// default for fn): when an import holds it longer, the error is ErrNucleiWriting and nothing is
// written.
func (s *Store) inNucleiTx(ctx context.Context, fn func(q *dbq.Queries) error) error {
	return s.nucleiTx(ctx, true, fn)
}

// inNucleiTxWaiting is inNucleiTx with no limit on the wait: for a write that must not be lost
// to an import (the make setting pending again after it failed).
func (s *Store) inNucleiTxWaiting(ctx context.Context, fn func(q *dbq.Queries) error) error {
	return s.nucleiTx(ctx, false, fn)
}

func (s *Store) nucleiTx(ctx context.Context, bounded bool, fn func(q *dbq.Queries) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return db.CleanError(err)
	}
	defer tx.Rollback()
	if bounded {
		wait := time.Duration(s.nucleiWait.Load())
		if wait <= 0 {
			wait = nucleiWaitDefault
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`SET LOCAL lock_timeout = %d`, max(wait.Milliseconds(), 1))); err != nil {
			return db.CleanError(err)
		}
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockNuclei); err != nil {
		var pe *pgconn.PgError
		if bounded && errors.As(err, &pe) && pe.Code == "55P03" { // lock_not_available: lock_timeout ran out
			return ErrNucleiWriting
		}
		return db.CleanError(err)
	}
	if bounded {
		if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout TO DEFAULT`); err != nil {
			return db.CleanError(err)
		}
	}
	if err := fn(s.q.WithTx(tx)); err != nil {
		return err
	}
	return db.CleanError(tx.Commit())
}

func checkNucleiAction(action string) error {
	switch action {
	case nucleiAllow, nucleiDisallow, nucleiReset:
		return nil
	}
	return fmt.Errorf("%w: action %q", ErrBadInput, action)
}

type nucleiKey struct {
	source int32
	id     string
}

type nucleiDecisionRow struct {
	SourceID    int32    `json:"source_id"`
	TemplateID  string   `json:"template_id"`
	Decision    string   `json:"decision"`
	Fingerprint string   `json:"fingerprint"`
	Reasons     []string `json:"reasons"`
}

// writeNucleiDecisions sets the decisions, or removes them for "reset".
func writeNucleiDecisions(ctx context.Context, q *dbq.Queries, action string, rows []nucleiDecisionRow, by string, now time.Time) error {
	at := now.UTC().Truncate(time.Millisecond)
	for start := 0; start < len(rows); start += stateRows {
		batch, err := json.Marshal(rows[start:min(start+stateRows, len(rows))])
		if err != nil {
			return err
		}
		if action == nucleiReset {
			err = q.DeleteNucleiDecisions(ctx, batch)
		} else {
			err = q.SetNucleiDecisions(ctx, dbq.SetNucleiDecisionsParams{Rows: batch, DecidedBy: by, DecidedAt: at})
		}
		if err != nil {
			return db.CleanError(err)
		}
	}
	return nil
}

// nucleiFile is one template file with what its state is worked out from.
type nucleiFile struct {
	templateID string
	facts      nuclei.Facts
	kinds      []string
}

// nucleiTemplateOf reads one template file; ErrNotFound when the source has no such path.
func nucleiTemplateOf(ctx context.Context, q *dbq.Queries, sourceID int32, path string) (nucleiFile, error) {
	id, err := q.NucleiTemplateRef(ctx, dbq.NucleiTemplateRefParams{SourceID: sourceID, Path: path})
	if errors.Is(err, sql.ErrNoRows) {
		return nucleiFile{}, ErrNotFound
	}
	if err != nil {
		return nucleiFile{}, db.CleanError(err)
	}
	files, err := nucleiFilesOf(ctx, q, []int32{sourceID}, []string{id})
	if err != nil {
		return nucleiFile{}, err
	}
	for _, f := range files[nucleiKey{sourceID, id}] {
		if f.facts.Path == path {
			return f, nil
		}
	}
	return nucleiFile{}, ErrNotFound
}

// nucleiFilesOf reads every file of the given sources with the given ids (both not empty),
// grouped by (source, id), each with its kinds under its source's rules.
func nucleiFilesOf(ctx context.Context, q *dbq.Queries, sourceIDs []int32, templateIDs []string) (map[nucleiKey][]nucleiFile, error) {
	rules, err := nucleiRulesBySource(ctx, q)
	if err != nil {
		return nil, err
	}
	rows, err := nucleiFacts(ctx, q, sourceIDs, templateIDs)
	if err != nil {
		return nil, err
	}
	out := map[nucleiKey][]nucleiFile{}
	for _, r := range rows {
		f, err := nucleiFactsOf(r)
		if err != nil {
			return nil, err
		}
		k := nucleiKey{r.SourceID, r.TemplateID}
		out[k] = append(out[k], nucleiFile{templateID: r.TemplateID, facts: f, kinds: nuclei.Kinds(rules[r.SourceID], f)})
	}
	return out, nil
}

// nucleiSeenOfTemplate is what the page of one template shows now.
func nucleiSeenOfTemplate(ctx context.Context, q *dbq.Queries, sourceID int32, path string) (NucleiSeen, error) {
	rev, err := q.NucleiRevision(ctx)
	if err != nil {
		return NucleiSeen{}, db.CleanError(err)
	}
	t, err := nucleiTemplateOf(ctx, q, sourceID, path)
	if err != nil {
		return NucleiSeen{}, err
	}
	return NucleiSeen{Revision: rev, Fingerprint: t.facts.Fingerprint, Reasons: t.kinds}, nil
}

// nucleiSeenOfList is what a list with filter f shows now: the revision, the import counter,
// the count, and the read commit of each source the filter covers (the one named by f.Source,
// or every source).
func nucleiSeenOfList(ctx context.Context, q *dbq.Queries, f NucleiFilter) (NucleiSeen, error) {
	rev, err := q.NucleiRevision(ctx)
	if err != nil {
		return NucleiSeen{}, db.CleanError(err)
	}
	imports, err := q.NucleiImports(ctx)
	if err != nil {
		return NucleiSeen{}, db.CleanError(err)
	}
	sources, err := nucleiSourcesWith(ctx, q)
	if err != nil {
		return NucleiSeen{}, err
	}
	reads := map[int32]string{}
	for _, src := range sources {
		if f.Source == "" || f.Source == src.Slug {
			reads[src.ID] = src.Read.Commit
		}
	}
	n, err := q.CountNucleiTemplates(ctx, f.params())
	if err != nil {
		return NucleiSeen{}, db.CleanError(err)
	}
	return NucleiSeen{Revision: rev, Imports: imports, Count: n, Reads: reads}, nil
}

// rebuildNucleiStates works out the state of the templates of sourceIDs (nil: every source)
// with nuclei.Decide and writes those that differ from what is stored. templateIDs narrows it
// to those ids (nil or empty: every template of the sources).
func rebuildNucleiStates(ctx context.Context, q *dbq.Queries, sourceIDs []int32, templateIDs []string) error {
	rules, err := nucleiRulesBySource(ctx, q)
	if err != nil {
		return err
	}
	if sourceIDs == nil {
		sourceIDs = slices.Sorted(maps.Keys(rules))
	}
	type row struct {
		SourceID int32    `json:"source_id"`
		Path     string   `json:"path"`
		State    string   `json:"state"`
		Reasons  []string `json:"reasons"`
	}
	var rows []row
	var stored []string
	err = workOutNucleiStates(ctx, q, rules, sourceIDs, templateIDs, func(r dbq.NucleiFactsRow, state string, reasons []string) {
		stored = stored[:0]
		if json.Unmarshal(r.Reasons, &stored) == nil && state == r.State && slices.Equal(reasons, stored) {
			return
		}
		rows = append(rows, row{r.SourceID, r.Path, state, reasons})
	})
	if err != nil {
		return err
	}
	for start := 0; start < len(rows); start += stateRows {
		batch, err := json.Marshal(rows[start:min(start+stateRows, len(rows))])
		if err != nil {
			return err
		}
		if err := q.SetNucleiStates(ctx, batch); err != nil {
			return db.CleanError(err)
		}
	}
	return nil
}

// workOutNucleiStates calls fn with each template of sourceIDs (and of templateIDs, when not
// empty) and the state nuclei.Decide gives it under rules and the stored decisions.
func workOutNucleiStates(ctx context.Context, q *dbq.Queries, rules map[int32]nuclei.Rules, sourceIDs []int32, templateIDs []string,
	fn func(r dbq.NucleiFactsRow, state string, reasons []string)) error {
	sources, ids := jsonIDs(sourceIDs), jsonList(templateIDs)
	decided, err := q.NucleiDecisions(ctx, dbq.NucleiDecisionsParams{SourceIds: sources, TemplateIds: ids})
	if err != nil {
		return db.CleanError(err)
	}
	decisions := make(map[nucleiKey]nuclei.Decision, len(decided))
	for _, d := range decided {
		var reasons []string
		if err := json.Unmarshal(d.Reasons, &reasons); err != nil {
			return fmt.Errorf("nuclei decision %d %s: %w", d.SourceID, d.TemplateID, err)
		}
		decisions[nucleiKey{d.SourceID, d.TemplateID}] = nuclei.Decision{Kind: d.Decision, Fingerprint: d.Fingerprint, Reasons: reasons}
	}
	rows, err := nucleiFacts(ctx, q, sourceIDs, templateIDs)
	if err != nil {
		return err
	}
	for _, r := range rows {
		f, err := nucleiFactsOf(r)
		if err != nil {
			return err
		}
		state, reasons := nuclei.Decide(rules[r.SourceID], decisions[nucleiKey{r.SourceID, r.TemplateID}], f)
		fn(r, state, reasons)
	}
	return nil
}

// nucleiFacts reads what the states of the templates of sourceIDs are worked out from: every
// template of them (NucleiFacts) or, when templateIDs is not empty, those with these ids
// (NucleiFactsOfIDs, through the index of the ids).
func nucleiFacts(ctx context.Context, q *dbq.Queries, sourceIDs []int32, templateIDs []string) ([]dbq.NucleiFactsRow, error) {
	if len(templateIDs) == 0 {
		rows, err := q.NucleiFacts(ctx, jsonIDs(sourceIDs))
		return rows, db.CleanError(err)
	}
	rows, err := q.NucleiFactsOfIDs(ctx, dbq.NucleiFactsOfIDsParams{TemplateIds: jsonList(templateIDs), SourceIds: jsonIDs(sourceIDs)})
	if err != nil {
		return nil, db.CleanError(err)
	}
	out := make([]dbq.NucleiFactsRow, len(rows))
	for i, r := range rows {
		out[i] = dbq.NucleiFactsRow(r)
	}
	return out, nil
}

// nucleiRulesBySource is every source's rules, by id.
func nucleiRulesBySource(ctx context.Context, q *dbq.Queries) (map[int32]nuclei.Rules, error) {
	sources, err := nucleiSourcesWith(ctx, q)
	if err != nil {
		return nil, err
	}
	rules := make(map[int32]nuclei.Rules, len(sources))
	for _, src := range sources {
		rules[src.ID] = nucleiRulesOf(src)
	}
	return rules, nil
}

// nucleiRulesOf is a source's rules: the ignore lists of its last read, the rest its settings.
func nucleiRulesOf(src NucleiSource) nuclei.Rules {
	return nuclei.Rules{DefaultPublish: src.DefaultPublish, RunsMode: src.RunsMode, Runs: src.Runs, HoldTags: src.HoldTags,
		HoldFolders: src.HoldFolders, IgnoreTags: src.Read.IgnoreTags, IgnoreFiles: src.Read.IgnoreFiles}
}

func nucleiFactsOf(r dbq.NucleiFactsRow) (nuclei.Facts, error) {
	f := nuclei.Facts{Path: r.Path, Workflow: r.Workflow, Fingerprint: r.Fingerprint, FilesWithID: int(r.FilesWithID), EarlierSlug: r.EarlierSlug}
	for _, l := range []struct {
		raw json.RawMessage
		to  *[]string
	}{{r.Runs, &f.Runs}, {r.Tags, &f.Tags}, {r.UnknownKeys, &f.UnknownKeys}, {r.MissingHelpers, &f.MissingHelpers}} {
		if err := json.Unmarshal(l.raw, l.to); err != nil {
			return nuclei.Facts{}, fmt.Errorf("nuclei template %d %s: %w", r.SourceID, r.Path, err)
		}
	}
	return f, nil
}

// jsonIDs is ids as a JSON array, [] for none.
func jsonIDs(ids []int32) json.RawMessage {
	if ids == nil {
		return json.RawMessage(`[]`)
	}
	b, _ := json.Marshal(ids)
	return b
}

func sortedCopy(list []string) []string {
	out := slices.Clone(list)
	sort.Strings(out)
	return out
}
