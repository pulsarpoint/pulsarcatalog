package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"github.com/pulsarpoint/pulsarcatalog/internal/config"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

// iconSources are the sources whose imports bring icon files: an import of one replaces that
// source's icon refs (an import that brings none leaves it none). The other sources' imports
// leave the icons alone.
var iconSources = map[string]bool{source.Wappalyzer: true, source.Custom: true}

// preparedIcon is an icon of a batch with its content's hash, size and type.
type preparedIcon struct {
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	SHA256      string `json:"sha256"`
	bytes       int64
	contentType string
	data        []byte
}

// prepareIcons checks a batch's icons (a kind of product or vendor, a plain file name, once per
// kind and name, SVG or PNG by its name and start) and hashes them.
func prepareIcons(b source.Batch) ([]preparedIcon, error) {
	out := make([]preparedIcon, 0, len(b.Icons))
	seen := make(map[[2]string]bool, len(b.Icons))
	for _, ic := range b.Icons {
		if ic.Kind != source.IconProduct && ic.Kind != source.IconVendor {
			return nil, fmt.Errorf("%s icon %q: the kind is neither %s nor %s", b.Source, ic.Name, source.IconProduct, source.IconVendor)
		}
		if !source.IconNameOK(ic.Name) {
			return nil, fmt.Errorf("%s %s icon %q: not a plain file name", b.Source, ic.Kind, ic.Name)
		}
		k := [2]string{ic.Kind, ic.Name}
		if seen[k] {
			return nil, fmt.Errorf("%s %s icon %q: the batch has this icon twice", b.Source, ic.Kind, ic.Name)
		}
		seen[k] = true
		ct, problem := source.IconType(ic.Name, ic.Data)
		if problem != "" {
			return nil, fmt.Errorf("%s %s icon %q: %s", b.Source, ic.Kind, ic.Name, problem)
		}
		sum := sha256.Sum256(ic.Data)
		out = append(out, preparedIcon{Kind: ic.Kind, Name: ic.Name, SHA256: hex.EncodeToString(sum[:]), bytes: int64(len(ic.Data)),
			contentType: ct, data: ic.Data})
	}
	return out, nil
}

// putIcons stores the blobs of icons that are not stored yet and replaces src's refs with
// icons, in the import's transaction tx. It returns how many blobs were new.
//
// The new blobs go in one statement, as arrays (bytes, never JSON). Measured 2026-12-08 on the
// first import of the real fork (7,014 contents, 69,148,210 bytes) into the tests' Postgres on
// the LAN: one statement per blob took the import 40 s, this one statement 9.4 s (the records
// alone: 0.9 s). Later imports send only the contents not stored yet.
//
// The statement holds one import's new icon bytes in memory several times over: the batch's
// bytes, pgx's encoding of the bytea[] parameter, and on the server the array value, which
// Postgres caps at 1 GB for one value. Measured 2026-12-08 on the same first import (69 MB of
// files): the process's Go heap in use rose from 78 MB (the batch read) to at most 273 MB, the
// memory taken from the OS to at most 404 MB (peak resident size 400 MB). The 1 GB ceiling is
// about 14 times the measured files; no limit is set here.
func putIcons(ctx context.Context, tx *sql.Tx, q *dbq.Queries, src string, icons []preparedIcon) (int, error) {
	shas := make([]string, 0, len(icons))
	for _, ic := range icons {
		shas = append(shas, ic.SHA256)
	}
	list, err := json.Marshal(shas)
	if err != nil {
		return 0, err
	}
	there, err := q.IconBlobsThere(ctx, list)
	if err != nil {
		return 0, db.CleanError(err)
	}
	have := make(map[string]bool, len(there))
	for _, s := range there {
		have[s] = true
	}
	var newSHAs, newTypes []string
	var newSizes []int64
	var newData [][]byte
	for _, ic := range icons {
		if have[ic.SHA256] {
			continue
		}
		have[ic.SHA256] = true // the same content under another name is stored once
		newSHAs, newSizes, newTypes, newData = append(newSHAs, ic.SHA256), append(newSizes, ic.bytes), append(newTypes, ic.contentType), append(newData, ic.data)
	}
	if len(newSHAs) > 0 {
		// pgx sends the Go slices as Postgres arrays (sqlc's database/sql code cannot)
		if _, err := tx.ExecContext(ctx, `INSERT INTO icon_blobs (sha256, bytes, content_type, data)
			SELECT * FROM unnest($1::text[], $2::bigint[], $3::text[], $4::bytea[]) ON CONFLICT (sha256) DO NOTHING`,
			newSHAs, newSizes, newTypes, newData); err != nil {
			return 0, fmt.Errorf("storing %d icon files: %w", len(newSHAs), db.CleanError(err))
		}
	}
	added := len(newSHAs)
	if err := q.DeleteIconRefs(ctx, src); err != nil {
		return 0, db.CleanError(err)
	}
	if len(icons) > 0 {
		rows, err := json.Marshal(icons)
		if err != nil {
			return 0, err
		}
		if err := q.InsertIconRefs(ctx, dbq.InsertIconRefsParams{Source: src, Rows: rows}); err != nil {
			return 0, db.CleanError(err)
		}
	}
	return added, nil
}

// PruneIconBlobs removes every blob no ref names and the newest published version does not
// list, and returns how many. It holds the catalogue lock, so an import that is about to name
// a blob again does not lose it; a make that records a version listing a blob removed meanwhile
// fails on the reference and is made again while pending.
func (s *Store) PruneIconBlobs(ctx context.Context) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, db.CleanError(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockCatalogue); err != nil {
		return 0, db.CleanError(err)
	}
	n, err := s.q.WithTx(tx).PruneIconBlobs(ctx)
	if err != nil {
		return 0, db.CleanError(err)
	}
	return n, db.CleanError(tx.Commit())
}

// prune is PruneIconBlobs after a change that may leave blobs unnamed (an import, a version
// made); its failure leaves them for the next one and is only logged.
func (s *Store) prune(ctx context.Context) {
	if _, err := s.PruneIconBlobs(ctx); err != nil {
		slog.Warn("removing the icon files nothing names failed; the next import or version tries again", "err", err)
	}
}

// IconObject is one object of a version's icons: v1/icons/<SHA256>.<ext of ContentType>.
type IconObject struct {
	SHA256, ContentType string
	Bytes               int64 // the object's size, as the version's icon list names it
}

// PublishedFileWithIcons reads the file of the newest version and the objects of its icon list
// at one moment; ok is false when no version is made yet.
func (s *Store) PublishedFileWithIcons(ctx context.Context) (PublishedFile, []IconObject, bool, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return PublishedFile{}, nil, false, db.CleanError(err)
	}
	defer tx.Rollback()
	q := s.q.WithTx(tx)
	r, err := q.PublishedFile(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return PublishedFile{}, nil, false, nil
	}
	if err != nil {
		return PublishedFile{}, nil, false, db.CleanError(err)
	}
	rows, err := q.PublishedIconObjects(ctx, r.Version)
	if err != nil {
		return PublishedFile{}, nil, false, db.CleanError(err)
	}
	objs := make([]IconObject, len(rows))
	for i, o := range rows {
		objs[i] = IconObject{SHA256: o.Sha256, ContentType: o.ContentType, Bytes: o.Bytes}
	}
	return PublishedFile{Version: r.Version, File: r.File, SHA256: r.Sha256, Bytes: r.Bytes, CreatedAt: r.CreatedAt}, objs, true, nil
}

// IconBlob reads the bytes of the content sha; ok is false when no blob has it (it was
// removed: a newer version was made and no ref names it).
func (s *Store) IconBlob(ctx context.Context, sha string) (data []byte, ok bool, err error) {
	r, err := s.q.IconBlob(ctx, sha)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, db.CleanError(err)
	}
	return r.Data, true, nil
}

// IconFile reads a stored icon file for the admin: its bytes and the content type stored with
// it; ok is false when no blob has the content sha.
func (s *Store) IconFile(ctx context.Context, sha string) (data []byte, contentType string, ok bool, err error) {
	r, err := s.q.IconBlob(ctx, sha)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", false, nil
	}
	if err != nil {
		return nil, "", false, db.CleanError(err)
	}
	return r.Data, r.ContentType, true, nil
}

// TargetIcons reads the icon objects target id holds (by sha256), as its pushes recorded them.
func (s *Store) TargetIcons(ctx context.Context, id int32) (map[string]bool, error) {
	rows, err := s.q.TargetIcons(ctx, id)
	if err != nil {
		return nil, db.CleanError(err)
	}
	m := make(map[string]bool, len(rows))
	for _, r := range rows {
		m[r] = true
	}
	return m, nil
}

// TargetIconPushed records that target t holds the object of sha; recorded is false when the
// target is no longer where t says (an edit moved it while it was pushed) or is gone.
func (s *Store) TargetIconPushed(ctx context.Context, t PublishTarget, sha string) (recorded bool, err error) {
	n, err := s.q.TargetIconPushed(ctx, dbq.TargetIconPushedParams{ID: t.ID, EndpointKey: config.EndpointKey(t.Endpoint), Bucket: t.Bucket,
		Prefix: t.Prefix, Sha256: sha})
	return n > 0, db.CleanError(err)
}

// IconsPushed reads, for the page, how many objects the newest version's icon list has
// (total) and how many of them each target holds (by target id; a target with none is absent).
func (s *Store) IconsPushed(ctx context.Context) (pushed map[int32]int64, total int64, err error) {
	total, err = s.q.PublishedIconCount(ctx)
	if err != nil {
		return nil, 0, db.CleanError(err)
	}
	rows, err := s.q.TargetIconsPushed(ctx)
	if err != nil {
		return nil, 0, db.CleanError(err)
	}
	pushed = make(map[int32]int64, len(rows))
	for _, r := range rows {
		pushed[r.TargetID] = r.Pushed
	}
	return pushed, total, nil
}

// publishedIconRows is a version's icon list as InsertPublishedIcons takes it.
func publishedIconRows(icons []publish.Icon) (json.RawMessage, error) {
	if icons == nil {
		icons = []publish.Icon{}
	}
	return json.Marshal(icons)
}
