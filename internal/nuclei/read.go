package nuclei

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// The limits are four times what was measured on 2026-12-14. The archive of
// topscoder/nuclei-wordfence-cve is 15,321,226 bytes packed and 150,290,065 bytes in 95,487 files
// unpacked; the largest template is http/technologies/wordpress/plugins/wordpress-plugin-detect.yaml
// of the official set, 10,079,081 bytes; the largest helper file is
// helpers/wordlists/wordpress-plugins.txt, 2,056,013 bytes. The real imports of task 14 (official
// 129694c, 14,755 templates, 292 helper files; WordPress 31913f9, 95,454 templates, 150,072,416
// bytes of them) met the same largest template and helper file: every figure is a quarter of its
// cap, none within 25% of it. Variables so a test can lower them.
// maxUnpacked is the sum of the sizes of every member's body, read or not (the tar reader
// decompresses a body it skips), so a member that is no template, a duplicate or a bad name counts
// too; maxFiles counts every header but pax global headers. A licence file is held to maxHelper.
var (
	maxArchive  int64 = 4 * 15_321_226  // packed bytes
	maxUnpacked int64 = 4 * 150_290_065 // sum of the sizes of the members
	maxFiles          = 4 * 95_487
	maxTemplate int64 = 4 * 10_079_081
	maxHelper   int64 = 4 * 2_056_013
)

// batchSize is the most templates one call of Sink.Templates gets.
const batchSize = 500

// maxBatchBytes is the most bytes of templates one call of Sink.Templates gets, unless one
// template alone is over it (it then comes alone): the sink holds the batch two or three times
// more (the rows as JSON, the content as base64, the driver's copy), and a template may be of
// maxTemplate bytes. 16 MiB, not four times a measure: the largest batch of 500 in the real
// archives, measured 2026-12-14, is 11,912,240 bytes (official, the batch that holds its 10 MB
// template; WordPress's largest is 989,554), so no real read is cut into more batches by it.
// A variable so a test can lower it. Helper and licence files are handed over one at a time.
var maxBatchBytes = 16 << 20

// maxPathBytes is the most bytes of a stored path (the path rule, unstorable). The longest
// stored path of the real archives, measured 2026-12-14, is 136 bytes (WordPress,
// 2024/CVE-2024-29798-gratisfaction_…-1f2135ab-ef76-4539-81ad-51abc4e051ce.yaml; official's 88);
// a key of the tables' indexes holds at most 2,704 bytes, and a longer path failed the whole
// import.
const maxPathBytes = 1024

// drainAllowance is what the gzip stream may hold after the last member: the end-of-archive
// blocks and the padding to a record, a few kilobytes in practice. The rest of the drain is bound
// by what is left under maxUnpacked.
const drainAllowance = 64 << 10

// File is a helper or licence file, kept as it is.
type File struct {
	Path, Kind, SHA256 string // Kind: "helper" | "licence"
	Content            []byte
}

// Options say what in the archive is a template.
type Options struct {
	Folder        string   // "" or "a/b/": only files under it are templates and helpers; paths are stored relative to it
	HelperFolders []string // relative to Folder, each ends "/"
}

// Sink takes what Read finds. An error from it ends the read.
type Sink interface {
	Templates([]Template) error // called with at most 500 at a time
	File(File) error
}

// Report counts what Read met.
type Report struct {
	Templates, Helpers, OtherYAML, Skipped int
	Rejected                               []Rejected // every file that could not be kept
	IgnoreTags                             []string   // of <Folder>.nuclei-ignore, when present
	IgnoreFiles                            []string
}

// Rejected is a file that could not be kept, and why. Why holds at most MaxReasonRunes runes.
// Path is the file's stored path when it keeps the path rule (a caller that shows it cuts it),
// and otherwise the path quoted and cut: a path over the rule's bound is never kept whole.
// PathSHA256 is the sha256 of the stored path as the archive holds it, whatever Path shows: what
// a stored template is matched by (an import that would lose it stops).
type Rejected struct{ Path, Why, PathSHA256 string }

// MaxReasonRunes is the most runes of a Rejected's Why: the values from the file in it are cut
// first (quotedRunes), this bounds the whole.
const MaxReasonRunes = 500

// Cut is s with at most n runes (n > 0): when longer, its first n-1 runes and "…".
func Cut(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	i, k := 0, 0
	for i = range s {
		if k == n-1 {
			break
		}
		k++
	}
	return s[:i] + "…"
}

// rejected is the Rejected of the stored path for why, its reason held to MaxReasonRunes; shown
// is what Path names it by.
func rejected(stored, shown, why string) Rejected {
	return Rejected{shown, Cut(why, MaxReasonRunes), hexSHA([]byte(stored))}
}

const ignoreName = ".nuclei-ignore"

// Read walks a tar.gz as GitHub serves it (one top folder). It reads to the end of the gzip
// stream, so an archive cut short is an error. Nothing is written to disk.
func Read(body io.Reader, opt Options, sink Sink) (Report, error) {
	var rep Report
	packed := security.NewCapReader(body, maxArchive,
		fmt.Errorf("the archive is over the cap of %d packed bytes", maxArchive))
	gz, err := gzip.NewReader(packed)
	if err != nil {
		return rep, fmt.Errorf("nuclei: not a gzip archive: %w", err)
	}
	tr := tar.NewReader(gz)

	var batch []Template
	var batchBytes int
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		err := sink.Templates(batch)
		batch, batchBytes = nil, 0
		if err != nil {
			return fmt.Errorf("nuclei: %w", err)
		}
		return nil
	}

	// What keeps a repeat of a path apart is its sha256, not the path: a path may be of any length.
	seen := map[[sha256.Size]byte]bool{}
	var files int
	var unpacked int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil && !errors.Is(err, tar.ErrInsecurePath) {
			return rep, fmt.Errorf("nuclei: %w", err)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		files++
		if files > maxFiles {
			return rep, fmt.Errorf("nuclei: the archive has more than %d files", maxFiles)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		// The size is the archive's claim and may be any int64: compare before adding. The tar
		// reader decompresses a body it skips, so every body counts, kept or not.
		if hdr.Size < 0 || hdr.Size > maxUnpacked-unpacked {
			return rep, fmt.Errorf("nuclei: the archive is over the cap of %d unpacked bytes", maxUnpacked)
		}
		unpacked += hdr.Size
		if hdr.Typeflag != tar.TypeReg {
			rep.Skipped++
			continue
		}
		rel, ok := inside(hdr.Name)
		if !ok || path.Clean(rel) != rel {
			rep.Skipped++
			continue
		}
		stored, kind := classify(rel, opt)
		if kind == kindNone {
			continue
		}
		key := sha256.Sum256([]byte(stored))
		if seen[key] {
			rep.Skipped++
			continue
		}
		seen[key] = true
		if why := unstorable(stored); why != "" {
			rep.Rejected = append(rep.Rejected, rejected(stored, strconv.Quote(Cut(stored, quotedRunes)), why))
			continue
		}
		limit := maxHelper
		if kind == kindTemplate {
			limit = maxTemplate
		}
		if hdr.Size > limit {
			if kind == kindIgnore {
				return rep, fmt.Errorf("nuclei: %s is over the cap of %d bytes and cannot be read; nothing was replaced", rel, limit)
			}
			rep.Rejected = append(rep.Rejected, rejected(stored, stored, fmt.Sprintf("over the cap of %d bytes", limit)))
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, hdr.Size+1))
		if err != nil {
			return rep, fmt.Errorf("nuclei: %w", err)
		}
		if int64(len(data)) != hdr.Size {
			return rep, fmt.Errorf("nuclei: %s: the member is not the size its header says", Cut(stored, quotedRunes))
		}

		switch kind {
		case kindIgnore:
			var ig struct {
				Tags  []string `yaml:"tags"`
				Files []string `yaml:"files"`
			}
			// A file that is there and cannot be read fails the read: empty lists would publish what
			// it holds back. The source keeps its last read and its lists.
			if err := yaml.Unmarshal(data, &ig); err != nil {
				return rep, fmt.Errorf("nuclei: %s cannot be read, so nothing was replaced: %s", rel, Cut(err.Error(), quotedRunes))
			}
			// An entry Postgres refuses (U+0000) or that is no path of the source is dropped; the
			// other entries still hold what the source asks for.
			var nul, notPath bool
			rep.IgnoreTags, nul = keptEntries(ig.Tags, func(e string) bool { return !strings.ContainsRune(e, 0) })
			rep.IgnoreFiles, notPath = keptEntries(ig.Files, func(e string) bool {
				// a folder is named with or without its trailing "/" (namesFile)
				p := strings.TrimSuffix(e, "/")
				return unstorable(p) == "" && p != "" && !strings.HasPrefix(p, "/") && path.Clean(p) == p && !slices.Contains(strings.Split(p, "/"), "..")
			})
			switch {
			case nul && notPath:
				rep.Rejected = append(rep.Rejected, rejected(stored, stored, "an entry holding U+0000 and an entry of files that is no clean path of at most 1024 bytes were dropped"))
			case nul:
				rep.Rejected = append(rep.Rejected, rejected(stored, stored, "an entry holding U+0000 was dropped"))
			case notPath:
				rep.Rejected = append(rep.Rejected, rejected(stored, stored, "an entry of files that is no clean path of at most 1024 bytes was dropped"))
			}
		case kindLicence:
			if err := sink.File(newFile(stored, "licence", data)); err != nil {
				return rep, fmt.Errorf("nuclei: %w", err)
			}
		case kindHelper, kindTemplate:
			if kind == kindTemplate || isYAML(stored) {
				t, err := Parse(stored, data, opt.HelperFolders)
				switch {
				case err == nil:
					rep.Templates++
					if len(batch) > 0 && batchBytes+len(t.Content) > maxBatchBytes {
						if err := flush(); err != nil {
							return rep, err
						}
					}
					batch, batchBytes = append(batch, t), batchBytes+len(t.Content)
					if len(batch) == batchSize {
						if err := flush(); err != nil {
							return rep, err
						}
					}
					continue
				case !errors.Is(err, ErrNotATemplate):
					// Parse names the path first; the report shows "path: why", so it is not repeated
					rep.Rejected = append(rep.Rejected, rejected(stored, stored, strings.TrimPrefix(err.Error(), stored+": ")))
					continue
				case kind == kindTemplate:
					rep.OtherYAML++
					continue
				}
			}
			rep.Helpers++
			if err := sink.File(newFile(stored, "helper", data)); err != nil {
				return rep, fmt.Errorf("nuclei: %w", err)
			}
		}
	}
	// The rest of the gzip stream (its trailer) tells whether the archive was cut short.
	left := maxUnpacked - unpacked + drainAllowance
	if n, err := io.Copy(io.Discard, io.LimitReader(gz, left+1)); err != nil {
		return rep, fmt.Errorf("nuclei: %w", err)
	} else if n > left {
		return rep, fmt.Errorf("nuclei: the archive is over the cap of %d unpacked bytes", maxUnpacked)
	}
	if err := flush(); err != nil {
		return rep, err
	}
	if rep.Templates == 0 {
		return rep, errors.New("no template in the archive")
	}
	return rep, nil
}

type kind int

const (
	kindNone kind = iota
	kindTemplate
	kindHelper
	kindLicence
	kindIgnore
)

// inside returns the name below the archive's top folder; false for a name that is absolute,
// climbs, or has nothing below the top folder.
func inside(name string) (string, bool) {
	if strings.HasPrefix(name, "/") {
		return "", false
	}
	for _, part := range strings.Split(name, "/") {
		if part == ".." {
			return "", false
		}
	}
	_, rel, found := strings.Cut(name, "/")
	if !found || rel == "" || rel[0] == '/' {
		return "", false
	}
	return rel, true
}

// unstorable says why a stored path breaks the path rule; "" when it does not. The rule: valid
// UTF-8 (Postgres's text), no control character (Unicode's Cc: U+0000, a newline, a tab, …) and
// no backslash (Pack refuses them, and a newline would forge a line of a fingerprint's helper
// list or of an archive's list sha256: "\n" + path + " " + sha256), at most maxPathBytes. Whether
// it is clean and relative is checked before (inside, path.Clean: such a member is skipped).
// Templates, helper files, licence files and the entries of .nuclei-ignore's files are held to
// it alike, so nothing Pack refuses reaches the tables.
func unstorable(p string) string {
	switch {
	case strings.ContainsRune(p, 0):
		return "the path holds U+0000"
	case !utf8.ValidString(p):
		return "the path is not valid UTF-8"
	case strings.ContainsFunc(p, func(r rune) bool { return unicode.Is(unicode.Cc, r) }):
		return "the path holds a control character"
	case strings.Contains(p, `\`):
		return "the path holds a backslash"
	case len(p) > maxPathBytes:
		return fmt.Sprintf("the path is over the cap of %d bytes", maxPathBytes)
	}
	return ""
}

// keptEntries is list without the entries keep refuses; dropped says whether any was.
func keptEntries(list []string, keep func(string) bool) (kept []string, dropped bool) {
	for _, e := range list {
		if !keep(e) {
			dropped = true
			continue
		}
		kept = append(kept, e)
	}
	return kept, dropped
}

func isYAML(p string) bool {
	return strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml")
}

// classify says what a file at rel (below the top folder) is, and the path it is stored under.
func classify(rel string, opt Options) (string, kind) {
	if strings.HasPrefix(rel, opt.Folder) {
		p := rel[len(opt.Folder):]
		if p == ignoreName {
			return p, kindIgnore
		}
		inHelpers := false
		for _, h := range opt.HelperFolders {
			if strings.HasPrefix(p, h) {
				inHelpers = true
				break
			}
		}
		switch {
		case isYAML(p):
			if inHelpers {
				return p, kindHelper // a template there is still a template: Read tries Parse
			}
			return p, kindTemplate
		case inHelpers:
			return p, kindHelper
		}
	}
	if !strings.Contains(rel, "/") {
		switch strings.ToUpper(strings.TrimSuffix(rel, path.Ext(rel))) {
		case "LICENSE", "LICENCE", "NOTICE", "COPYING":
			return rel, kindLicence
		}
	}
	return "", kindNone
}

func newFile(p, kind string, data []byte) File {
	return File{Path: p, Kind: kind, SHA256: hexSHA(data), Content: data}
}
