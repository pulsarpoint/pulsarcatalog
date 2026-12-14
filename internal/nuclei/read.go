package nuclei

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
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

// Rejected is a file that could not be kept, and why. Why holds at most MaxReasonRunes runes;
// Path is the file's whole path (a caller that shows it cuts it).
type Rejected struct{ Path, Why string }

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

// rejected is the Rejected of path for why, its reason held to MaxReasonRunes.
func rejected(path, why string) Rejected { return Rejected{path, Cut(why, MaxReasonRunes)} }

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
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		err := sink.Templates(batch)
		batch = nil
		if err != nil {
			return fmt.Errorf("nuclei: %w", err)
		}
		return nil
	}

	seen := map[string]bool{}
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
		if seen[stored] {
			rep.Skipped++
			continue
		}
		seen[stored] = true
		if why := unstorable(stored); why != "" {
			rep.Rejected = append(rep.Rejected, rejected(strconv.Quote(stored), why))
			continue
		}
		limit := maxHelper
		if kind == kindTemplate {
			limit = maxTemplate
		}
		if hdr.Size > limit {
			rep.Rejected = append(rep.Rejected, rejected(stored, fmt.Sprintf("over the cap of %d bytes", limit)))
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
			if err := yaml.Unmarshal(data, &ig); err != nil {
				rep.Rejected = append(rep.Rejected, rejected(stored, err.Error()))
				continue
			}
			var tagsLost, filesLost bool
			rep.IgnoreTags, tagsLost = withoutNUL(ig.Tags)
			rep.IgnoreFiles, filesLost = withoutNUL(ig.Files)
			if tagsLost || filesLost {
				// Postgres refuses U+0000 in text; the other entries still hold what the source asks for.
				rep.Rejected = append(rep.Rejected, rejected(stored, "an entry holding U+0000 was dropped"))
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
					batch = append(batch, t)
					if len(batch) == batchSize {
						if err := flush(); err != nil {
							return rep, err
						}
					}
					continue
				case !errors.Is(err, ErrNotATemplate):
					// Parse names the path first; the report shows "path: why", so it is not repeated
					rep.Rejected = append(rep.Rejected, rejected(stored, strings.TrimPrefix(err.Error(), stored+": ")))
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

// unstorable says why Postgres would refuse a stored path as text; "" when it would not.
func unstorable(p string) string {
	if strings.ContainsRune(p, 0) {
		return "the path holds U+0000"
	}
	if !utf8.ValidString(p) {
		return "the path is not valid UTF-8"
	}
	return ""
}

// withoutNUL is list without the entries that hold U+0000; dropped says whether any did.
func withoutNUL(list []string) (kept []string, dropped bool) {
	for _, e := range list {
		if strings.ContainsRune(e, 0) {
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
