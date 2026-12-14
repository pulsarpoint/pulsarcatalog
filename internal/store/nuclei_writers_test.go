package store

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// WriteNucleiRead reads its own source's live rows before lockNuclei (the counts, the stop rule,
// the gone paths, the prune of what did not change) and writes under it what that reading found.
// That holds only while nothing but an import of the source writes the columns a read fills
// (and changed_in_read, check_changed_at) of sec_nuclei_templates, sec_nuclei_contents and
// sec_nuclei_files: two imports of a source are kept apart by its staging lock. This test pins
// it over every statement of the queries and every SQL text in the Go code outside the
// generated package: only the import's own statements write those tables, and SetNucleiStates
// (the rebuild of the states) writes state and reasons only. A new writer fails here; if it must
// exist, the import's reading before the lock has to be thought again first (WriteNucleiRead).
// A source's removal deletes the rows by ON DELETE CASCADE, which the import sees under the lock.
func TestOnlyAnImportWritesTheRowsItReadsBeforeTheLock(t *testing.T) {
	importOwn := map[string]bool{
		"DeleteNucleiTemplatesAt": true, "UpdateChangedNucleiTemplates": true, "InsertNewNucleiTemplates": true,
		"DeleteNucleiContentsAt": true, "UpdateChangedNucleiContents": true, "InsertNewNucleiContents": true,
		"DeleteNucleiFilesAt": true, "UpdateChangedNucleiFiles": true, "InsertNewNucleiFiles": true,
	}
	write := regexp.MustCompile(`(?is)\b(UPDATE|DELETE\s+FROM|INSERT\s+INTO)\s+(sec_nuclei_(?:templates|contents|files))\b`)
	seen := map[string]bool{}

	files, err := filepath.Glob(filepath.Join("..", "db", "queries", "*.sql"))
	if err != nil || len(files) == 0 {
		t.Fatalf("the queries: %v %v", files, err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, stmt := range strings.Split(string(raw), "-- name: ")[1:] {
			name := strings.Fields(stmt)[0]
			body := sqlWithoutComments(stmt[strings.Index(stmt, "\n")+1:])
			for _, m := range write.FindAllStringSubmatch(body, -1) {
				seen[name] = true
				switch {
				case importOwn[name]:
				case name == "SetNucleiStates" && strings.EqualFold(m[1], "UPDATE") && m[2] == "sec_nuclei_templates":
					if cols := setColumns(body); !slices.Equal(cols, []string{"reasons", "state"}) {
						t.Errorf("SetNucleiStates sets %v: only state and reasons may be set outside an import", cols)
					}
				default:
					t.Errorf("%s (%s) writes %s: only an import of the source may (see this test's comment)", name, filepath.Base(f), m[2])
				}
			}
		}
	}
	for name := range importOwn {
		if !seen[name] {
			t.Errorf("%s writes none of the three tables now: is the list of the import's own statements out of date?", name)
		}
	}
	if !seen["SetNucleiStates"] {
		t.Error("SetNucleiStates was not found")
	}

	// SQL written in Go outside the generated package (the store's own ExecContext texts).
	err = filepath.WalkDir(filepath.Join(".."), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "dbq" {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range write.FindAllStringSubmatch(string(raw), -1) {
			t.Errorf("%s writes %s in its own SQL: only an import of the source may (see this test's comment)", path, m[2])
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// sqlWithoutComments drops the -- comments of a statement.
func sqlWithoutComments(s string) string {
	var b strings.Builder
	for _, line := range strings.Split(s, "\n") {
		if i := strings.Index(line, "--"); i >= 0 {
			line = line[:i]
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// setColumns is the sorted columns an UPDATE's SET assigns (its list up to FROM or WHERE, split
// at the commas outside parentheses).
func setColumns(stmt string) []string {
	m := regexp.MustCompile(`(?is)\bSET\b(.*?)\b(?:FROM|WHERE)\b`).FindStringSubmatch(stmt)
	if m == nil {
		return nil
	}
	var cols []string
	depth, start := 0, 0
	list := m[1] + ","
	for i, r := range list {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				if col, _, ok := strings.Cut(list[start:i], "="); ok {
					cols = append(cols, strings.ToLower(strings.TrimSpace(col)))
				}
				start = i + 1
			}
		}
	}
	slices.Sort(cols)
	return cols
}
