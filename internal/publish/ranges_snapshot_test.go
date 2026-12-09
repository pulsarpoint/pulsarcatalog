package publish_test

import (
	"bytes"
	"maps"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
)

// The address ranges the import now keeps change no byte of the snapshot: the same inputs
// (the four stage 1 fixtures, with small.json's acme and its four ranges in the registry
// batch) give the same snapshot whether the import keeps the ranges or, as before, does not.
func TestKeepingTheRangesChangesNoByteOfTheSnapshot(t *testing.T) {
	small, err := registry.ReadFile(testdata.Path("registry", "small.json"))
	if err != nil {
		t.Fatal(err)
	}
	build := func(keep bool) ([]byte, int) {
		e := newEnv(t)
		batches := fixtures(t)
		reg := batches[1]
		reg.Records = append(append([]source.Record{}, reg.Records...), small.Records...)
		reg.Ranges = maps.Clone(reg.Ranges)
		maps.Copy(reg.Ranges, small.Ranges)
		if !keep {
			reg.Ranges = map[string][]source.Range{} // as before: no range stored
		}
		batches[1] = reg
		e.load(t, batches...)
		s, _ := e.build(t)
		out, err := s.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return out, e.count(t, `SELECT count(*) FROM provider_ranges`)
	}
	without, none := build(false)
	with, kept := build(true)
	if none != 0 || kept != 4 {
		t.Fatalf("%d and %d ranges stored, want 0 and 4", none, kept)
	}
	if !bytes.Equal(with, without) {
		t.Fatalf("the snapshot differs: %d bytes with the ranges kept, %d without", len(with), len(without))
	}
}
