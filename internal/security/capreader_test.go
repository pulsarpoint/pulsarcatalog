package security_test

import (
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// zeroThenEnd answers (0, nil) once, then ends.
type zeroThenEnd struct{ asked int }

func (z *zeroThenEnd) Read([]byte) (int, error) {
	z.asked++
	if z.asked == 1 {
		return 0, nil
	}
	return 0, io.EOF
}

var errOver = errors.New("over the cap of 3 bytes")

func TestCapReaderReadsUpToItsCap(t *testing.T) {
	for _, text := range []string{"", "ab", "abc"} {
		b, err := io.ReadAll(security.NewCapReader(strings.NewReader(text), 3, errOver))
		if err != nil || string(b) != text {
			t.Errorf("%q: read %q, %v", text, b, err)
		}
	}
}

func TestCapReaderFailsPastItsCap(t *testing.T) {
	b, err := io.ReadAll(security.NewCapReader(strings.NewReader("abcd"), 3, errOver))
	if !errors.Is(err, errOver) || string(b) != "abc" {
		t.Errorf("read %q, %v", b, err)
	}
}

// A read error that comes exactly at the cap is the reader's error, never a clean end.
func TestCapReaderReturnsAReadErrorAtItsCap(t *testing.T) {
	broken := errors.New("the connection broke")
	b, err := io.ReadAll(security.NewCapReader(io.MultiReader(strings.NewReader("abc"), errReader{broken}), 3, errOver))
	if !errors.Is(err, broken) || string(b) != "abc" {
		t.Errorf("read %q, %v", b, err)
	}
}

// A (0, nil) read at the cap is not the end: the next read is asked.
func TestCapReaderDoesNotTakeAnEmptyReadForTheEnd(t *testing.T) {
	z := &zeroThenEnd{}
	c := security.NewCapReader(z, 0, errOver)
	if n, err := c.Read(make([]byte, 4)); n != 0 || err != nil {
		t.Fatalf("first read %d, %v; want 0, nil", n, err)
	}
	if n, err := c.Read(make([]byte, 4)); n != 0 || err != io.EOF {
		t.Fatalf("second read %d, %v; want the end", n, err)
	}
}
