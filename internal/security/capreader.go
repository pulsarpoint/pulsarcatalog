package security

import "io"

// CapReader reads its reader and fails, rather than ends, when that has more than its cap.
type CapReader struct {
	r    io.Reader
	left int64
	over error
}

// NewCapReader caps r at max bytes; over is the error of a read past the cap (it names the cap).
func NewCapReader(r io.Reader, max int64, over error) *CapReader {
	return &CapReader{r: r, left: max, over: over}
}

// Read reads up to the cap. At the cap it asks the reader for one byte more: a byte is the error
// over, the reader's end or error is returned as it is, and a read of nothing (0, nil) is no end.
func (c *CapReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		var one [1]byte
		n, err := c.r.Read(one[:])
		if n > 0 {
			return 0, c.over
		}
		return 0, err
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}
