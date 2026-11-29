package krb5

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
)

// ErrMalformed is wrapped by every error a file-format reader returns for
// truncated, oversized or otherwise hostile input.
var ErrMalformed = errors.New("krb5: malformed input")

// Resource bounds shared by the ccache and keytab readers. Every length that
// comes from the input is checked against the bytes that REMAIN before any
// allocation, so no field can make the reader allocate more than the input
// is long; the constants below bound the work a small input can cause.
const (
	// MaxFileSize is the largest ccache or keytab file Load* will read.
	MaxFileSize = 16 << 20
	// maxComponents bounds the components of one principal name.
	maxComponents = 64
	// maxEntries bounds credentials in a ccache and entries in a keytab.
	maxEntries = 1 << 16
)

func malformed(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, a...))
}

// cursor reads from a byte slice with a sticky error: after the first
// failure every read returns zero values, so a decoder checks err once.
// It never slices past the end and never allocates from an unchecked length.
type cursor struct {
	b   []byte
	big bool // big-endian (otherwise little-endian, the native order we assume for v1/v2)
	err error
}

func (c *cursor) fail(what string) {
	if c.err == nil {
		c.err = malformed("truncated %s", what)
	}
}

func (c *cursor) take(n int, what string) []byte {
	if n < 0 || n > len(c.b) {
		c.fail(what)
		return nil
	}
	out := c.b[:n:n]
	c.b = c.b[n:]
	return out
}

func (c *cursor) u8(what string) uint8 {
	b := c.take(1, what)
	if b == nil {
		return 0
	}
	return b[0]
}

func (c *cursor) u16(what string) uint16 {
	b := c.take(2, what)
	if b == nil {
		return 0
	}
	if c.big {
		return binary.BigEndian.Uint16(b)
	}
	return binary.LittleEndian.Uint16(b)
}

func (c *cursor) u32(what string) uint32 {
	b := c.take(4, what)
	if b == nil {
		return 0
	}
	if c.big {
		return binary.BigEndian.Uint32(b)
	}
	return binary.LittleEndian.Uint32(b)
}

// data32 reads a 32-bit length followed by that many bytes, copied. take
// refuses a length beyond the bytes that remain (and a negative int on a
// 32-bit platform) before anything is allocated.
func (c *cursor) data32(what string) []byte {
	n := c.u32(what)
	return append([]byte(nil), c.take(int(n), what)...)
}

// data16 reads a 16-bit length followed by that many bytes, copied.
func (c *cursor) data16(what string) []byte {
	n := c.u16(what)
	return append([]byte(nil), c.take(int(n), what)...)
}

// readBounded reads a whole file, never more than MaxFileSize+1 bytes, so a
// FIFO, a device or an enormous file cannot make a loader read without end.
func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, MaxFileSize+1))
}
