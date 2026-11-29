package krb5

import (
	"strings"
	"testing"
)

// The cursor is the one place a length is checked against the bytes left;
// these assert its value on both sides of each guard.
func TestCursorBounds(t *testing.T) {
	c := &cursor{b: []byte{1, 2, 3}, big: true}
	if got := c.take(3, "x"); len(got) != 3 || c.err != nil || len(c.b) != 0 {
		t.Fatalf("exact take: %v %v", got, c.err)
	}
	for name, run := range map[string]func(*cursor){
		"take":   func(c *cursor) { c.take(4, "thing") },
		"negone": func(c *cursor) { c.take(-1, "thing") },
		"u8":     func(c *cursor) { c.u8("thing") },
		"u16":    func(c *cursor) { c.u16("thing") },
		"u32":    func(c *cursor) { c.u32("thing") },
		"data32": func(c *cursor) { c.data32("thing") },
		"data16": func(c *cursor) { c.data16("thing") },
	} {
		c := &cursor{b: nil}
		run(c)
		if c.err == nil || !strings.Contains(c.err.Error(), "truncated thing") {
			t.Errorf("%s on empty input: %v", name, c.err)
		}
	}
	// a short input returns zero, not a partial value, and does not consume
	c = &cursor{b: []byte{1, 2, 3}, big: true}
	if v := c.u32("w"); v != 0 || c.err == nil || len(c.b) != 3 {
		t.Fatalf("short u32: %d %v %d", v, c.err, len(c.b))
	}
	c = &cursor{b: []byte{1}, big: true}
	if v := c.u16("w"); v != 0 || c.err == nil {
		t.Fatalf("short u16: %d %v", v, c.err)
	}
	c = &cursor{b: nil}
	if v := c.u8("w"); v != 0 || c.err == nil {
		t.Fatalf("short u8: %d %v", v, c.err)
	}
	// byte order
	be, le := &cursor{b: []byte{0, 1, 0, 0}, big: true}, &cursor{b: []byte{0, 1, 0, 0}}
	if be.u16("w") != 1 || le.u16("w") != 256 {
		t.Fatal("u16 byte order")
	}
	// the first error stays
	c = &cursor{b: nil}
	c.u8("first")
	c.u8("second")
	if !strings.Contains(c.err.Error(), "first") {
		t.Fatal(c.err)
	}
}
