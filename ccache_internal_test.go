package krb5

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

// wbuf builds a binary file in the MIT formats, big-endian.
type wbuf struct{ bytes.Buffer }

func (w *wbuf) u8(v uint8)   { w.WriteByte(v) }
func (w *wbuf) u16(v uint16) { binary.Write(&w.Buffer, binary.BigEndian, v) }
func (w *wbuf) u32(v uint32) { binary.Write(&w.Buffer, binary.BigEndian, v) }
func (w *wbuf) d32(b []byte) { w.u32(uint32(len(b))); w.Write(b) }

func (w *wbuf) princ(realm string, nt uint32, comps ...string) {
	w.u32(nt)
	w.u32(uint32(len(comps)))
	w.d32([]byte(realm))
	for _, c := range comps {
		w.d32([]byte(c))
	}
}

func (w *wbuf) cred(v byte, server ...string) { w.credT(v, []byte("TICKET"), server...) }

func (w *wbuf) credT(v byte, ticket []byte, server ...string) {
	w.princ("EXAMPLE.COM", 1, "alice")
	w.princ("EXAMPLE.COM", 2, server...)
	w.u16(18)
	if v == 3 {
		w.u16(18)
	}
	w.d32(bytes.Repeat([]byte{7}, 32))
	for _, t := range []uint32{1000, 1000, 5000, 9000} {
		w.u32(t)
	}
	w.u8(0)
	w.u32(0x40e10000)
	w.u32(1) // one address
	w.u16(2)
	w.d32([]byte{10, 0, 0, 1})
	w.u32(1) // one authdata
	w.u16(1)
	w.d32([]byte{1, 2, 3})
	w.d32(ticket)
	w.d32(nil)
}

func goodCCache(v byte) []byte {
	var w wbuf
	w.u8(5)
	w.u8(v)
	if v == 4 {
		w.u16(12)
		w.u16(1)
		w.u16(8)
		w.u32(3)
		w.u32(500000)
	}
	w.princ("EXAMPLE.COM", 1, "alice")
	w.cred(v, "krbtgt", "EXAMPLE.COM")
	w.cred(v, "host", "srv.example.com")
	return w.Bytes()
}

func TestParseCCache(t *testing.T) {
	for _, v := range []byte{3, 4} {
		cc, err := ParseCCache(goodCCache(v))
		if err != nil {
			t.Fatalf("v%d: %v", v, err)
		}
		if len(cc.Credentials) != 2 || cc.Default.String() != "alice@EXAMPLE.COM" {
			t.Fatalf("v%d: %+v", v, cc)
		}
		c := cc.Credentials[0]
		if c.Key.EType != 18 || len(c.Key.Value) != 32 || string(c.Ticket) != "TICKET" ||
			c.EndTime != time.Unix(5000, 0) || c.TicketFlags != 0x40e10000 ||
			len(c.Addresses) != 1 || len(c.AuthData) != 1 || c.Server.String() != "krbtgt/EXAMPLE.COM@EXAMPLE.COM" {
			t.Fatalf("v%d: %+v", v, c)
		}
		if v == 4 && cc.KDCOffset != 3*time.Second+500*time.Millisecond {
			t.Fatalf("offset %v", cc.KDCOffset)
		}
		if _, err := cc.Lookup("host/srv.example.com@EXAMPLE.COM", time.Unix(100, 0)); err != nil {
			t.Fatal(err)
		}
		if _, err := cc.Lookup("host/srv.example.com@EXAMPLE.COM", time.Unix(6000, 0)); err == nil {
			t.Fatal("expired credential returned")
		}
	}
}

// Regression for the gokrb5#524 class: a truncated or hostile cache must be
// an error, never a panic. Every prefix of a valid file is tried, plus
// counts and lengths set to the maximum.
func TestCCacheNeverPanics(t *testing.T) {
	for _, v := range []byte{3, 4} {
		good := goodCCache(v)
		for i := 0; i < len(good); i++ {
			if _, err := ParseCCache(good[:i]); err == nil && i > 40 && i < len(good)-1 {
				// a prefix ending exactly on a credential boundary is valid
				t.Logf("v%d prefix %d parsed", v, i)
			}
		}
		// poison each 4-byte window with 0xffffffff
		for i := 0; i+4 <= len(good); i++ {
			b := append([]byte(nil), good...)
			copy(b[i:], []byte{0xff, 0xff, 0xff, 0xff})
			_, err := ParseCCache(b)
			if err != nil && !errors.Is(err, ErrMalformed) {
				t.Fatalf("v%d at %d: error does not wrap ErrMalformed: %v", v, i, err)
			}
		}
	}
}

func FuzzParseCCache(f *testing.F) {
	f.Add(goodCCache(3))
	f.Add(goodCCache(4))
	f.Fuzz(func(t *testing.T, b []byte) {
		if cc, err := ParseCCache(b); err == nil && cc == nil {
			t.Fatal("nil cache without error")
		}
	})
}
