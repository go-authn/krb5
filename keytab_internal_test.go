package krb5

import (
	"errors"
	"testing"
)

func (w *wbuf) d16(b []byte) { w.u16(uint16(len(b))); w.Write(b) }

func ktEntry(kvno uint32, comps ...string) []byte {
	var e wbuf
	e.u16(uint16(len(comps)))
	e.d16([]byte("EXAMPLE.COM"))
	for _, c := range comps {
		e.d16([]byte(c))
	}
	e.u32(1)
	e.u32(1700000000)
	e.u8(uint8(kvno))
	e.u16(18)
	e.d16(make([]byte, 32))
	if kvno > 255 {
		e.u32(kvno)
	}
	return e.Bytes()
}

func goodKeytab() []byte {
	var w wbuf
	w.u8(5)
	w.u8(2)
	for _, e := range [][]byte{ktEntry(2, "host", "a"), ktEntry(300, "host", "a")} {
		w.u32(uint32(len(e)))
		w.Write(e)
	}
	w.u32(0xfffffff0) // a 16-byte hole
	w.Write(make([]byte, 16))
	return w.Bytes()
}

func TestParseKeytab(t *testing.T) {
	kt, err := ParseKeytab(goodKeytab())
	if err != nil {
		t.Fatal(err)
	}
	if len(kt.Entries) != 2 {
		t.Fatalf("%d entries", len(kt.Entries))
	}
	if e := kt.Lookup("host/a@EXAMPLE.COM", 18); e == nil || e.KVNO != 300 {
		t.Fatalf("lookup: %+v", e)
	}
	if kt.Lookup("host/a@EXAMPLE.COM", 17) != nil {
		t.Fatal("wrong enctype matched")
	}
}

func TestKeytabNeverPanics(t *testing.T) {
	good := goodKeytab()
	for i := 0; i < len(good); i++ {
		ParseKeytab(good[:i])
	}
	for i := 0; i+4 <= len(good); i++ {
		b := append([]byte(nil), good...)
		copy(b[i:], []byte{0xff, 0xff, 0xff, 0xff})
		if _, err := ParseKeytab(b); err != nil && !errors.Is(err, ErrMalformed) {
			t.Fatalf("at %d: %v", i, err)
		}
	}
	for _, b := range [][]byte{nil, {5}, {4, 2}, {5, 9}, {5, 2, 0x80, 0, 0, 0}} {
		if _, err := ParseKeytab(b); err == nil && len(b) != 2 {
			t.Errorf("%x accepted", b)
		}
	}
}

func FuzzParseKeytab(f *testing.F) {
	f.Add(goodKeytab())
	f.Fuzz(func(t *testing.T, b []byte) { ParseKeytab(b) })
}
