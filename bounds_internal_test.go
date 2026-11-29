package krb5

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// refusal asserts BOTH that the input is refused and WHY: the error wraps
// ErrMalformed and names the guard that fired. A guard that is removed
// would otherwise be replaced by a later failure with another message.
func refusal(t *testing.T, name string, err error, want string) {
	t.Helper()
	if !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: got %v, want ErrMalformed containing %q", name, err, want)
	}
}

func TestCCacheGuards(t *testing.T) {
	var hdrTrunc wbuf // v4 header of 3 bytes: a tag and half a length
	hdrTrunc.Write([]byte{5, 4, 0, 3, 0, 1, 0})
	var tooMany wbuf
	tooMany.Write([]byte{5, 3})
	tooMany.princ("EXAMPLE.COM", 1, "alice")
	for i := 0; i <= maxEntries; i++ {
		tooMany.credT(3, nil, "krbtgt", "EXAMPLE.COM")
	}
	var manyComps wbuf
	manyComps.Write([]byte{5, 3})
	manyComps.princ("EXAMPLE.COM", 1, make([]string, maxComponents+1)...)
	var huge wbuf
	huge.Write([]byte{5, 3})
	huge.princ("EXAMPLE.COM", 1, "alice")
	huge.credT(3, make([]byte, MaxFileSize), "krbtgt", "EXAMPLE.COM")

	good4 := goodCCache(4)
	for name, c := range map[string]struct {
		in   []byte
		want string
	}{
		"empty":         {nil, "truncated magic"},
		"magic only":    {[]byte{5}, "truncated version"},
		"bad magic":     {[]byte{4, 4, 0, 0}, "ccache magic 0x4"},
		"version 1":     {[]byte{5, 1, 0, 0}, "unsupported ccache version 1"},
		"version 5":     {[]byte{5, 5}, "unsupported ccache version 5"},
		"header cut":    {[]byte{5, 4, 0xff, 0xff}, "truncated header"},
		"header tag":    {hdrTrunc.Bytes(), "truncated header tag length"},
		"cut in cred":   {good4[:len(good4)-3], "truncated"},
		"credit count":  {tooMany.Bytes(), "more than 65536 credentials"},
		"components":    {manyComps.Bytes(), "principal with 65 components"},
		"oversize":      {huge.Bytes(), "larger than"},
		"length beyond": {append(good4[:len(good4):len(good4)], 0, 0, 0, 1), "truncated"},
	} {
		_, err := ParseCCache(c.in)
		refusal(t, name, err, c.want)
	}
}

func TestCCacheZeroTimesAndConfigEntries(t *testing.T) {
	var w wbuf
	w.Write([]byte{5, 3})
	w.princ("EXAMPLE.COM", 1, "alice")
	// a config entry: realm X-CACHECONF:, every time zero
	w.princ("EXAMPLE.COM", 1, "alice")
	w.princ("X-CACHECONF:", 0, "krb5_ccache_conf_data", "pa_type")
	w.u16(0)
	w.u16(0)
	w.d32(nil)
	for i := 0; i < 4; i++ {
		w.u32(0)
	}
	w.u8(0)
	w.u32(0)
	w.u32(0)
	w.u32(0)
	w.d32([]byte("2"))
	w.d32(nil)
	cc, err := ParseCCache(w.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	c := cc.Credentials[0]
	if !c.IsConfig() || !c.AuthTime.IsZero() || !c.EndTime.IsZero() || string(c.Ticket) != "2" {
		t.Fatalf("%+v", c)
	}
	if _, err := cc.Lookup("krb5_ccache_conf_data/pa_type@X-CACHECONF:", time.Now()); err == nil {
		t.Fatal("a config entry was returned as a credential")
	}
}

func TestLookupPrefersTheLongestLivedAndSkipsZeroEnd(t *testing.T) {
	cc := &CCache{Credentials: []Credential{
		{Server: PrincipalName{Realm: "R", Name: []string{"a"}}, EndTime: time.Unix(2000, 0), Ticket: []byte("old")},
		{Server: PrincipalName{Realm: "R", Name: []string{"a"}}, EndTime: time.Unix(3000, 0), Ticket: []byte("new")},
		{Server: PrincipalName{Realm: "R", Name: []string{"a"}}, Ticket: []byte("noend")},
	}}
	c, err := cc.Lookup("a@R", time.Unix(1000, 0))
	if err != nil || string(c.Ticket) != "new" {
		t.Fatalf("%v %v", c, err)
	}
	c, err = cc.Lookup("a@R", time.Unix(2500, 0))
	if err != nil || string(c.Ticket) != "new" {
		t.Fatalf("%v %v", c, err)
	}
}

func TestKeytabGuards(t *testing.T) {
	var many wbuf
	many.Write([]byte{5, 2})
	e := ktEntry(1, "a")
	for i := 0; i <= maxEntries; i++ {
		many.u32(uint32(len(e)))
		many.Write(e)
	}
	var comps wbuf
	comps.Write([]byte{5, 2})
	rec := ktEntry(1, make([]string, maxComponents+1)...)
	comps.u32(uint32(len(rec)))
	comps.Write(rec)
	var bad wbuf // a record whose own fields overrun it
	bad.Write([]byte{5, 2, 0, 0, 0, 3, 0, 1, 0xff, 0xff})
	for name, c := range map[string]struct {
		in   []byte
		want string
	}{
		"empty":         {nil, "truncated magic"},
		"magic only":    {[]byte{5}, "truncated version"},
		"bad magic":     {[]byte{4, 2}, "keytab magic 0x4"},
		"version 3":     {[]byte{5, 3}, "unsupported keytab version 3"},
		"hole beyond":   {[]byte{5, 2, 0xff, 0xff, 0xff, 0xf0, 0}, "hole longer than the file"},
		"hole min":      {[]byte{5, 2, 0x80, 0, 0, 0, 0}, "hole longer than the file"},
		"record beyond": {[]byte{5, 2, 0, 0, 0, 9, 0}, "truncated record"},
		"entry count":   {many.Bytes(), "more than 65536 entries"},
		"components":    {comps.Bytes(), "principal with 65 components"},
		"entry overrun": {bad.Bytes(), "truncated"},
	} {
		_, err := ParseKeytab(c.in)
		refusal(t, name, err, c.want)
	}
	var big bytes.Buffer
	big.Write([]byte{5, 2})
	big.Write(make([]byte, MaxFileSize))
	_, err := ParseKeytab(big.Bytes())
	refusal(t, "oversize", err, "larger than")
}

func TestKeytabV1AndTrailingKVNO(t *testing.T) {
	// v1: little-endian, no name type, count includes the realm
	var e bytes.Buffer
	e.Write([]byte{2, 0, 1, 0, 'R', 1, 0, 'a', 7, 0, 0, 0, 9, 18, 0, 2, 0, 0xaa, 0xbb})
	var f bytes.Buffer
	f.Write([]byte{5, 1, byte(e.Len()), 0, 0, 0})
	f.Write(e.Bytes())
	kt, err := ParseKeytab(f.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	g := kt.Entries[0]
	if g.Principal.String() != "a@R" || g.KVNO != 9 || g.Key.EType != 18 || !bytes.Equal(g.Key.Value, []byte{0xaa, 0xbb}) {
		t.Fatalf("%+v", g)
	}
	// v2 with the 32-bit kvno that overrides the 8-bit one
	if kt, err := ParseKeytab(goodKeytab()); err != nil || kt.Entries[1].KVNO != 300 || kt.Entries[0].KVNO != 2 {
		t.Fatalf("%v %+v", err, kt)
	}
}

func TestLoadersBoundTheFile(t *testing.T) {
	dir := t.TempDir()
	for _, load := range []func(string) error{
		func(p string) error { _, err := LoadCCache(p); return err },
		func(p string) error { _, err := LoadKeytab(p); return err },
	} {
		if err := load(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("missing file: %v", err)
		}
		if err := load(dir); err == nil || errors.Is(err, ErrMalformed) { // a read error, not a parse error
			t.Errorf("directory: %v", err)
		}
		big := filepath.Join(dir, "big")
		if err := os.WriteFile(big, make([]byte, MaxFileSize+100), 0o600); err != nil {
			t.Fatal(err)
		}
		refusal(t, "big file", load(big), "larger than")
	}
	p := filepath.Join(dir, "cc")
	if err := os.WriteFile(p, goodCCache(4), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCCache("FILE:" + p); err != nil {
		t.Fatal(err)
	}
	k := filepath.Join(dir, "kt")
	if err := os.WriteFile(k, goodKeytab(), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeytab("FILE:" + k); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeytab("WRFILE:" + k); err != nil {
		t.Fatal(err)
	}
}
