package krb5

import (
	"strings"
	"time"
)

// KeytabEntry is one key of a keytab.
type KeytabEntry struct {
	Principal PrincipalName
	Time      time.Time
	KVNO      uint32
	Key       Key
}

// KeytabFile is a parsed MIT keytab (file format versions 0x0501 and 0x0502).
// It is distinct from the gokrb5 keytab the acceptor takes: this reader is
// size-bounded and returns errors on hostile input rather than panicking.
type KeytabFile struct {
	Version byte
	Entries []KeytabEntry
}

// ParseKeytab parses an MIT keytab. Holes (negative record lengths) are
// skipped; a zero length ends the file. Version 0x0501 is read little-endian
// (its "native order"; every machine that wrote one was little-endian x86).
func ParseKeytab(b []byte) (*KeytabFile, error) {
	if len(b) > MaxFileSize {
		return nil, malformed("keytab larger than %d bytes", MaxFileSize)
	}
	c := &cursor{b: b}
	magic := c.u8("magic")
	v := c.u8("version")
	if c.err != nil {
		return nil, c.err
	}
	if magic != 5 {
		return nil, malformed("keytab magic %#x, want 0x05", magic)
	}
	if v != 1 && v != 2 {
		return nil, malformed("unsupported keytab version %d", v)
	}
	c.big = v == 2
	kt := &KeytabFile{Version: v}
	for c.err == nil && len(c.b) >= 4 {
		n := int32(c.u32("record length"))
		if n == 0 {
			break
		}
		if n < 0 {
			if n == -2147483648 || uint64(-int64(n)) > uint64(len(c.b)) {
				return nil, malformed("hole longer than the file")
			}
			c.take(int(-int64(n)), "hole")
			continue
		}
		if len(kt.Entries) >= maxEntries {
			return nil, malformed("more than %d entries", maxEntries)
		}
		rec := c.take(int(n), "record")
		if c.err != nil {
			break
		}
		e, err := parseKeytabEntry(rec, v)
		if err != nil {
			return nil, err
		}
		kt.Entries = append(kt.Entries, e)
	}
	if c.err != nil {
		return nil, c.err
	}
	return kt, nil
}

func parseKeytabEntry(rec []byte, v byte) (KeytabEntry, error) {
	c := &cursor{b: rec, big: v == 2}
	var e KeytabEntry
	n := int(c.u16("component count"))
	if v == 1 && n > 0 {
		n-- // v1 counts the realm
	}
	if n > maxComponents {
		return e, malformed("principal with %d components", n)
	}
	e.Principal.Realm = string(c.data16("realm"))
	for i := 0; i < n && c.err == nil; i++ {
		e.Principal.Name = append(e.Principal.Name, string(c.data16("component")))
	}
	if v == 2 {
		e.Principal.NameType = int32(c.u32("name type"))
	}
	e.Time = ts(c.u32("timestamp"))
	e.KVNO = uint32(c.u8("kvno"))
	e.Key.EType = int32(c.u16("enctype"))
	e.Key.Value = c.data16("key")
	if c.err == nil && len(c.b) >= 4 {
		if k := c.u32("kvno32"); k != 0 {
			e.KVNO = k
		}
	}
	return e, c.err
}

// LoadKeytab reads and parses a keytab file ("FILE:" and "WRFILE:" prefixes
// are accepted), reading at most MaxFileSize+1 bytes.
func LoadKeytab(path string) (*KeytabFile, error) {
	path = strings.TrimPrefix(strings.TrimPrefix(path, "FILE:"), "WRFILE:")
	b, err := readBounded(path)
	if err != nil {
		return nil, err
	}
	return ParseKeytab(b)
}

// Lookup returns the highest-KVNO entry for principal "a/b@REALM" and enctype
// (0 = any), or nil.
func (k *KeytabFile) Lookup(principal string, etype int32) *KeytabEntry {
	var best *KeytabEntry
	for i := range k.Entries {
		e := &k.Entries[i]
		if e.Principal.String() != principal || (etype != 0 && e.Key.EType != etype) {
			continue
		}
		if best == nil || e.KVNO > best.KVNO {
			best = e
		}
	}
	return best
}
