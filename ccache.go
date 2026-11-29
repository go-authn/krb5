package krb5

import (
	"fmt"
	"strings"
	"time"
)

// PrincipalName is a Kerberos principal name (RFC 4120 §6.2).
type PrincipalName struct {
	Realm    string
	NameType int32
	Name     []string
}

// String renders name/components@REALM, escaping nothing: it is for logs.
func (p PrincipalName) String() string { return strings.Join(p.Name, "/") + "@" + p.Realm }

// Key is an encryption key: an enctype number and its bytes.
type Key struct {
	EType int32
	Value []byte
}

// Credential is one entry of a credential cache.
type Credential struct {
	Client, Server PrincipalName
	Key            Key
	AuthTime       time.Time
	StartTime      time.Time
	EndTime        time.Time
	RenewTill      time.Time
	IsSKey         bool
	// TicketFlags is the 32-bit flag word, bit 0 (reserved) being the MSB.
	TicketFlags uint32
	// Ticket is the DER Ticket; SecondTicket is empty unless ENC-TKT-IN-SKEY.
	Ticket, SecondTicket []byte
	// Addresses and AuthData are kept opaque: addr type and bytes.
	Addresses []HostAddress
	AuthData  []AuthDatum
}

// HostAddress is a ccache address entry.
type HostAddress struct {
	Type uint16
	Data []byte
}

// AuthDatum is a ccache authorization-data entry.
type AuthDatum struct {
	Type uint16
	Data []byte
}

// IsConfig reports whether the entry is a ccache configuration entry
// (server realm X-CACHECONF:), which carries no ticket.
func (c *Credential) IsConfig() bool { return c.Server.Realm == "X-CACHECONF:" }

// CCache is a parsed MIT credential cache (FILE format, versions 3 and 4).
type CCache struct {
	Version byte
	// KDCOffset is the KDC time offset recorded in a v4 header.
	KDCOffset   time.Duration
	Default     PrincipalName
	Credentials []Credential
}

// ParseCCache parses a version 3 or 4 MIT credential cache. It never panics
// and never allocates more than the input is long: every length is checked
// against the bytes that remain, and entry/component counts are bounded.
// Versions 1 and 2 (native byte order, obsolete since 1.x) are refused.
func ParseCCache(b []byte) (*CCache, error) {
	if len(b) > MaxFileSize {
		return nil, malformed("ccache larger than %d bytes", MaxFileSize)
	}
	c := &cursor{b: b, big: true}
	magic := c.u8("magic")
	v := c.u8("version")
	if c.err != nil {
		return nil, c.err
	}
	if magic != 5 {
		return nil, malformed("ccache magic %#x, want 0x05", magic)
	}
	if v != 3 && v != 4 {
		return nil, malformed("unsupported ccache version %d (3 and 4 are read)", v)
	}
	cc := &CCache{Version: v}
	if v == 4 {
		hl := int(c.u16("header length"))
		h := &cursor{b: c.take(hl, "header"), big: true}
		for h.err == nil && len(h.b) > 0 {
			tag := h.u16("header tag")
			ln := int(h.u16("header tag length"))
			val := &cursor{b: h.take(ln, "header value"), big: true}
			if tag == 1 && ln == 8 {
				sec := int32(val.u32("offset"))
				usec := int32(val.u32("offset"))
				cc.KDCOffset = time.Duration(sec)*time.Second + time.Duration(usec)*time.Microsecond
			}
		}
		if h.err != nil {
			return nil, h.err
		}
	}
	cc.Default = readPrincipal(c, true)
	for c.err == nil && len(c.b) > 0 {
		if len(cc.Credentials) >= maxEntries {
			return nil, malformed("more than %d credentials", maxEntries)
		}
		// A credential that failed to parse is appended too; the sticky
		// error below discards the whole cache.
		cc.Credentials = append(cc.Credentials, readCredential(c, v))
	}
	if c.err != nil {
		return nil, c.err
	}
	return cc, nil
}

func readPrincipal(c *cursor, nameType bool) PrincipalName {
	var p PrincipalName
	if nameType {
		p.NameType = int32(c.u32("name type"))
	}
	n := c.u32("component count")
	if c.err == nil && n > maxComponents {
		c.err = malformed("principal with %d components", n)
	}
	p.Realm = string(c.data32("realm"))
	for i := uint32(0); i < n && c.err == nil; i++ {
		p.Name = append(p.Name, string(c.data32("component")))
	}
	return p
}

func ts(u uint32) time.Time {
	if u == 0 {
		return time.Time{}
	}
	return time.Unix(int64(u), 0)
}

func readCredential(c *cursor, version byte) Credential {
	var cr Credential
	cr.Client = readPrincipal(c, true)
	cr.Server = readPrincipal(c, true)
	cr.Key.EType = int32(c.u16("enctype"))
	if version == 3 {
		c.u16("enctype (repeated in v3)")
	}
	cr.Key.Value = c.data32("key")
	cr.AuthTime = ts(c.u32("authtime"))
	cr.StartTime = ts(c.u32("starttime"))
	cr.EndTime = ts(c.u32("endtime"))
	cr.RenewTill = ts(c.u32("renew_till"))
	cr.IsSKey = c.u8("is_skey") != 0
	cr.TicketFlags = c.u32("ticket flags")
	na := c.u32("address count")
	if c.err == nil && uint64(na)*6 > uint64(len(c.b)) {
		c.fail("addresses")
	}
	for i := uint32(0); i < na && c.err == nil; i++ {
		t := c.u16("addrtype")
		cr.Addresses = append(cr.Addresses, HostAddress{t, c.data32("address")})
	}
	nd := c.u32("authdata count")
	if c.err == nil && uint64(nd)*6 > uint64(len(c.b)) {
		c.fail("authdata")
	}
	for i := uint32(0); i < nd && c.err == nil; i++ {
		t := c.u16("ad type")
		cr.AuthData = append(cr.AuthData, AuthDatum{t, c.data32("authdata")})
	}
	cr.Ticket = c.data32("ticket")
	cr.SecondTicket = c.data32("second ticket")
	return cr
}

// LoadCCache reads and parses a ccache file. A "FILE:" prefix is accepted.
// The file is read through a LimitedReader so a hostile path (a FIFO, a huge
// file) cannot make us read more than MaxFileSize+1 bytes.
func LoadCCache(path string) (*CCache, error) {
	path = strings.TrimPrefix(path, "FILE:")
	b, err := readBounded(path)
	if err != nil {
		return nil, err
	}
	return ParseCCache(b)
}

// Lookup returns the newest unexpired non-config credential for server (by
// principal string, e.g. "krbtgt/EXAMPLE.COM@EXAMPLE.COM"), valid at now.
func (cc *CCache) Lookup(server string, now time.Time) (*Credential, error) {
	var best *Credential
	for i := range cc.Credentials {
		cr := &cc.Credentials[i]
		if cr.IsConfig() || cr.Server.String() != server {
			continue
		}
		if !cr.EndTime.IsZero() && !cr.EndTime.After(now) {
			continue
		}
		if best == nil || cr.EndTime.After(best.EndTime) {
			best = cr
		}
	}
	if best == nil {
		return nil, fmt.Errorf("krb5: no unexpired credential for %s in cache", server)
	}
	return best, nil
}
