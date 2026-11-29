package krb5

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/iana/patype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// Defaults of [ClientConfig].
const (
	DefaultMaxSkew          = 5 * time.Minute // RFC 4120 §3.2.3 leaves it to the realm; five minutes is MIT's
	DefaultLifetime         = 10 * time.Hour  // MIT's ticket_lifetime
	DefaultTimeout          = 10 * time.Second
	DefaultMaxS2KIterations = 1 << 20
	maxNameLen              = 1024
)

// ErrClient reports a request the client refuses to make or a reply it refuses
// to accept; the message says which check failed. A hostile or confused KDC
// produces these, never a panic and never an unbounded allocation or loop.
var ErrClient = errors.New("krb5: client refused")

func refuse(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrClient, fmt.Sprintf(format, a...))
}

// ClientConfig configures a [Client]. Only Realm and KDCs are required.
type ClientConfig struct {
	// Realm is the default realm, and the realm of every principal that names
	// none. Cross-realm referrals are not followed: a principal of another
	// realm is refused.
	Realm string
	// KDCs are "host" or "host:port" (port 88 by default), tried in order.
	KDCs []string
	// Dial replaces net.Dialer.DialContext (tests, proxies, KKDCP).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// TCPOnly skips UDP. Without it the client goes to TCP on its own for a
	// large request and on KRB_ERR_RESPONSE_TOO_BIG.
	TCPOnly bool
	// Now is the clock; time.Now by default.
	Now func() time.Time
	// MaxSkew bounds how far a ticket's times may sit from Now before the
	// reply is refused (a ticket that starts later than Now+MaxSkew, or ended
	// before Now-MaxSkew). Zero means DefaultMaxSkew.
	MaxSkew time.Duration
	// Lifetime is the ticket lifetime asked for; zero means DefaultLifetime.
	Lifetime time.Duration
	// Timeout bounds each request/reply exchange; zero means DefaultTimeout.
	// A context deadline that is sooner wins.
	Timeout time.Duration
	// AllowedETypes lists, in order of preference, the encryption types the
	// client offers and accepts for the reply key, the session key and the
	// ticket. The default is 18, 17, 20, 19 (AES-CTS-HMAC-SHA1-96 and the RFC
	// 8009 SHA-2 variants); DES, 3DES and RC4 are never in it unless the caller
	// adds them, and a type this build cannot do is refused at NewClient.
	AllowedETypes []int32
	// MaxS2KIterations bounds the PBKDF2 iteration count a KDC may demand in
	// its string-to-key parameters (RFC 3962 §4); zero means
	// DefaultMaxS2KIterations. The count arrives from the KDC unauthenticated
	// and costs the client that many HMAC rounds.
	MaxS2KIterations uint32
}

// Client talks to a KDC: AS exchange (password or keytab) and TGS exchange. It
// is safe for concurrent use.
type Client struct {
	cfg  ClientConfig
	dial kdcDialer
}

var defaultETypes = []int32{18, 17, 20, 19}

// NewClient validates cfg and returns a Client.
func NewClient(cfg ClientConfig) (*Client, error) {
	if cfg.Realm == "" || len(cfg.Realm) > maxNameLen || strings.ContainsAny(cfg.Realm, "@/\x00") {
		return nil, refuse("invalid realm %q", printable(cfg.Realm))
	}
	if len(cfg.KDCs) == 0 {
		return nil, refuse("no KDC configured")
	}
	kdcs := make([]string, len(cfg.KDCs))
	for i, k := range cfg.KDCs {
		if k == "" {
			return nil, refuse("empty KDC address")
		}
		if _, _, err := net.SplitHostPort(k); err != nil {
			k = net.JoinHostPort(strings.Trim(k, "[]"), "88")
		}
		kdcs[i] = k
	}
	cfg.KDCs = kdcs
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.MaxSkew == 0 {
		cfg.MaxSkew = DefaultMaxSkew
	}
	if cfg.Lifetime == 0 {
		cfg.Lifetime = DefaultLifetime
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.MaxSkew < 0 || cfg.Lifetime < 0 || cfg.Timeout < 0 {
		return nil, refuse("negative duration")
	}
	if cfg.MaxS2KIterations == 0 {
		cfg.MaxS2KIterations = DefaultMaxS2KIterations
	}
	if len(cfg.AllowedETypes) == 0 {
		cfg.AllowedETypes = slices.Clone(defaultETypes)
	} else {
		cfg.AllowedETypes = slices.Clone(cfg.AllowedETypes)
	}
	for _, e := range cfg.AllowedETypes {
		if _, err := crypto.GetEtype(e); err != nil {
			return nil, refuse("encryption type %d is not supported by this build", e)
		}
	}
	dial := kdcDialer(cfg.Dial)
	if dial == nil {
		d := &net.Dialer{}
		dial = d.DialContext
	}
	return &Client{cfg: cfg, dial: dial}, nil
}

func (c *Client) now() time.Time { return c.cfg.Now().UTC() }

func (c *Client) allowed(etype int32) bool { return slices.Contains(c.cfg.AllowedETypes, etype) }

// parsePrincipal reads "a/b@REALM" ("a/b" takes def as its realm).
func parsePrincipal(s, def string) (PrincipalName, error) {
	var p PrincipalName
	name, realm := s, def
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		name, realm = s[:i], s[i+1:]
	}
	if name == "" || realm == "" || len(s) > 4*maxNameLen || strings.ContainsRune(s, 0) {
		return p, refuse("invalid principal %q", printable(s))
	}
	parts := strings.Split(name, "/")
	if len(parts) > maxComponents {
		return p, refuse("principal with %d components", len(parts))
	}
	for _, c := range parts {
		if c == "" || len(c) > maxNameLen {
			return p, refuse("invalid principal %q", printable(s))
		}
	}
	p.Realm, p.Name, p.NameType = realm, parts, nametype.KRB_NT_PRINCIPAL
	if len(parts) == 2 && parts[0] == "krbtgt" {
		p.NameType = nametype.KRB_NT_SRV_INST
	}
	return p, nil
}

func (p PrincipalName) wire() types.PrincipalName {
	return types.PrincipalName{NameType: p.NameType, NameString: p.Name}
}

func sameName(a PrincipalName, b types.PrincipalName) bool { return slices.Equal(a.Name, b.NameString) }

// nonce draws a 31-bit nonce. crypto/rand.Read never returns an error since Go
// 1.24 (it ends the program if the system source fails), so there is none to
// propagate.
func nonce() int {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return int(binary.BigEndian.Uint32(b[:]) &^ (1 << 31))
}

// failAt is a test seam: when it names a step, guard fails that step. It is
// empty in production. It exists because the steps it names (encoding a
// well-formed message, sealing under a validated key) cannot fail on any input
// a caller can supply, yet their errors must still be returned, not dropped.
var failAt string

// guard runs one step that cannot fail on valid input and wraps its error.
func guard[T any](what string, f func() (T, error)) (T, error) {
	if failAt == what {
		var zero T
		return zero, fmt.Errorf("krb5: %s: injected failure", what)
	}
	v, err := f()
	if err != nil {
		var zero T
		return zero, fmt.Errorf("krb5: %s: %w", what, err)
	}
	return v, nil
}

// ask sends one request and returns the reply, bounded by the configured timeout.
func (c *Client) ask(ctx context.Context, req []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	return exchange(ctx, c.dial, c.cfg.KDCs, req, c.cfg.TCPOnly)
}

// credential source for the AS exchange
type asSecret struct {
	password string
	keytab   *KeytabFile
}

// TGTWithPassword runs the AS exchange for principal with a password (RFC 4120
// §3.1; keys by RFC 3962 / RFC 8009 string-to-key) and returns the TGT.
func (c *Client) TGTWithPassword(ctx context.Context, principal, password string) (*Credential, error) {
	if password == "" {
		return nil, refuse("empty password")
	}
	return c.as(ctx, principal, asSecret{password: password})
}

// TGTWithKeytab runs the AS exchange with a key from kt.
func (c *Client) TGTWithKeytab(ctx context.Context, principal string, kt *KeytabFile) (*Credential, error) {
	if kt == nil {
		return nil, refuse("no keytab")
	}
	return c.as(ctx, principal, asSecret{keytab: kt})
}

// hints is what the KDC said about the key the client must use.
type hints struct {
	etype  int32 // 0 when the KDC named none
	salt   string
	hasSal bool
	s2k    []byte
}

func (c *Client) as(ctx context.Context, principal string, sec asSecret) (*Credential, error) {
	cname, err := parsePrincipal(principal, c.cfg.Realm)
	if err != nil {
		return nil, err
	}
	if cname.Realm != c.cfg.Realm {
		return nil, refuse("principal %s is not in realm %s", cname, c.cfg.Realm)
	}
	sname := PrincipalName{Realm: cname.Realm, NameType: nametype.KRB_NT_SRV_INST, Name: []string{"krbtgt", cname.Realm}}

	var pa types.PADataSequence
	var key types.EncryptionKey
	for attempt := 0; attempt < 2; attempt++ {
		n := nonce()
		req, err := c.asReq(cname, sname, n, pa)
		if err != nil {
			return nil, err
		}
		reply, err := c.ask(ctx, req)
		if err != nil {
			return nil, err
		}
		switch reply[0] {
		case tagKRBError:
			ke, edata, err := decodeKRBError(reply)
			if err != nil {
				return nil, err
			}
			if ke.Code != CodePreauthRequired || attempt > 0 {
				return nil, ke
			}
			// RFC 4120 §5.2.7: the e-data is METHOD-DATA naming what the KDC wants
			// and how to key it. A second PREAUTH_REQUIRED is an answer, not a loop.
			mp, err := decodeMethodData(edata)
			if err != nil {
				return nil, err
			}
			h, err := c.readHints(mp)
			if err != nil {
				return nil, err
			}
			key, err = c.replyKey(cname, sec, h, 0)
			if err != nil {
				return nil, err
			}
			pa, err = c.encTimestamp(key)
			if err != nil {
				return nil, err
			}
			continue
		case tagASRep:
			rep, err := decodeASRep(reply)
			if err != nil {
				return nil, err
			}
			if key.KeyType == 0 {
				// The KDC wanted no pre-authentication: key from the reply's own hints.
				h, err := c.readHints(rep.PAData)
				if err != nil {
					return nil, err
				}
				key, err = c.replyKey(cname, sec, h, rep.EncPart.EType)
				if err != nil {
					return nil, err
				}
			}
			return c.finish(&rep.KDCRepFields, msgtype.KRB_AS_REP, key, keyusage.AS_REP_ENCPART, cname, sname, n)
		default:
			return nil, malformed("unexpected KDC reply, first byte %#x", reply[0])
		}
	}
	return nil, refuse("pre-authentication did not converge")
}

func (c *Client) asReq(cname, sname PrincipalName, n int, pa types.PADataSequence) ([]byte, error) {
	r := messages.ASReq{KDCReqFields: messages.KDCReqFields{
		PVNO:    iana.PVNO,
		MsgType: msgtype.KRB_AS_REQ,
		PAData:  pa,
		ReqBody: messages.KDCReqBody{
			KDCOptions: types.NewKrbFlags(),
			CName:      cname.wire(),
			Realm:      cname.Realm,
			SName:      sname.wire(),
			Till:       c.now().Add(c.cfg.Lifetime),
			Nonce:      n,
			EType:      slices.Clone(c.cfg.AllowedETypes),
		},
	}}
	return guard("encoding AS-REQ", r.Marshal)
}

// readHints reads the key hints of a PA-DATA list: PA-ETYPE-INFO2 first (RFC
// 4120 §5.2.7.5), then PA-ETYPE-INFO and PA-PW-SALT. It takes the first entry
// whose encryption type is allowed, and never indexes an empty list.
func (c *Client) readHints(pas types.PADataSequence) (hints, error) {
	var h hints
	for _, pa := range pas {
		if pa.PADataType != patype.PA_ETYPE_INFO2 || h.etype != 0 {
			continue
		}
		var list types.ETypeInfo2
		if err := safe("ETYPE-INFO2", func() error { return list.Unmarshal(pa.PADataValue) }); err != nil {
			return h, fmt.Errorf("%w: ETYPE-INFO2: %v", ErrMalformed, err)
		}
		if len(list) > maxPAData {
			return h, malformed("ETYPE-INFO2 with %d entries", len(list))
		}
		for _, e := range list {
			if !c.allowed(e.EType) {
				continue
			}
			if len(e.Salt) > maxSalt {
				return h, malformed("salt of %d bytes", len(e.Salt))
			}
			h = hints{etype: e.EType, salt: e.Salt, hasSal: e.Salt != "", s2k: e.S2KParams}
			break
		}
	}
	if h.etype != 0 {
		return h, nil
	}
	for _, pa := range pas {
		switch pa.PADataType {
		case patype.PA_ETYPE_INFO:
			if h.etype != 0 {
				continue
			}
			var list types.ETypeInfo
			if err := safe("ETYPE-INFO", func() error { return list.Unmarshal(pa.PADataValue) }); err != nil {
				return h, fmt.Errorf("%w: ETYPE-INFO: %v", ErrMalformed, err)
			}
			if len(list) > maxPAData {
				return h, malformed("ETYPE-INFO with %d entries", len(list))
			}
			for _, e := range list {
				if !c.allowed(e.EType) {
					continue
				}
				if len(e.Salt) > maxSalt {
					return h, malformed("salt of %d bytes", len(e.Salt))
				}
				h = hints{etype: e.EType, salt: string(e.Salt), hasSal: len(e.Salt) > 0}
				break
			}
		case patype.PA_PW_SALT:
			if !h.hasSal {
				if len(pa.PADataValue) > maxSalt {
					return h, malformed("salt of %d bytes", len(pa.PADataValue))
				}
				h.salt, h.hasSal = string(pa.PADataValue), len(pa.PADataValue) > 0
			}
		}
	}
	return h, nil
}

// replyKey derives the key the reply is sealed under. etype is the encryption
// type of the reply when the KDC gave no hint (0 when none is known yet, which
// means "the client's first allowed type").
func (c *Client) replyKey(cname PrincipalName, sec asSecret, h hints, etype int32) (types.EncryptionKey, error) {
	et := h.etype
	if et == 0 {
		et = etype
	}
	if sec.keytab != nil {
		if et == 0 {
			for _, e := range c.cfg.AllowedETypes {
				if sec.keytab.Lookup(cname.String(), e) != nil {
					et = e
					break
				}
			}
		}
		if !c.allowed(et) {
			return types.EncryptionKey{}, refuse("no key of an allowed encryption type for %s in the keytab", cname)
		}
		ent := sec.keytab.Lookup(cname.String(), et)
		if ent == nil {
			return types.EncryptionKey{}, refuse("keytab holds no type %d key for %s", et, cname)
		}
		return types.EncryptionKey{KeyType: et, KeyValue: slices.Clone(ent.Key.Value)}, nil
	}
	if et == 0 {
		et = c.cfg.AllowedETypes[0]
	}
	if !c.allowed(et) {
		return types.EncryptionKey{}, refuse("KDC chose encryption type %d, which is not allowed", et)
	}
	e, err := crypto.GetEtype(et)
	if err != nil {
		return types.EncryptionKey{}, refuse("encryption type %d: %v", et, err)
	}
	salt := h.salt
	if !h.hasSal {
		salt = cname.Realm + strings.Join(cname.Name, "")
	}
	params := e.GetDefaultStringToKeyParams()
	if len(h.s2k) != 0 {
		if len(h.s2k) != 4 {
			return types.EncryptionKey{}, malformed("string-to-key parameters of %d bytes", len(h.s2k))
		}
		if it := binary.BigEndian.Uint32(h.s2k); it > c.cfg.MaxS2KIterations || it == 0 {
			return types.EncryptionKey{}, refuse("KDC asks for %d PBKDF2 iterations (limit %d)", it, c.cfg.MaxS2KIterations)
		}
		params = hex.EncodeToString(h.s2k)
	}
	kb, err := guard("string-to-key", func() (kb []byte, err error) {
		err = safe("string-to-key", func() (err error) { kb, err = e.StringToKey(sec.password, salt, params); return })
		return
	})
	if err != nil {
		return types.EncryptionKey{}, fmt.Errorf("%w: %v", ErrClient, err)
	}
	return types.EncryptionKey{KeyType: et, KeyValue: kb}, nil
}

// encTimestamp builds PA-ENC-TIMESTAMP (RFC 4120 §5.2.7.2, key usage 1).
func (c *Client) encTimestamp(key types.EncryptionKey) (types.PADataSequence, error) {
	t := c.now()
	plain, err := guard("encoding PA-ENC-TS", func() ([]byte, error) {
		return asn1.Marshal(types.PAEncTSEnc{PATimestamp: t, PAUSec: t.Nanosecond() / 1000})
	})
	if err != nil {
		return nil, err
	}
	ed, err := guard("sealing PA-ENC-TS", func() (types.EncryptedData, error) {
		return crypto.GetEncryptedData(plain, key, keyusage.AS_REQ_PA_ENC_TIMESTAMP, 0)
	})
	if err != nil {
		return nil, err
	}
	b, err := guard("encoding the encrypted PA-ENC-TS", ed.Marshal)
	if err != nil {
		return nil, err
	}
	return types.PADataSequence{{PADataType: patype.PA_ENC_TIMESTAMP, PADataValue: b}}, nil
}

// keySize is the key length of each encryption type this client accepts.
func keySize(etype int32) int {
	switch etype {
	case 17, 19:
		return 16
	case 18, 20:
		return 32
	}
	e, err := crypto.GetEtype(etype)
	if err != nil {
		return -1
	}
	return e.GetKeyByteSize()
}

// finish decrypts and checks a KDC reply and builds the credential. Every
// check here is a refusal, not a warning: the reply came from the network.
func (c *Client) finish(rep *messages.KDCRepFields, msg int, key types.EncryptionKey, usage uint32, cname, sname PrincipalName, n int) (*Credential, error) {
	if rep.PVNO != iana.PVNO || rep.MsgType != msg {
		return nil, malformed("reply is pvno %d type %d", rep.PVNO, rep.MsgType)
	}
	if rep.EncPart.EType != key.KeyType {
		return nil, refuse("reply is sealed with type %d, the key is type %d", rep.EncPart.EType, key.KeyType)
	}
	if !c.allowed(rep.EncPart.EType) {
		return nil, refuse("reply is sealed with type %d, which is not allowed", rep.EncPart.EType)
	}
	if err := checkCipher("KDC reply", rep.EncPart); err != nil {
		return nil, err
	}
	var plain []byte
	if err := safe("KDC reply decrypt", func() (err error) {
		plain, err = crypto.DecryptEncPart(rep.EncPart, key, usage)
		return
	}); err != nil {
		// A wrong password lands here: integrity failure is not a decode problem.
		return nil, fmt.Errorf("%w: cannot decrypt the KDC reply (wrong key?): %v", ErrRejected, err)
	}
	var ep messages.EncKDCRepPart
	if err := safe("EncKDCRepPart", func() error { return ep.Unmarshal(plain) }); err != nil {
		return nil, fmt.Errorf("%w: EncKDCRepPart: %v", ErrMalformed, err)
	}
	if ep.Nonce != n {
		return nil, refuse("reply nonce %d, asked %d (a replayed or forged reply)", ep.Nonce, n)
	}
	if rep.CRealm != cname.Realm || !sameName(cname, rep.CName) {
		return nil, refuse("reply is for %s@%s, asked for %s", strings.Join(rep.CName.NameString, "/"), printable(rep.CRealm), cname)
	}
	if ep.SRealm != sname.Realm || !sameName(sname, ep.SName) {
		return nil, refuse("reply is for service %s@%s, asked for %s", strings.Join(ep.SName.NameString, "/"), printable(ep.SRealm), sname)
	}
	if rep.Ticket.Realm != ep.SRealm || !slices.Equal(rep.Ticket.SName.NameString, ep.SName.NameString) {
		return nil, refuse("ticket is addressed to %s, not to %s", strings.Join(rep.Ticket.SName.NameString, "/"), sname)
	}
	if !c.allowed(ep.Key.KeyType) || len(ep.Key.KeyValue) != keySize(ep.Key.KeyType) {
		return nil, refuse("session key of type %d, %d bytes: not allowed or the wrong size", ep.Key.KeyType, len(ep.Key.KeyValue))
	}
	if !c.allowed(rep.Ticket.EncPart.EType) {
		return nil, refuse("ticket is sealed with type %d, which is not allowed", rep.Ticket.EncPart.EType)
	}
	now, skew := c.now(), c.cfg.MaxSkew
	start := ep.StartTime
	if start.IsZero() {
		start = ep.AuthTime
	}
	if ep.EndTime.IsZero() || !ep.EndTime.After(start) {
		return nil, refuse("ticket ends %s, before it starts %s", ep.EndTime, start)
	}
	if start.After(now.Add(skew)) {
		return nil, refuse("ticket starts at %s, more than %s ahead of the clock %s", start, skew, now)
	}
	if !ep.EndTime.After(now.Add(-skew)) {
		return nil, refuse("ticket ended at %s, before the clock %s", ep.EndTime, now)
	}
	tb, err := guard("encoding the ticket", rep.Ticket.Marshal)
	if err != nil {
		return nil, err
	}
	cr := &Credential{
		Client:      PrincipalName{Realm: rep.CRealm, NameType: rep.CName.NameType, Name: slices.Clone(rep.CName.NameString)},
		Server:      PrincipalName{Realm: ep.SRealm, NameType: ep.SName.NameType, Name: slices.Clone(ep.SName.NameString)},
		Key:         Key{EType: ep.Key.KeyType, Value: slices.Clone(ep.Key.KeyValue)},
		AuthTime:    ep.AuthTime,
		StartTime:   start,
		EndTime:     ep.EndTime,
		RenewTill:   ep.RenewTill,
		TicketFlags: flagWord(ep.Flags),
		Ticket:      tb,
	}
	return cr, nil
}

func flagWord(f asn1.BitString) uint32 {
	var b [4]byte
	copy(b[:], f.Bytes)
	return binary.BigEndian.Uint32(b[:])
}

// ServiceTicket runs the TGS exchange (RFC 4120 §3.3) with a TGT and returns a
// ticket for service ("nfs/host.example.org" or "…@REALM"). The service must be
// in the TGT's realm.
func (c *Client) ServiceTicket(ctx context.Context, tgt *Credential, service string) (*Credential, error) {
	if tgt == nil || len(tgt.Ticket) == 0 {
		return nil, refuse("no TGT")
	}
	sname, err := parsePrincipal(service, tgt.Server.Realm)
	if err != nil {
		return nil, err
	}
	if sname.Realm != tgt.Server.Realm {
		return nil, refuse("service %s is in another realm than the TGT's %s (cross-realm is not followed)", sname, tgt.Server.Realm)
	}
	if !c.allowed(tgt.Key.EType) || len(tgt.Key.Value) != keySize(tgt.Key.EType) {
		return nil, refuse("TGT session key of type %d is not allowed or the wrong size", tgt.Key.EType)
	}
	now := c.now()
	if !tgt.EndTime.IsZero() && !tgt.EndTime.After(now.Add(-c.cfg.MaxSkew)) {
		return nil, refuse("the TGT ended at %s", tgt.EndTime)
	}
	var tkt messages.Ticket
	if len(tgt.Ticket) > MaxKDCMessage {
		return nil, malformed("TGT larger than %d bytes", MaxKDCMessage)
	}
	if err := safe("TGT", func() error { return tkt.Unmarshal(tgt.Ticket) }); err != nil {
		return nil, fmt.Errorf("%w: TGT: %v", ErrMalformed, err)
	}
	n := nonce()
	sk := types.EncryptionKey{KeyType: tgt.Key.EType, KeyValue: tgt.Key.Value}
	req, err := c.tgsReq(tgt, tkt, sk, sname, n)
	if err != nil {
		return nil, err
	}
	reply, err := c.ask(ctx, req)
	if err != nil {
		return nil, err
	}
	switch reply[0] {
	case tagKRBError:
		ke, _, err := decodeKRBError(reply)
		if err != nil {
			return nil, err
		}
		return nil, ke
	case tagTGSRep:
		rep, err := decodeTGSRep(reply)
		if err != nil {
			return nil, err
		}
		return c.finish(&rep.KDCRepFields, msgtype.KRB_TGS_REP, sk, keyusage.TGS_REP_ENCPART_SESSION_KEY, tgt.Client, sname, n)
	}
	return nil, malformed("unexpected KDC reply, first byte %#x", reply[0])
}

func (c *Client) tgsReq(tgt *Credential, tkt messages.Ticket, sk types.EncryptionKey, sname PrincipalName, n int) ([]byte, error) {
	body := messages.KDCReqBody{
		KDCOptions: types.NewKrbFlags(),
		CName:      tgt.Client.wire(),
		Realm:      sname.Realm,
		SName:      sname.wire(),
		Till:       c.now().Add(c.cfg.Lifetime),
		Nonce:      n,
		EType:      slices.Clone(c.cfg.AllowedETypes),
	}
	bb, err := guard("encoding TGS-REQ body", body.Marshal)
	if err != nil {
		return nil, err
	}
	et, err := crypto.GetEtype(sk.KeyType)
	if err != nil {
		return nil, refuse("TGT key type %d: %v", sk.KeyType, err)
	}
	ck, err := guard("checksumming TGS-REQ body", func() ([]byte, error) {
		return et.GetChecksumHash(sk.KeyValue, bb, keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR_CHKSUM)
	})
	if err != nil {
		return nil, err
	}
	t := c.now()
	auth := types.Authenticator{
		AVNO:   iana.PVNO,
		CRealm: tgt.Client.Realm,
		CName:  tgt.Client.wire(),
		Cksum:  types.Checksum{CksumType: et.GetHashID(), Checksum: ck},
		Cusec:  t.Nanosecond() / 1000,
		CTime:  t,
	}
	ap, err := guard("building the TGS-REQ authenticator", func() (messages.APReq, error) {
		return messages.NewAPReq(tkt, sk, auth)
	})
	if err != nil {
		return nil, err
	}
	ab, err := guard("encoding the AP-REQ", ap.Marshal)
	if err != nil {
		return nil, err
	}
	r := messages.TGSReq{KDCReqFields: messages.KDCReqFields{
		PVNO:    iana.PVNO,
		MsgType: msgtype.KRB_TGS_REQ,
		PAData:  types.PADataSequence{{PADataType: patype.PA_TGS_REQ, PADataValue: ab}},
		ReqBody: body,
	}}
	return guard("encoding TGS-REQ", r.Marshal)
}
