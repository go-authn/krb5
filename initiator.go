package krb5

import (
	"crypto/rand"
	stdasn1 "encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/crypto/etype"
	"github.com/jcmturner/gokrb5/v8/iana"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// The initiator half of the GSS-API krb5 mechanism: [Client.Initiate] builds the
// AP-REQ token (RFC 4121 §4.1), [Initiator.Finish] reads the AP-REP that proves
// the acceptor holds the service key (RFC 4120 §5.5.2) and returns a [Context]
// whose Wrap, Unwrap, Seal, Unseal, MIC and VerifyMIC are those of the
// initiator side (RFC 4121 §2 key usages 24/25 out, 22/23 in).

// RFC 4121 §4.1.1: the authenticator of a GSS-API AP-REQ carries a checksum of
// type 0x8003 over (Lgth, Bnd, Flags).
const (
	gssChecksumType = 0x8003
	gssFlagMutual   = 2  // GSS_C_MUTUAL_FLAG
	gssFlagConf     = 16 // GSS_C_CONF_FLAG
	gssFlagInteg    = 32 // GSS_C_INTEG_FLAG
)

// ErrMutualAuth reports an AP-REP that does not prove the acceptor holds the
// service key.
var ErrMutualAuth = errors.New("krb5: mutual authentication failed")

// tokIDKRBError is the token id of a KRB-ERROR sent in place of an AP-REP
// (RFC 4121 §4.1).
var tokIDKRBError = [2]byte{0x03, 0x00}

// stampMaxLead bounds how far uniqueStamp may lead the clock, far under any
// clock-skew allowance.
const stampMaxLead = time.Second

var (
	stampMu   sync.Mutex
	stampLast time.Time
)

// uniqueStamp returns now at microsecond precision, moved forward by whole
// microseconds when needed so that no two authenticators built by this process
// carry the same (ctime, cusec). The AP-REP proves itself by repeating that
// pair (RFC 4120 §5.5.2), so a pair shared by two contexts would let the reply
// to one be accepted by the other.
//
// Uniqueness only matters among contexts still waiting for their AP-REP, which
// are built within moments of each other, so the stamp may lead now by at most
// stampMaxLead. Past that (a clock that was ahead and has been corrected, or
// a burst far beyond one per microsecond) it falls back to now: a stamp far in
// the future would be refused by every acceptor with KRB_AP_ERR_SKEW. The
// guarantee is per process: two processes can still draw the same pair.
func uniqueStamp(now time.Time) time.Time {
	stampMu.Lock()
	defer stampMu.Unlock()
	t := now.Truncate(time.Microsecond)
	if !t.After(stampLast) {
		if next := stampLast.Add(time.Microsecond); next.Sub(t) <= stampMaxLead {
			t = next
		}
	}
	stampLast = t
	return t
}

// Initiator is one context being opened: the AP-REQ has been built, the
// acceptor's AP-REP has not been read yet. It is NOT safe for concurrent use,
// and it opens at most one context.
type Initiator struct {
	token      []byte
	client     PrincipalName
	expires    time.Time
	sessionKey types.EncryptionKey
	subkey     types.EncryptionKey
	ctime      time.Time
	cusec      int
	cl         *Client
	done       bool
}

// Token is the GSS-API InitialContextToken to send to the acceptor. The slice
// is the Initiator's own: do not modify it.
func (i *Initiator) Token() []byte { return i.token }

// Initiate builds the AP-REQ for a service ticket obtained with
// [Client.ServiceTicket] (or read from a ccache), asking for mutual
// authentication, integrity and confidentiality, with a fresh subkey.
//
// The context key is the subkey, unless the acceptor answers with one of its own
// (RFC 4121 §4.2.2); either way it is a type from the client's allow-list, so a
// peer cannot steer the context onto a weaker cipher than the one the
// credential itself uses.
func (c *Client) Initiate(svc *Credential) (in *Initiator, err error) {
	// The ticket and the messages built from it are decoded by gokrb5, which
	// panics on some malformed input; a panic is a refusal, not a crash.
	defer func() {
		if r := recover(); r != nil {
			in, err = nil, malformed("service ticket: decoder panic: %v", r)
		}
	}()
	if svc == nil || len(svc.Ticket) == 0 {
		return nil, refuse("no service ticket")
	}
	if !c.allowed(svc.Key.EType) || len(svc.Key.Value) != keySize(svc.Key.EType) {
		return nil, refuse("session key of type %d is not allowed or the wrong size", svc.Key.EType)
	}
	now := c.now()
	stamp := uniqueStamp(now)
	if !svc.EndTime.IsZero() && !svc.EndTime.After(now.Add(-c.cfg.MaxSkew)) {
		return nil, refuse("the service ticket ended at %s", svc.EndTime)
	}
	if len(svc.Ticket) > MaxKDCMessage {
		return nil, malformed("service ticket larger than %d bytes", MaxKDCMessage)
	}
	var tkt messages.Ticket
	if err := safe("service ticket", func() error { return tkt.Unmarshal(svc.Ticket) }); err != nil {
		return nil, fmt.Errorf("%w: service ticket: %v", ErrMalformed, err)
	}
	sk := types.EncryptionKey{KeyType: svc.Key.EType, KeyValue: svc.Key.Value}
	et, err := guard("looking up the session key type", func() (etype.EType, error) {
		return crypto.GetEtype(sk.KeyType)
	})
	if err != nil {
		return nil, err
	}
	seed := make([]byte, et.GetKeySeedBitLength()/8)
	_, _ = rand.Read(seed)
	subkey := types.EncryptionKey{KeyType: sk.KeyType, KeyValue: et.RandomToKey(seed)}

	// The checksum field of a GSS authenticator (RFC 4121 §4.1.1): Lgth = 16,
	// an all-zero channel-bindings hash, the flags, no delegation.
	ck := make([]byte, 24)
	binary.LittleEndian.PutUint32(ck[0:], 16)
	binary.LittleEndian.PutUint32(ck[20:], gssFlagMutual|gssFlagConf|gssFlagInteg)

	auth := types.Authenticator{
		AVNO:      iana.PVNO,
		CRealm:    svc.Client.Realm,
		CName:     svc.Client.wire(),
		Cksum:     types.Checksum{CksumType: gssChecksumType, Checksum: ck},
		Cusec:     stamp.Nanosecond() / 1000,
		CTime:     stamp.Truncate(time.Second),
		SubKey:    subkey,
		SeqNumber: int64(nonce()),
	}
	ap, err := guard("building the AP-REQ", func() (messages.APReq, error) {
		return messages.NewAPReq(tkt, sk, auth)
	})
	if err != nil {
		return nil, err
	}
	types.SetFlag(&ap.APOptions, flags.APOptionMutualRequired)
	ab, err := guard("encoding the AP-REQ", func() ([]byte, error) {
		return encodeAPReq(svc.Ticket, &ap)
	})
	if err != nil {
		return nil, err
	}
	return &Initiator{
		token:      wrapToken(mechKRB5, tokIDAPReq, ab),
		client:     svc.Client,
		expires:    svc.EndTime,
		sessionKey: sk,
		subkey:     subkey,
		ctime:      auth.CTime,
		cusec:      auth.Cusec,
		cl:         c,
	}, nil
}

// marshalASN1 is asn1.Marshal, replaceable so that its failure, which no value
// of the types encodeAPReq passes can produce, is something a test can force.
var marshalASN1 = asn1.Marshal

// derTLV appends tag, the DER length of content and content to b.
func derTLV(b []byte, tag byte, content []byte) []byte {
	b = append(b, tag)
	switch n := len(content); {
	case n < 0x80:
		b = append(b, byte(n))
	case n <= 0xff:
		b = append(b, 0x81, byte(n))
	case n <= 0xffff:
		b = append(b, 0x82, byte(n>>8), byte(n))
	case n <= 0xffffff:
		b = append(b, 0x83, byte(n>>16), byte(n>>8), byte(n))
	default:
		b = append(b, 0x84, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	return append(b, content...)
}

// derComplete reports whether b is exactly one complete DER element carrying
// the Ticket tag (APPLICATION 1): a definite, minimal length and nothing after
// it. It does not look inside the element, so a ticket that decodes but is not
// canonical (see [encodeAPReq]) still passes.
func derComplete(b []byte) bool {
	var rv stdasn1.RawValue
	rest, err := stdasn1.Unmarshal(b, &rv)
	return err == nil && len(rest) == 0 && rv.Class == stdasn1.ClassApplication && rv.Tag == 1
}

// encodeAPReq is [messages.APReq.Marshal] (RFC 4120 §5.5.1) with the ticket
// taken as the DER the caller already holds instead of decoded and encoded
// again, which was most of the allocations of building an AP-REQ. A ticket
// that is not one complete DER element goes through the library's encoder.
//
// The ticket is forwarded byte for byte, as the KDC sent it (MIT's client does
// not: it decodes and re-encodes the ticket). For a canonical ticket that is what the library would write; for a
// ticket the library decodes but encodes differently (a UTF8String realm, an
// explicit kvno 0, an extra trailing element) the AP-REQ differs from
// APReq.Marshal's. Since v0.6.1 those bytes go out as received instead of
// cleaned up; gokrb5's decoder, which is what this package's acceptor uses,
// accepts all three, and no other acceptor was tried. Whoever writes the
// credential cache can therefore carry extra cleartext inside the ticket, up to
// [MaxKDCMessage], to the acceptor; the client takes no decision from it. A test
// pins the pass-through.
//
// The one-byte headers below (INTEGER, BIT STRING) hold only while the version
// and message type are below 128 and the options fit in 126 bytes, which is
// what [messages.NewAPReq] produces (5, 14, 4 bytes).
func encodeAPReq(ticket []byte, ap *messages.APReq) ([]byte, error) {
	if !derComplete(ticket) {
		return ap.Marshal()
	}
	ed, err := marshalASN1(ap.EncryptedAuthenticator)
	if err != nil {
		return nil, fmt.Errorf("krb5: encoding the authenticator: %w", err)
	}
	opts := make([]byte, 0, 7)
	opts = append(opts, 0x03, byte(len(ap.APOptions.Bytes)+1), byte((8-ap.APOptions.BitLength%8)%8))
	opts = append(opts, ap.APOptions.Bytes...)
	body := make([]byte, 0, len(ticket)+len(ed)+48)
	body = derTLV(body, 0xa0, []byte{0x02, 0x01, byte(ap.PVNO)})
	body = derTLV(body, 0xa1, []byte{0x02, 0x01, byte(ap.MsgType)})
	body = derTLV(body, 0xa2, opts)
	body = derTLV(body, 0xa3, ticket)
	body = derTLV(body, 0xa4, ed)
	seq := derTLV(make([]byte, 0, len(body)+6), 0x30, body)
	return derTLV(make([]byte, 0, len(seq)+6), 0x6e, seq), nil
}

// Finish reads the acceptor's reply token and returns the established context.
//
// The reply must be an AP-REP whose encrypted part, sealed with the ticket's
// session key, repeats the time and microseconds of OUR authenticator: only a
// holder of the service key could have read them, which is the proof of mutual
// authentication (RFC 4120 §5.5.2). A KRB-ERROR token is returned as a
// [*KDCError]; anything else is refused. A refused reply leaves the Initiator
// usable for the real one; a successful Finish closes it.
func (i *Initiator) Finish(reply []byte) (ctx *Context, err error) {
	if i.done {
		return nil, refuse("this context is already open")
	}
	if len(reply) > MaxKDCMessage {
		return nil, malformed("AP-REP token larger than %d bytes", MaxKDCMessage)
	}
	defer func() {
		if r := recover(); r != nil {
			ctx, err = nil, malformed("AP-REP: decoder panic: %v", r)
		}
	}()
	_, tokID, body, err := splitToken(reply)
	if err != nil {
		return nil, err
	}
	if tokID == tokIDKRBError {
		ke, _, err := decodeKRBError(body)
		if err != nil {
			return nil, err
		}
		return nil, ke
	}
	if tokID != tokIDAPRep {
		return nil, fmt.Errorf("%w (token id %02x%02x)", ErrNotAToken, tokID[0], tokID[1])
	}
	var rep messages.APRep
	if err := rep.Unmarshal(body); err != nil {
		return nil, fmt.Errorf("%w: AP-REP: %v", ErrMalformed, err)
	}
	if rep.EncPart.EType != i.sessionKey.KeyType {
		return nil, refuse("AP-REP sealed with type %d, the ticket's session key is type %d", rep.EncPart.EType, i.sessionKey.KeyType)
	}
	if err := checkCipher("the AP-REP", rep.EncPart); err != nil {
		return nil, err
	}
	plain, err := crypto.DecryptEncPart(rep.EncPart, i.sessionKey, keyusage.AP_REP_ENCPART)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot open the AP-REP (wrong service key?): %v", ErrMutualAuth, err)
	}
	var ep messages.EncAPRepPart
	if err := ep.Unmarshal(plain); err != nil {
		return nil, fmt.Errorf("%w: AP-REP: %v", ErrMalformed, err)
	}
	if !ep.CTime.Equal(i.ctime) || ep.Cusec != i.cusec {
		return nil, fmt.Errorf("%w: the AP-REP does not repeat our authenticator's time", ErrMutualAuth)
	}
	key, acceptorSubkey := i.subkey, false
	if ep.Subkey.KeyType != 0 || len(ep.Subkey.KeyValue) != 0 {
		if !i.cl.allowed(ep.Subkey.KeyType) || len(ep.Subkey.KeyValue) != keySize(ep.Subkey.KeyType) {
			return nil, refuse("the acceptor's subkey of type %d is not allowed or the wrong size", ep.Subkey.KeyType)
		}
		key, acceptorSubkey = ep.Subkey, true
	}
	if ep.SequenceNumber < 0 || ep.SequenceNumber > 1<<32-1 {
		return nil, malformed("AP-REP sequence number %d", ep.SequenceNumber)
	}
	i.done = true
	return &Context{
		principal:      i.client.String(),
		user:           strings.Join(i.client.Name, "/"),
		realm:          i.client.Realm,
		key:            types.EncryptionKey{KeyType: key.KeyType, KeyValue: append([]byte(nil), key.KeyValue...)},
		peerSeq:        uint64(ep.SequenceNumber),
		expires:        i.expires,
		initiator:      true,
		acceptorSubkey: acceptorSubkey,
	}, nil
}
