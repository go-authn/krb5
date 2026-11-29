package krb5

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/iana/patype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// fakeKDC answers each request with whatever reply returns, over UDP or TCP,
// and keeps the requests it saw.
type fakeKDC struct {
	reqs  [][]byte
	reply func(req []byte) []byte
}

func (f *fakeKDC) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return &fakeConn{f: f, tcp: network == "tcp"}, nil
}

type fakeConn struct {
	net.Conn
	f   *fakeKDC
	tcp bool
	out []byte
}

func (c *fakeConn) Write(b []byte) (int, error) {
	req := b
	if c.tcp {
		req = b[4:]
	}
	c.f.reqs = append(c.f.reqs, req)
	rep := c.f.reply(req)
	if c.tcp {
		rep = append(binary.BigEndian.AppendUint32(nil, uint32(len(rep))), rep...)
	}
	c.out = rep
	return len(b), nil
}
func (c *fakeConn) Read(b []byte) (int, error) {
	if len(c.out) == 0 {
		return 0, io.EOF
	}
	n := copy(b, c.out)
	c.out = c.out[n:]
	return n, nil
}
func (c *fakeConn) Close() error                       { return nil }
func (c *fakeConn) SetDeadline(t time.Time) error      { return nil }
func (c *fakeConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *fakeConn) SetWriteDeadline(t time.Time) error { return nil }

func fakeClient(t *testing.T, f *fakeKDC, mod func(*ClientConfig)) *Client {
	t.Helper()
	cfg := ClientConfig{Realm: testRealm, KDCs: []string{"kdc.test"}, Now: func() time.Time { return t0 }, Dial: f.dial}
	if mod != nil {
		mod(&cfg)
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func krbErrWire(t *testing.T, code int32, edata []byte) []byte {
	t.Helper()
	e := messages.NewKRBError(testPrincipal("krbtgt", testRealm), testRealm, code, "text from the KDC")
	e.EData = edata
	b, err := e.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func etypeInfo2(t *testing.T, entries ...types.ETypeInfo2Entry) types.PAData {
	t.Helper()
	b, err := asn1.Marshal(types.ETypeInfo2(entries))
	if err != nil {
		t.Fatal(err)
	}
	return types.PAData{PADataType: patype.PA_ETYPE_INFO2, PADataValue: b}
}

func methodData(t *testing.T, pas ...types.PAData) []byte {
	t.Helper()
	b, err := asn1.Marshal(types.PADataSequence(pas))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func preauthRequired(t *testing.T, pas ...types.PAData) []byte {
	return krbErrWire(t, CodePreauthRequired, methodData(t, pas...))
}

func aliceKey(t *testing.T, salt string) types.EncryptionKey {
	t.Helper()
	e, err := cryptoEtype(18)
	if err != nil {
		t.Fatal(err)
	}
	k, err := e.StringToKey("alicepw", salt, e.GetDefaultStringToKeyParams())
	if err != nil {
		t.Fatal(err)
	}
	return types.EncryptionKey{KeyType: 18, KeyValue: k}
}

// asRepWire answers an AS-REQ with an AS-REP sealed under key, carrying the
// request's own nonce, after mut has had its say.
func asRepWire(t *testing.T, req []byte, key types.EncryptionKey, pas types.PADataSequence, mut func(*repFixture)) []byte {
	t.Helper()
	var r messages.ASReq
	if err := r.Unmarshal(req); err != nil {
		t.Fatal(err)
	}
	f := newRepFixture(t)
	f.key, f.nonce = key, r.ReqBody.Nonce
	f.ep.Nonce = r.ReqBody.Nonce
	f.rep.PAData = pas
	if mut != nil {
		mut(f)
	}
	f.run(t) // seals; the verdict of finish is the test's business, not this helper's
	b, err := (&messages.ASRep{KDCRepFields: f.rep}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The AS request on the wire says what the client means: who, which service,
// which types, no addresses, a fresh nonce every time, and PA-ENC-TIMESTAMP
// only on the second request.
func TestASRequestsOnTheWire(t *testing.T) {
	key := aliceKey(t, testRealm+"alice")
	f := &fakeKDC{}
	n := 0
	f.reply = func(req []byte) []byte {
		n++
		if n == 1 {
			return preauthRequired(t, etypeInfo2(t, types.ETypeInfo2Entry{EType: 18, Salt: testRealm + "alice"}))
		}
		return asRepWire(t, req, key, nil, nil)
	}
	c := fakeClient(t, f, nil)
	if _, err := c.TGTWithPassword(context.Background(), "alice", "alicepw"); err != nil {
		t.Fatal(err)
	}
	if len(f.reqs) != 2 {
		t.Fatalf("%d requests", len(f.reqs))
	}
	var r1, r2 messages.ASReq
	if err := r1.Unmarshal(f.reqs[0]); err != nil {
		t.Fatal(err)
	}
	if err := r2.Unmarshal(f.reqs[1]); err != nil {
		t.Fatal(err)
	}
	if len(r1.PAData) != 0 || len(r2.PAData) != 1 || r2.PAData[0].PADataType != patype.PA_ENC_TIMESTAMP {
		t.Fatalf("pre-auth: first %d second %d", len(r1.PAData), len(r2.PAData))
	}
	if r1.ReqBody.Nonce == r2.ReqBody.Nonce {
		t.Fatal("the nonce was reused")
	}
	b := r2.ReqBody
	if b.CName.PrincipalNameString() != "alice" || b.Realm != testRealm ||
		strings.Join(b.SName.NameString, "/") != "krbtgt/"+testRealm ||
		len(b.EType) != 4 || b.EType[0] != 18 || len(b.Addresses) != 0 ||
		!b.Till.Equal(t0.Add(DefaultLifetime)) || b.Nonce < 0 {
		t.Fatalf("AS-REQ body %+v", b)
	}
	// the timestamp decrypts under the password key and carries the client's clock
	var ed types.EncryptedData
	if err := ed.Unmarshal(r2.PAData[0].PADataValue); err != nil {
		t.Fatal(err)
	}
	plain, err := decryptFor(key, ed, keyusage.AS_REQ_PA_ENC_TIMESTAMP)
	if err != nil {
		t.Fatal(err)
	}
	var ts types.PAEncTSEnc
	if err := ts.Unmarshal(plain); err != nil || !ts.PATimestamp.Equal(t0) {
		t.Fatalf("timestamp %v %v", ts, err)
	}
}

// A KDC that wants no pre-authentication answers the first request; the key then
// comes from the reply's own hints, or from the default salt.
func TestASWithoutPreauth(t *testing.T) {
	for name, tc := range map[string]struct {
		salt string
		pas  types.PADataSequence
	}{
		"default salt": {testRealm + "alice", nil},
		"etype-info2":  {"custom-salt", nil},
	} {
		t.Run(name, func(t *testing.T) {
			key := aliceKey(t, tc.salt)
			f := &fakeKDC{}
			f.reply = func(req []byte) []byte {
				pas := tc.pas
				if tc.salt == "custom-salt" {
					pas = types.PADataSequence{etypeInfo2(t, types.ETypeInfo2Entry{EType: 18, Salt: tc.salt})}
				}
				return asRepWire(t, req, key, pas, nil)
			}
			tgt, err := fakeClient(t, f, nil).TGTWithPassword(context.Background(), "alice", "alicepw")
			if err != nil || len(f.reqs) != 1 || tgt.Key.EType != 18 {
				t.Fatalf("%v (%d requests)", err, len(f.reqs))
			}
		})
	}
	// wrong password: the reply does not open
	f := &fakeKDC{reply: func(req []byte) []byte { return asRepWire(t, req, aliceKey(t, "elsewhere"), nil, nil) }}
	if _, err := fakeClient(t, f, nil).TGTWithPassword(context.Background(), "alice", "alicepw"); !errors.Is(err, ErrRejected) {
		t.Fatalf("wrong key: %v", err)
	}
	// keytab, no pre-auth required
	kt := aliceKeytab(t, 18)
	f = &fakeKDC{reply: func(req []byte) []byte {
		return asRepWire(t, req, types.EncryptionKey{KeyType: 18, KeyValue: kt.Entries[0].Key.Value}, nil, nil)
	}}
	if _, err := fakeClient(t, f, nil).TGTWithKeytab(context.Background(), "alice", kt); err != nil {
		t.Fatalf("keytab: %v", err)
	}
}

func TestASRefusals(t *testing.T) {
	ctx := context.Background()
	c0 := fakeClient(t, &fakeKDC{}, nil)
	if _, err := c0.TGTWithPassword(ctx, "alice", ""); err == nil || !strings.Contains(err.Error(), "empty password") {
		t.Errorf("empty password: %v", err)
	}
	if _, err := c0.TGTWithKeytab(ctx, "alice", nil); err == nil || !strings.Contains(err.Error(), "no keytab") {
		t.Errorf("nil keytab: %v", err)
	}
	if _, err := c0.TGTWithPassword(ctx, "", "x"); err == nil || !strings.Contains(err.Error(), "invalid principal") {
		t.Errorf("empty principal: %v", err)
	}
	if _, err := c0.TGTWithPassword(ctx, "alice@OTHER.REALM", "x"); err == nil || !strings.Contains(err.Error(), "not in realm") {
		t.Errorf("other realm: %v", err)
	}

	for name, tc := range map[string]struct {
		replies func(t *testing.T) [][]byte
		want    string
		is      error
	}{
		"second PREAUTH_REQUIRED is an answer": {func(t *testing.T) [][]byte {
			p := preauthRequired(t, etypeInfo2(t, types.ETypeInfo2Entry{EType: 18, Salt: testRealm + "alice"}))
			return [][]byte{p, p}
		}, "PREAUTH_REQUIRED", nil},
		"another error ends it": {func(t *testing.T) [][]byte { return [][]byte{krbErrWire(t, 6, nil)} }, "C_PRINCIPAL_UNKNOWN", nil},
		"unexpected message":    {func(t *testing.T) [][]byte { return [][]byte{{0x30, 0x03, 0x02, 0x01, 0x00}} }, "first byte 0x30", ErrMalformed},
		"malformed KRB-ERROR":   {func(t *testing.T) [][]byte { return [][]byte{{tagKRBError, 0x03, 0x01, 0x02, 0x03}} }, "KRB-ERROR", ErrMalformed},
		"malformed AS-REP":      {func(t *testing.T) [][]byte { return [][]byte{{tagASRep, 0x03, 0x01, 0x02, 0x03}} }, "AS-REP", ErrMalformed},
		"malformed e-data": {func(t *testing.T) [][]byte {
			return [][]byte{krbErrWire(t, CodePreauthRequired, []byte{1, 2, 3})}
		}, "METHOD-DATA", ErrMalformed},
		"hostile iteration count": {func(t *testing.T) [][]byte {
			return [][]byte{preauthRequired(t, etypeInfo2(t, types.ETypeInfo2Entry{EType: 18, S2KParams: []byte{0x00, 0x10, 0x00, 0x01}}))} // one over the default limit: a client without the cap still finishes
		}, "PBKDF2 iterations", ErrClient},
	} {
		t.Run(name, func(t *testing.T) {
			rs := tc.replies(t)
			i := 0
			f := &fakeKDC{reply: func([]byte) []byte { r := rs[min(i, len(rs)-1)]; i++; return r }}
			start := time.Now()
			_, err := fakeClient(t, f, nil).TGTWithPassword(ctx, "alice", "alicepw")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v does not contain %q", err, tc.want)
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Fatalf("%v is not %v", err, tc.is)
			}
			if time.Since(start) > 2*time.Second {
				t.Fatal("slow: the client did work the KDC asked for")
			}
			if name == "second PREAUTH_REQUIRED is an answer" && len(f.reqs) != 2 {
				t.Fatalf("%d requests: the client looped", len(f.reqs))
			}
		})
	}
}

func tgtFor(t *testing.T) *Credential {
	t.Helper()
	f := newRepFixture(t)
	tb, err := f.rep.Ticket.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return &Credential{
		Client: f.cname, Server: f.sname,
		Key:     Key{EType: 18, Value: pattern(32, 11)},
		EndTime: t0.Add(8 * time.Hour), Ticket: tb,
	}
}

// tgsRepWire answers a TGS-REQ with a TGS-REP sealed under the TGT session key.
func tgsRepWire(t *testing.T, req []byte, tgt *Credential, mut func(*repFixture)) []byte {
	t.Helper()
	var r messages.TGSReq
	if err := r.Unmarshal(req); err != nil {
		t.Fatal(err)
	}
	f := newRepFixture(t)
	f.key = types.EncryptionKey{KeyType: tgt.Key.EType, KeyValue: tgt.Key.Value}
	f.usage, f.msg = keyusage.TGS_REP_ENCPART_SESSION_KEY, msgtype.KRB_TGS_REP
	f.rep.MsgType = msgtype.KRB_TGS_REP
	f.nonce, f.ep.Nonce = r.ReqBody.Nonce, r.ReqBody.Nonce
	f.ep.SName, f.rep.Ticket.SName = r.ReqBody.SName, r.ReqBody.SName
	if mut != nil {
		mut(f)
	}
	f.run(t)
	b, err := (&messages.TGSRep{KDCRepFields: f.rep}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The TGS request carries the TGT in an AP-REQ whose authenticator proves the
// session key and holds a checksum of THIS request body (RFC 4120 §5.4.1).
func TestTGSRequestOnTheWire(t *testing.T) {
	tgt := tgtFor(t)
	f := &fakeKDC{}
	f.reply = func(req []byte) []byte { return tgsRepWire(t, req, tgt, nil) }
	c := fakeClient(t, f, nil)
	svc, err := c.ServiceTicket(context.Background(), tgt, "nfs/host.example")
	if err != nil {
		t.Fatal(err)
	}
	if svc.Server.String() != "nfs/host.example@"+testRealm || svc.Client.String() != tgt.Client.String() {
		t.Fatalf("service ticket %s for %s", svc.Server, svc.Client)
	}
	var r messages.TGSReq
	if err := r.Unmarshal(f.reqs[0]); err != nil {
		t.Fatal(err)
	}
	if len(r.PAData) != 1 || r.PAData[0].PADataType != patype.PA_TGS_REQ {
		t.Fatalf("PA-DATA %v", r.PAData)
	}
	var ap messages.APReq
	if err := ap.Unmarshal(r.PAData[0].PADataValue); err != nil {
		t.Fatal(err)
	}
	sk := types.EncryptionKey{KeyType: 18, KeyValue: tgt.Key.Value}
	if err := ap.DecryptAuthenticator(sk); err != nil {
		t.Fatalf("authenticator does not open under the session key: %v", err)
	}
	a := ap.Authenticator
	if a.CRealm != testRealm || a.CName.PrincipalNameString() != "alice" || !a.CTime.Equal(t0) {
		t.Fatalf("authenticator %+v", a)
	}
	body, err := r.ReqBody.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	et, _ := cryptoEtype(18)
	want, err := et.GetChecksumHash(sk.KeyValue, body, keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR_CHKSUM)
	if err != nil || string(want) != string(a.Cksum.Checksum) || a.Cksum.CksumType != et.GetHashID() {
		t.Fatalf("checksum does not cover the body: %v", err)
	}
	if r.ReqBody.Realm != testRealm || strings.Join(r.ReqBody.SName.NameString, "/") != "nfs/host.example" ||
		r.ReqBody.CName.PrincipalNameString() != "alice" || len(r.ReqBody.EType) != 4 || len(r.ReqBody.Addresses) != 0 ||
		!r.ReqBody.Till.Equal(t0.Add(DefaultLifetime)) {
		t.Fatalf("TGS-REQ body %+v", r.ReqBody)
	}
	// a service named with its realm
	if _, err := c.ServiceTicket(context.Background(), tgt, "nfs/host.example@"+testRealm); err != nil {
		t.Fatal(err)
	}
}

func TestServiceTicketRefusals(t *testing.T) {
	ctx := context.Background()
	bad := func(name, want string, mut func(*Credential) (*Credential, string), reply func(t *testing.T, req []byte, tgt *Credential) []byte) {
		t.Run(name, func(t *testing.T) {
			tgt := tgtFor(t)
			service := "nfs/host"
			if mut != nil {
				tgt, service = mut(tgt)
			}
			f := &fakeKDC{reply: func(req []byte) []byte {
				if reply == nil {
					t.Fatal("the client sent a request it should have refused")
				}
				return reply(t, req, tgt)
			}}
			cr, err := fakeClient(t, f, nil).ServiceTicket(ctx, tgt, service)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("error %v (credential %v) does not contain %q", err, cr, want)
			}
		})
	}
	bad("no TGT", "no TGT", func(*Credential) (*Credential, string) { return nil, "nfs/host" }, nil)
	bad("empty ticket", "no TGT", func(c *Credential) (*Credential, string) { c.Ticket = nil; return c, "nfs/host" }, nil)
	bad("bad service", "invalid principal", func(c *Credential) (*Credential, string) { return c, "nfs//host" }, nil)
	bad("other realm", "another realm", func(c *Credential) (*Credential, string) { return c, "nfs/host@OTHER.REALM" }, nil)
	bad("key type", "TGT session key of type 23", func(c *Credential) (*Credential, string) { c.Key.EType = 23; return c, "nfs/host" }, nil)
	bad("key size", "TGT session key of type 18", func(c *Credential) (*Credential, string) { c.Key.Value = c.Key.Value[:16]; return c, "nfs/host" }, nil)
	bad("expired TGT", "the TGT ended", func(c *Credential) (*Credential, string) {
		c.EndTime = t0.Add(-DefaultMaxSkew)
		return c, "nfs/host"
	}, nil)
	bad("malformed TGT", "TGT:", func(c *Credential) (*Credential, string) {
		c.Ticket = []byte{0x61, 0x02, 0x01, 0x02}
		return c, "nfs/host"
	}, nil)
	bad("huge TGT", "TGT larger", func(c *Credential) (*Credential, string) {
		c.Ticket = make([]byte, MaxKDCMessage+1)
		return c, "nfs/host"
	}, nil)
	bad("KDC error", "S_PRINCIPAL_UNKNOWN", nil, func(t *testing.T, _ []byte, _ *Credential) []byte { return krbErrWire(t, 7, nil) })
	bad("unexpected message", "first byte 0x30", nil, func(*testing.T, []byte, *Credential) []byte { return []byte{0x30, 0x00} })
	bad("malformed KRB-ERROR", "KRB-ERROR", nil, func(*testing.T, []byte, *Credential) []byte { return []byte{tagKRBError, 0x01, 0x00} })
	bad("malformed TGS-REP", "TGS-REP", nil, func(*testing.T, []byte, *Credential) []byte { return []byte{tagTGSRep, 0x01, 0x00} })
	bad("reply for another service", "reply is for service krbtgt", nil, func(t *testing.T, req []byte, tgt *Credential) []byte {
		return tgsRepWire(t, req, tgt, func(f *repFixture) {
			f.ep.SName, f.rep.Ticket.SName = f.sname.wire(), f.sname.wire()
		})
	})
	bad("replayed nonce", "reply nonce", nil, func(t *testing.T, req []byte, tgt *Credential) []byte {
		return tgsRepWire(t, req, tgt, func(f *repFixture) { f.ep.Nonce++ })
	})
}

// A KRB-ERROR is the KDC's word and nobody's proof: the text is bounded and
// stripped of control characters before it reaches an error string.
func TestKDCErrorTextIsSanitised(t *testing.T) {
	e := messages.NewKRBError(testPrincipal("krbtgt", testRealm), testRealm, 6, "bad\x1b[31m\nname"+strings.Repeat("x", 5000))
	b, err := e.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	ke, _, err := decodeKRBError(b)
	if err != nil {
		t.Fatal(err)
	}
	s := ke.Error()
	if strings.ContainsAny(s, "\x1b\n") || len(s) > 600 || !strings.HasSuffix(s, "...") {
		t.Fatalf("unsanitised: %q", s)
	}
	if !strings.Contains(s, errorcode.Lookup(6)) || ke.Code != 6 {
		t.Fatalf("code lost: %q", s)
	}
	if got := printable("ok é"); got != "ok é" {
		t.Fatalf("printable mangled %q", got)
	}
}
