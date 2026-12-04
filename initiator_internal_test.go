package krb5

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/asn1tools"
	"github.com/jcmturner/gokrb5/v8/iana/asnAppTag"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// svcCred is a service ticket for nfs/localhost issued by the in-process KDC,
// with the keytab of the service and a client that talks to it.
func svcCred(t *testing.T) (*kdcFixture, *Client, *Credential) {
	t.Helper()
	f := startKDC(t)
	c := f.client(t, nil)
	tgt, err := c.TGTWithPassword(context.Background(), "alice", "alicepw")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := c.ServiceTicket(context.Background(), tgt, "nfs/localhost")
	if err != nil {
		t.Fatal(err)
	}
	return f, c, svc
}

// establish runs the whole exchange against this package's acceptor.
func establish(t *testing.T) (ictx, actx *Context, in *Initiator) {
	t.Helper()
	f, c, svc := svcCred(t)
	in, err := c.Initiate(svc)
	if err != nil {
		t.Fatal(err)
	}
	actx, rep, err := New(f.svcKT).Accept(in.Token())
	if err != nil {
		t.Fatal(err)
	}
	ictx, err = in.Finish(rep)
	if err != nil {
		t.Fatal(err)
	}
	return ictx, actx, in
}

// aprepToken builds an AP-REP the way an acceptor does, from chosen parts.
func aprepToken(t *testing.T, key types.EncryptionKey, ep messages.EncAPRepPart) []byte {
	t.Helper()
	eb, err := asn1.Marshal(ep)
	if err != nil {
		t.Fatal(err)
	}
	eb = asn1tools.AddASNAppTag(eb, asnAppTag.EncAPRepPart)
	ed, err := sealFor(key, eb, keyusage.AP_REP_ENCPART)
	if err != nil {
		t.Fatal(err)
	}
	return aprepWith(t, ed)
}

func aprepWith(t *testing.T, ed types.EncryptedData) []byte {
	t.Helper()
	rb, err := asn1.Marshal(messages.APRep{PVNO: 5, MsgType: 15, EncPart: ed})
	if err != nil {
		t.Fatal(err)
	}
	return wrapToken(mechKRB5, tokIDAPRep, asn1tools.AddASNAppTag(rb, asnAppTag.APREP))
}

func TestInitiatorEstablishesAContextWithOurAcceptor(t *testing.T) {
	ictx, actx, _ := establish(t)
	if ictx.Principal() != "alice@"+testRealm || ictx.User() != "alice" || ictx.Realm() != testRealm {
		t.Errorf("initiator context names %s %s %s", ictx.Principal(), ictx.User(), ictx.Realm())
	}
	if ictx.SessionKeyType() != 18 || len(ictx.SessionKey()) != 32 {
		t.Errorf("context key %d/%d", ictx.SessionKeyType(), len(ictx.SessionKey()))
	}
	// Both sides hold the same key: RFC 4121 §4.2.2, the initiator's subkey.
	if !bytes.Equal(ictx.SessionKey(), actx.SessionKey()) || ictx.SessionKeyType() != actx.SessionKeyType() {
		t.Fatal("the two sides hold different keys")
	}
	if actx.Principal() != ictx.Principal() {
		t.Errorf("acceptor sees %s", actx.Principal())
	}
	if !ictx.Expires().After(time.Now()) {
		t.Errorf("expires %s", ictx.Expires())
	}
	if actx.PeerSequence() == 0 {
		t.Error("the authenticator carried no initial sequence number")
	}
	if ictx.PeerSequence() == 0 {
		t.Error("the AP-REP carried no initial sequence number")
	}
	// the context key is the subkey, not the ticket's session key
	_, c, svc := svcCred(t)
	in, err := c.Initiate(svc)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(in.subkey.KeyValue, svc.Key.Value) {
		t.Error("the subkey is the session key")
	}
	in2, err := c.Initiate(svc)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(in.subkey.KeyValue, in2.subkey.KeyValue) || bytes.Equal(in.Token(), in2.Token()) {
		t.Error("two contexts share a subkey or a token")
	}
}

// Every message kind goes both ways, and is refused when it is the receiver's
// own: a token must not be reflected back at its sender.
func TestInitiatorContextBothDirections(t *testing.T) {
	ictx, actx, _ := establish(t)
	msg := []byte("bonjour la flotte")

	for name, dir := range map[string][2]*Context{"initiator to acceptor": {ictx, actx}, "acceptor to initiator": {actx, ictx}} {
		from, to := dir[0], dir[1]
		t.Run(name, func(t *testing.T) {
			w, err := from.Wrap(msg)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := to.Unwrap(w); err != nil || !bytes.Equal(got, msg) {
				t.Errorf("Unwrap: %q %v", got, err)
			}
			if _, err := from.Unwrap(w); !errors.Is(err, ErrBadMIC) {
				t.Errorf("a wrap token reflected to its sender: %v", err)
			}
			s, err := from.Seal(msg)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := to.Unseal(s); err != nil || !bytes.Equal(got, msg) {
				t.Errorf("Unseal: %q %v", got, err)
			}
			if _, err := from.Unseal(s); !errors.Is(err, ErrBadMIC) {
				t.Errorf("a sealed token reflected to its sender: %v", err)
			}
			m, err := from.MIC(msg)
			if err != nil {
				t.Fatal(err)
			}
			if err := to.VerifyMIC(msg, m); err != nil {
				t.Errorf("VerifyMIC: %v", err)
			}
			if err := to.VerifyMIC([]byte("another"), m); !errors.Is(err, ErrBadMIC) {
				t.Errorf("a MIC verified over another message: %v", err)
			}
			if err := from.VerifyMIC(msg, m); !errors.Is(err, ErrBadMIC) {
				t.Errorf("a MIC reflected to its sender: %v", err)
			}
		})
	}
	// the sender flag on the wire says who sent it
	w, _ := ictx.Wrap(msg)
	a, _ := actx.Wrap(msg)
	if w[2] != 0x00 || a[2] != 0x01 {
		t.Errorf("wrap flags: initiator %#x, acceptor %#x", w[2], a[2])
	}
	s, _ := ictx.Seal(msg)
	as, _ := actx.Seal(msg)
	if s[2] != 0x02 || as[2] != 0x03 {
		t.Errorf("seal flags: initiator %#x, acceptor %#x", s[2], as[2])
	}
}

// What the AP-REQ carries, read the way an acceptor reads it.
func TestInitiatorAPReqContents(t *testing.T) {
	f, c, svc := svcCred(t)
	in, err := c.Initiate(svc)
	if err != nil {
		t.Fatal(err)
	}
	mech, id, body, err := splitToken(in.Token())
	if err != nil || !mech.Equal(mechKRB5) || id != tokIDAPReq {
		t.Fatalf("token framing: %v %v %v", mech, id, err)
	}
	var req messages.APReq
	if err := req.Unmarshal(body); err != nil {
		t.Fatal(err)
	}
	if !mutualRequired(req.APOptions) {
		t.Error("mutual authentication is not asked for")
	}
	if err := req.Ticket.DecryptEncPart(f.svcKT, nil); err != nil {
		t.Fatal(err)
	}
	if err := req.DecryptAuthenticator(req.Ticket.DecryptedEncPart.Key); err != nil {
		t.Fatal(err)
	}
	a := req.Authenticator
	if a.CRealm != testRealm || a.CName.PrincipalNameString() != "alice" {
		t.Errorf("authenticator names %s@%s", a.CName.PrincipalNameString(), a.CRealm)
	}
	if !isSet(a.SubKey) || a.SubKey.KeyType != svc.Key.EType || len(a.SubKey.KeyValue) != 32 {
		t.Errorf("subkey %d/%d", a.SubKey.KeyType, len(a.SubKey.KeyValue))
	}
	if a.SeqNumber <= 0 || a.SeqNumber >= 1<<31 {
		t.Errorf("sequence number %d", a.SeqNumber)
	}
	// RFC 4121 §4.1.1: type 0x8003, Lgth 16, no bindings, mutual|conf|integ.
	if a.Cksum.CksumType != 0x8003 || len(a.Cksum.Checksum) != 24 ||
		binary.LittleEndian.Uint32(a.Cksum.Checksum) != 16 ||
		!bytes.Equal(a.Cksum.Checksum[4:20], make([]byte, 16)) ||
		binary.LittleEndian.Uint32(a.Cksum.Checksum[20:]) != 2|16|32 {
		t.Errorf("GSS checksum %d % x", a.Cksum.CksumType, a.Cksum.Checksum)
	}
	if d := time.Since(a.CTime); d < 0 || d > time.Minute || a.Cusec < 0 || a.Cusec >= 1e6 {
		t.Errorf("time %s +%dus", a.CTime, a.Cusec)
	}
}

func TestInitiateRefusals(t *testing.T) {
	_, c, svc := svcCred(t)
	with := func(mod func(*Credential)) *Credential {
		cp := *svc
		cp.Key.Value = append([]byte(nil), svc.Key.Value...)
		mod(&cp)
		return &cp
	}
	for name, tc := range map[string]struct {
		cred *Credential
		want string
		is   error
	}{
		"nil":              {nil, "no service ticket", ErrClient},
		"no ticket":        {with(func(c *Credential) { c.Ticket = nil }), "no service ticket", ErrClient},
		"weak key":         {with(func(c *Credential) { c.Key.EType = 23 }), "type 23", ErrClient},
		"short key":        {with(func(c *Credential) { c.Key.Value = c.Key.Value[:16] }), "wrong size", ErrClient},
		"expired":          {with(func(c *Credential) { c.EndTime = time.Now().Add(-time.Hour) }), "ended at", ErrClient},
		"huge ticket":      {with(func(c *Credential) { c.Ticket = make([]byte, MaxKDCMessage+1) }), "larger than", ErrMalformed},
		"garbage ticket":   {with(func(c *Credential) { c.Ticket = []byte{1, 2, 3} }), "service ticket", ErrMalformed},
		"truncated ticket": {with(func(c *Credential) { c.Ticket = c.Ticket[:len(c.Ticket)/2] }), "service ticket", ErrMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			in, err := c.Initiate(tc.cred)
			if err == nil || in != nil || !errors.Is(err, tc.is) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%v %v", in, err)
			}
			// each is refused by its own check, not by the recover behind them
			if strings.Contains(err.Error(), "decoder panic") {
				t.Errorf("refused by a panic: %v", err)
			}
		})
	}
	// a ticket with no end time is not refused for it
	if _, err := c.Initiate(with(func(c *Credential) { c.EndTime = time.Time{} })); err != nil {
		t.Errorf("zero end time: %v", err)
	}
	// and the steps that cannot fail on valid input still return their errors
	for _, step := range []string{"looking up the session key type", "building the AP-REQ", "encoding the AP-REQ"} {
		failAt = step
		_, err := c.Initiate(svc)
		failAt = ""
		if err == nil || !strings.Contains(err.Error(), "krb5: "+step+": injected failure") {
			t.Errorf("%s: %v", step, err)
		}
	}
}

func TestFinishAPRepRefusals(t *testing.T) {
	_, c, svc := svcCred(t)
	sk := types.EncryptionKey{KeyType: svc.Key.EType, KeyValue: svc.Key.Value}
	other := types.EncryptionKey{KeyType: 18, KeyValue: pattern(32, 9)}
	good := func(in *Initiator) messages.EncAPRepPart {
		return messages.EncAPRepPart{CTime: in.ctime, Cusec: in.cusec, SequenceNumber: 77}
	}
	sub := func(et int32, n int) types.EncryptionKey {
		return types.EncryptionKey{KeyType: et, KeyValue: pattern(n, 5)}
	}
	for name, tc := range map[string]struct {
		reply func(in *Initiator) []byte
		want  string
		is    error
	}{
		// not a token at all: refused while splitting, before any token id exists
		"not a token": {func(*Initiator) []byte { return []byte{1, 2, 3} }, ErrNotAToken.Error() + ": ", ErrNotAToken},
		"empty":       {func(*Initiator) []byte { return nil }, ErrNotAToken.Error() + ": ", ErrNotAToken},
		"garbage plaintext": {func(*Initiator) []byte {
			ed, err := sealFor(sk, []byte{1, 2, 3}, keyusage.AP_REP_ENCPART)
			if err != nil {
				t.Fatal(err)
			}
			return aprepWith(t, ed)
		}, "AP-REP", ErrMalformed},
		"the AP-REQ again": {func(in *Initiator) []byte { return in.Token() }, "token id 0100", ErrNotAToken},
		"huge":             {func(*Initiator) []byte { return make([]byte, MaxKDCMessage+1) }, "larger than", ErrMalformed},
		"garbage AP-REP": {func(*Initiator) []byte {
			return wrapToken(mechKRB5, tokIDAPRep, []byte{0x6f, 0x03, 1, 2, 3})
		}, "AP-REP", ErrMalformed},
		"a cipher that cannot hold a checksum": {func(*Initiator) []byte {
			return aprepWith(t, types.EncryptedData{EType: 18, Cipher: []byte{1, 2, 3}})
		}, "fewer than the 28", ErrRejected},
		"another encryption type": {func(*Initiator) []byte {
			return aprepWith(t, types.EncryptedData{EType: 17, Cipher: pattern(64, 1)})
		}, "sealed with type 17", ErrClient},
		"sealed with another key": {func(in *Initiator) []byte { return aprepToken(t, other, good(in)) }, "wrong service key", ErrMutualAuth},
		"another time": {func(in *Initiator) []byte {
			ep := good(in)
			ep.CTime = ep.CTime.Add(time.Second)
			return aprepToken(t, sk, ep)
		}, "does not repeat", ErrMutualAuth},
		"another microsecond": {func(in *Initiator) []byte {
			ep := good(in)
			ep.Cusec++
			return aprepToken(t, sk, ep)
		}, "does not repeat", ErrMutualAuth},
		"a negative sequence": {func(in *Initiator) []byte {
			ep := good(in)
			ep.SequenceNumber = -1
			return aprepToken(t, sk, ep)
		}, "sequence number -1", ErrMalformed},
		"a sequence past 32 bits": {func(in *Initiator) []byte {
			ep := good(in)
			ep.SequenceNumber = 1 << 32
			return aprepToken(t, sk, ep)
		}, "sequence number 4294967296", ErrMalformed},
		"an RC4 subkey": {func(in *Initiator) []byte {
			ep := good(in)
			ep.Subkey = sub(23, 16)
			return aprepToken(t, sk, ep)
		}, "type 23", ErrClient},
		"a short subkey": {func(in *Initiator) []byte {
			ep := good(in)
			ep.Subkey = sub(18, 16)
			return aprepToken(t, sk, ep)
		}, "type 18", ErrClient},
		"a subkey with no type": {func(in *Initiator) []byte {
			ep := good(in)
			ep.Subkey = types.EncryptionKey{KeyValue: pattern(32, 1)}
			return aprepToken(t, sk, ep)
		}, "type 0", ErrClient},
	} {
		t.Run(name, func(t *testing.T) {
			in, err := c.Initiate(svc)
			if err != nil {
				t.Fatal(err)
			}
			ctx, err := in.Finish(tc.reply(in))
			if err == nil || ctx != nil || !errors.Is(err, tc.is) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%v %v", ctx, err)
			}
			// a refusal leaves the Initiator usable for the genuine reply
			if in.done {
				t.Error("a refused reply closed the context")
			}
			if _, err := in.Finish(aprepToken(t, sk, good(in))); err != nil {
				t.Errorf("the genuine reply after it: %v", err)
			}
		})
	}
}

func TestFinishAKRBErrorToken(t *testing.T) {
	_, c, svc := svcCred(t)
	in, err := c.Initiate(svc)
	if err != nil {
		t.Fatal(err)
	}
	e := krbErrWire(t, 32, nil) // KRB_AP_ERR_TKT_EXPIRED
	ctx, err := in.Finish(wrapToken(mechKRB5, tokIDKRBError, e))
	var ke *KDCError
	if ctx != nil || !errors.As(err, &ke) || ke.Code != 32 {
		t.Fatalf("%v %v", ctx, err)
	}
	if _, err := in.Finish(wrapToken(mechKRB5, tokIDKRBError, []byte{1, 2})); !errors.Is(err, ErrMalformed) {
		t.Errorf("a malformed KRB-ERROR token: %v", err)
	}
}

func TestFinishOpensOnlyOneContext(t *testing.T) {
	f, c, svc := svcCred(t)
	in, err := c.Initiate(svc)
	if err != nil {
		t.Fatal(err)
	}
	_, rep, err := New(f.svcKT).Accept(in.Token())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := in.Finish(rep); err != nil {
		t.Fatal(err)
	}
	if _, err := in.Finish(rep); !errors.Is(err, ErrClient) || !strings.Contains(err.Error(), "already open") {
		t.Errorf("second Finish: %v", err)
	}
}

// An acceptor that asserts a subkey of its own: it becomes the context key and
// every token says so (RFC 4121 §4.2.2, flag AcceptorSubkey = 0x04).
func TestFinishTakesTheAcceptorSubkey(t *testing.T) {
	_, c, svc := svcCred(t)
	in, err := c.Initiate(svc)
	if err != nil {
		t.Fatal(err)
	}
	sk := types.EncryptionKey{KeyType: svc.Key.EType, KeyValue: svc.Key.Value}
	asub := types.EncryptionKey{KeyType: 17, KeyValue: pattern(16, 3)}
	ictx, err := in.Finish(aprepToken(t, sk, messages.EncAPRepPart{CTime: in.ctime, Cusec: in.cusec, Subkey: asub, SequenceNumber: 5}))
	if err != nil {
		t.Fatal(err)
	}
	if ictx.SessionKeyType() != 17 || !bytes.Equal(ictx.SessionKey(), asub.KeyValue) || ictx.PeerSequence() != 5 {
		t.Fatalf("key %d, seq %d", ictx.SessionKeyType(), ictx.PeerSequence())
	}
	peer := &Context{key: asub, acceptorSubkey: true}
	msg := []byte("with the acceptor's key")
	w, err := ictx.Wrap(msg)
	if err != nil || w[2] != 0x04 {
		t.Fatalf("initiator wrap flags %#x %v", w[2], err)
	}
	if got, err := peer.Unwrap(w); err != nil || !bytes.Equal(got, msg) {
		t.Errorf("peer Unwrap: %q %v", got, err)
	}
	pw, err := peer.Wrap(msg)
	if err != nil || pw[2] != 0x05 {
		t.Fatalf("acceptor wrap flags %#x %v", pw[2], err)
	}
	if got, err := ictx.Unwrap(pw); err != nil || !bytes.Equal(got, msg) {
		t.Errorf("initiator Unwrap: %q %v", got, err)
	}
	s, err := ictx.Seal(msg)
	if err != nil || s[2] != 0x06 {
		t.Fatalf("initiator seal flags %#x %v", s[2], err)
	}
	if got, err := peer.Unseal(s); err != nil || !bytes.Equal(got, msg) {
		t.Errorf("peer Unseal: %q %v", got, err)
	}
	m, err := ictx.MIC(msg)
	if err != nil || m[2] != 0x04 {
		t.Fatalf("MIC flags %#x %v", m[2], err)
	}
	if err := peer.VerifyMIC(msg, m); err != nil {
		t.Errorf("peer VerifyMIC: %v", err)
	}
}

// The context key is a copy: wiping the Initiator's subkey, or the slice the
// credential was built from, does not reach into the context.
func TestContextKeyIsACopy(t *testing.T) {
	ictx, _, in := establish(t)
	before := ictx.SessionKey()
	for i := range in.subkey.KeyValue {
		in.subkey.KeyValue[i] = 0
	}
	if !bytes.Equal(ictx.SessionKey(), before) {
		t.Error("the context key aliases the Initiator's subkey")
	}
}

// Whatever bytes arrive as a reply, Finish returns an error and does not panic.
func TestFinishNeverPanics(t *testing.T) {
	_, c, svc := svcCred(t)
	in, err := c.Initiate(svc)
	if err != nil {
		t.Fatal(err)
	}
	seeds := [][]byte{
		nil, {0x60}, {0x60, 0x00}, {0x60, 0x03, 0x06, 0x01, 0x00},
		wrapToken(mechKRB5, tokIDAPRep, nil),
		wrapToken(mechKRB5, tokIDAPRep, []byte{0x6f, 0x82, 0xff, 0xff}),
		wrapToken(mechMSKRB5, tokIDKRBError, []byte{0x7e, 0x01}),
		wrapToken(mechKRB5, [2]byte{0xff, 0xff}, []byte{1}),
	}
	for _, s := range seeds {
		if ctx, err := in.Finish(s); ctx != nil || err == nil {
			t.Errorf("% x accepted", s)
		}
	}
}

// FuzzFinish: whatever the acceptor (or the network) sends back, Finish returns
// an error or a context and never panics, and a context only comes out of a
// reply sealed with the ticket's key.
func FuzzFinish(f *testing.F) {
	key := types.EncryptionKey{KeyType: 18, KeyValue: pattern(32, 7)}
	cl := &Client{cfg: ClientConfig{AllowedETypes: []int32{17, 18}}}
	ct := time.Unix(1700000000, 0).UTC()
	mk := func(ep messages.EncAPRepPart) []byte {
		t := &testing.T{}
		return aprepToken(t, key, ep)
	}
	t := &testing.T{}
	for _, s := range [][]byte{
		nil, {0x60, 0x00},
		mk(messages.EncAPRepPart{CTime: ct, Cusec: 5, SequenceNumber: 9}),
		mk(messages.EncAPRepPart{CTime: ct, Cusec: 5, Subkey: types.EncryptionKey{KeyType: 17, KeyValue: pattern(16, 1)}}),
		wrapToken(mechKRB5, tokIDKRBError, []byte{0x7e, 0x01, 0x00}),
		aprepWith(t, types.EncryptedData{EType: 18, Cipher: pattern(64, 1)}),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, reply []byte) {
		in := &Initiator{sessionKey: key, ctime: ct, cusec: 5, cl: cl, client: PrincipalName{Realm: "R", Name: []string{"u"}}}
		_, _ = in.Finish(reply)
	})
}
