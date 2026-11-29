package krb5

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

func TestGuard(t *testing.T) {
	v, err := guard("a step", func() (int, error) { return 7, nil })
	if v != 7 || err != nil {
		t.Fatal(v, err)
	}
	boom := errors.New("boom")
	v, err = guard("a step", func() (int, error) { return 7, boom })
	if v != 0 || !errors.Is(err, boom) || err.Error() != "krb5: a step: boom" {
		t.Fatal(v, err)
	}
	failAt = "a step"
	t.Cleanup(func() { failAt = "" })
	called := false
	v, err = guard("a step", func() (int, error) { called = true; return 7, nil })
	if v != 0 || err == nil || called || err.Error() != "krb5: a step: injected failure" {
		t.Fatal(v, err, called)
	}
	failAt = "another"
	if v, err = guard("a step", func() (int, error) { return 7, nil }); v != 7 || err != nil {
		t.Fatal("a failure injected elsewhere hit this step")
	}
}

// Every step that cannot fail on valid input still returns its error, named.
func TestEncodingStepsReturnTheirErrors(t *testing.T) {
	ctx := context.Background()
	key := aliceKey(t, testRealm+"alice")
	asFlow := func(wantPreauth bool) func() (*Client, error) {
		return func() (*Client, error) {
			n := 0
			f := &fakeKDC{}
			f.reply = func(req []byte) []byte {
				n++
				if wantPreauth && n == 1 {
					return preauthRequired(t, etypeInfo2(t, types.ETypeInfo2Entry{EType: 18, Salt: testRealm + "alice"}))
				}
				return asRepWire(t, req, key, nil, nil)
			}
			c := fakeClient(t, f, nil)
			_, err := c.TGTWithPassword(ctx, "alice", "alicepw")
			return c, err
		}
	}
	tgsFlow := func() (*Client, error) {
		tgt := tgtFor(t)
		f := &fakeKDC{}
		f.reply = func(req []byte) []byte { return tgsRepWire(t, req, tgt, nil) }
		c := fakeClient(t, f, nil)
		_, err := c.ServiceTicket(ctx, tgt, "nfs/host")
		return c, err
	}
	for _, tc := range []struct {
		step string
		flow func() (*Client, error)
	}{
		{"encoding AS-REQ", asFlow(true)},
		{"encoding PA-ENC-TS", asFlow(true)},
		{"sealing PA-ENC-TS", asFlow(true)},
		{"encoding the encrypted PA-ENC-TS", asFlow(true)},
		{"string-to-key", asFlow(true)},
		{"string-to-key", asFlow(false)},
		{"encoding the ticket", asFlow(true)},
		{"encoding the ticket", tgsFlow},
		{"encoding TGS-REQ body", tgsFlow},
		{"checksumming TGS-REQ body", tgsFlow},
		{"building the TGS-REQ authenticator", tgsFlow},
		{"encoding the AP-REQ", tgsFlow},
		{"encoding TGS-REQ", tgsFlow},
	} {
		failAt = tc.step
		_, err := tc.flow()
		failAt = ""
		if err == nil || !strings.Contains(err.Error(), "krb5: "+tc.step+": injected failure") {
			t.Errorf("%s: %v", tc.step, err)
		}
	}
	// the flows themselves are fine
	if _, err := asFlow(true)(); err != nil {
		t.Fatal(err)
	}
	if _, err := tgsFlow(); err != nil {
		t.Fatal(err)
	}
}

// A clock past year 9999 cannot be encoded as a Kerberos time: the request is
// refused, not sent with a wrapped-around date.
func TestClockBeyondYear9999(t *testing.T) {
	ctx := context.Background()
	late := time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)
	f := &fakeKDC{reply: func([]byte) []byte { t.Fatal("a request was sent"); return nil }}
	c := fakeClient(t, f, func(cfg *ClientConfig) { cfg.Now = func() time.Time { return late }; cfg.Lifetime = 48 * time.Hour })
	if _, err := c.TGTWithPassword(ctx, "alice", "alicepw"); err == nil || !strings.Contains(err.Error(), "encoding AS-REQ") {
		t.Errorf("AS: %v", err)
	}
	tgt := tgtFor(t)
	tgt.EndTime = late.Add(time.Hour)
	if _, err := c.ServiceTicket(ctx, tgt, "nfs/host"); err == nil || !strings.Contains(err.Error(), "encoding TGS-REQ body") {
		t.Errorf("TGS: %v", err)
	}
	cs := fakeClient(t, f, func(cfg *ClientConfig) {
		cfg.Now = func() time.Time { return time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }
	})
	if _, err := cs.encTimestamp(types.EncryptionKey{KeyType: 18, KeyValue: pattern(32, 1)}); err == nil || !strings.Contains(err.Error(), "encoding PA-ENC-TS") {
		t.Errorf("timestamp: %v", err)
	}
}

func TestASPropagatesHintErrors(t *testing.T) {
	ctx := context.Background()
	junk := types.PAData{PADataType: 19, PADataValue: []byte{1, 2, 3}}
	// in the PREAUTH_REQUIRED path
	f := &fakeKDC{reply: func([]byte) []byte { return preauthRequired(t, junk) }}
	if _, err := fakeClient(t, f, nil).TGTWithPassword(ctx, "alice", "alicepw"); !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), "ETYPE-INFO2") {
		t.Errorf("preauth path: %v", err)
	}
	if len(f.reqs) != 1 {
		t.Errorf("%d requests", len(f.reqs))
	}
	// in the AS-REP path
	key := aliceKey(t, testRealm+"alice")
	f = &fakeKDC{reply: func(req []byte) []byte { return asRepWire(t, req, key, types.PADataSequence{junk}, nil) }}
	if _, err := fakeClient(t, f, nil).TGTWithPassword(ctx, "alice", "alicepw"); !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), "ETYPE-INFO2") {
		t.Errorf("AS-REP path: %v", err)
	}
	// and the key of the AS-REP path can be refused: a reply sealed with a type
	// the client does not allow, no hint
	f = &fakeKDC{reply: func(req []byte) []byte {
		return asRepWire(t, req, key, nil, func(r *repFixture) {
			r.reseal = false
			r.rep.EncPart = types.EncryptedData{EType: 23, Cipher: pattern(40, 1)}
		})
	}}
	if _, err := fakeClient(t, f, nil).TGTWithPassword(ctx, "alice", "alicepw"); err == nil || !strings.Contains(err.Error(), "type 23, which is not allowed") {
		t.Errorf("RC4 reply: %v", err)
	}
}

func TestServiceTicketNetworkError(t *testing.T) {
	boom := errors.New("network is gone")
	c := fakeClient(t, &fakeKDC{}, func(cfg *ClientConfig) {
		cfg.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, boom }
	})
	if _, err := c.ServiceTicket(context.Background(), tgtFor(t), "nfs/host"); !errors.Is(err, boom) || !strings.Contains(err.Error(), "no KDC answered") {
		t.Errorf("TGS: %v", err)
	}
	if _, err := c.TGTWithPassword(context.Background(), "alice", "alicepw"); !errors.Is(err, boom) {
		t.Errorf("AS: %v", err)
	}
}

// The checks that a type the configuration allows still has to be one the
// crypto library knows: both the AS key derivation and the TGS checksum say so.
func TestUnknownCryptoType(t *testing.T) {
	c := fakeClient(t, &fakeKDC{}, nil)
	c.cfg.AllowedETypes = []int32{99}
	_, err := c.replyKey(PrincipalName{Realm: testRealm, Name: []string{"alice"}}, asSecret{password: "pw"}, hints{etype: 99}, 0)
	if err == nil || !strings.Contains(err.Error(), "encryption type 99") || !errors.Is(err, ErrClient) {
		t.Errorf("replyKey: %v", err)
	}
	tgt := tgtFor(t)
	_, err = c.tgsReq(tgt, messagesTicket(t, tgt), types.EncryptionKey{KeyType: 99, KeyValue: pattern(32, 1)},
		PrincipalName{Realm: testRealm, Name: []string{"nfs", "host"}}, 5)
	if err == nil || !strings.Contains(err.Error(), "TGT key type 99") || !errors.Is(err, ErrClient) {
		t.Errorf("tgsReq: %v", err)
	}
}

// PA-PW-SALT never overrides the salt of an ETYPE-INFO2 entry that named the
// type but no salt: the type was decided there.
func TestReadHintsKeepsTheDecidedType(t *testing.T) {
	c := fakeClient(t, &fakeKDC{}, nil)
	h, err := c.readHints(types.PADataSequence{
		etypeInfo2(t, types.ETypeInfo2Entry{EType: 18}),
		{PADataType: 3, PADataValue: []byte("pw")},
		infoPA(t, types.ETypeInfoEntry{EType: 17, Salt: []byte("x")}),
	})
	if err != nil || h.etype != 18 || h.hasSal || h.salt != "" {
		t.Errorf("%+v %v", h, err)
	}
}

// ---- wire ----

// A UDP dial that fails is the answer: the request is not repeated over TCP.
func TestRoundTripUDPFailureIsFinal(t *testing.T) {
	boom := errors.New("no route")
	var nets []string
	d := func(ctx context.Context, network, addr string) (net.Conn, error) {
		nets = append(nets, network)
		return nil, boom
	}
	if _, err := roundTrip(context.Background(), d, "x:88", []byte{1}, false); err != boom || strings.Join(nets, ",") != "udp" {
		t.Errorf("%v %v", err, nets)
	}
}

func TestUDPWriteAndReadErrors(t *testing.T) {
	ctx := context.Background()
	// the KDC hangs up before reading: the write fails
	_, err := udpExchange(ctx, pipeDial(func(c net.Conn) {}), "x", []byte{1})
	if err == nil || !strings.Contains(err.Error(), "closed pipe") {
		t.Errorf("write: %v", err)
	}
	// the KDC reads, then hangs up: the read fails
	_, err = udpExchange(ctx, pipeDial(func(c net.Conn) { io.ReadFull(c, make([]byte, 1)) }), "x", []byte{1})
	if err != io.EOF {
		t.Errorf("read: %v", err)
	}
	// and a datagram comes back whole
	got, err := udpExchange(ctx, pipeDial(func(c net.Conn) { io.ReadFull(c, make([]byte, 1)); c.Write([]byte{9, 8}) }), "x", []byte{1})
	if err != nil || string(got) != "\x09\x08" {
		t.Errorf("%v %v", got, err)
	}
}

func TestTCPWriteError(t *testing.T) {
	_, err := tcpExchange(context.Background(), pipeDial(func(c net.Conn) {}), "x", []byte{1})
	if err == nil || !strings.Contains(err.Error(), "closed pipe") {
		t.Errorf("write: %v", err)
	}
}

func messagesTicket(t *testing.T, tgt *Credential) messages.Ticket {
	t.Helper()
	var tk messages.Ticket
	if err := tk.Unmarshal(tgt.Ticket); err != nil {
		t.Fatal(err)
	}
	return tk
}
