package krb5

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/crypto/etype"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

var t0 = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

// repFixture builds an AS-REP that passes every check of Client.finish; each
// test breaks exactly one thing and asserts the refusal's text.
type repFixture struct {
	c      *Client
	key    types.EncryptionKey
	cname  PrincipalName
	sname  PrincipalName
	nonce  int
	rep    messages.KDCRepFields
	ep     messages.EncKDCRepPart
	usage  uint32
	msg    int
	reseal bool
}

func newRepFixture(t *testing.T) *repFixture {
	t.Helper()
	c, err := NewClient(ClientConfig{Realm: testRealm, KDCs: []string{"127.0.0.1"}, Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	cname := PrincipalName{Realm: testRealm, Name: []string{"alice"}, NameType: 1}
	sname := PrincipalName{Realm: testRealm, Name: []string{"krbtgt", testRealm}, NameType: 2}
	f := &repFixture{
		c: c, cname: cname, sname: sname, nonce: 4242, usage: keyusage.AS_REP_ENCPART, msg: msgtype.KRB_AS_REP, reseal: true,
		key: types.EncryptionKey{KeyType: 18, KeyValue: pattern(32, 1)},
	}
	f.ep = messages.EncKDCRepPart{
		Key:       types.EncryptionKey{KeyType: 18, KeyValue: pattern(32, 7)},
		Nonce:     f.nonce,
		Flags:     types.NewKrbFlags(),
		AuthTime:  t0.Add(-time.Minute),
		StartTime: t0.Add(-time.Minute),
		EndTime:   t0.Add(9 * time.Hour),
		SRealm:    testRealm,
		SName:     sname.wire(),
	}
	f.rep = messages.KDCRepFields{
		PVNO: 5, MsgType: msgtype.KRB_AS_REP, CRealm: testRealm, CName: cname.wire(),
		Ticket: messages.Ticket{
			TktVNO: 5, Realm: testRealm, SName: sname.wire(),
			EncPart: types.EncryptedData{EType: 18, Cipher: pattern(60, 3)},
		},
	}
	return f
}

func sealFor(key types.EncryptionKey, plain []byte, usage uint32) (types.EncryptedData, error) {
	return crypto.GetEncryptedData(plain, key, usage, 0)
}

func cryptoEtype(id int32) (etype.EType, error) { return crypto.GetEtype(id) }

func decryptFor(key types.EncryptionKey, ed types.EncryptedData, usage uint32) ([]byte, error) {
	return crypto.DecryptEncPart(ed, key, usage)
}

func pattern(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return b
}

func (f *repFixture) run(t *testing.T) (*Credential, error) {
	t.Helper()
	if f.reseal {
		plain, err := f.ep.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		ed, err := sealFor(f.key, plain, f.usage)
		if err != nil {
			t.Fatal(err)
		}
		f.rep.EncPart = ed
	}
	return f.c.finish(&f.rep, f.msg, f.key, f.usage, f.cname, f.sname, f.nonce)
}

func TestFinishAcceptsAGoodReply(t *testing.T) {
	f := newRepFixture(t)
	cr, err := f.run(t)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Client.String() != "alice@"+testRealm || cr.Server.String() != f.sname.String() ||
		cr.Key.EType != 18 || string(cr.Key.Value) != string(pattern(32, 7)) ||
		!cr.StartTime.Equal(t0.Add(-time.Minute)) || !cr.EndTime.Equal(t0.Add(9*time.Hour)) || len(cr.Ticket) == 0 {
		t.Fatalf("credential %+v", cr)
	}
	// no start time: authtime stands in for it
	f = newRepFixture(t)
	f.ep.StartTime = time.Time{}
	cr, err = f.run(t)
	if err != nil || !cr.StartTime.Equal(f.ep.AuthTime) {
		t.Fatalf("zero start: %v %v", cr, err)
	}
	// flags are carried as the 32-bit word
	f = newRepFixture(t)
	types.SetFlag(&f.ep.Flags, 1) // forwardable
	if cr, err = f.run(t); err != nil || cr.TicketFlags != 0x40000000 {
		t.Fatalf("flags: %v %#x", err, cr.TicketFlags)
	}
	// skew is a bound, not a wall: just inside it passes
	f = newRepFixture(t)
	f.ep.StartTime = t0.Add(DefaultMaxSkew - time.Second)
	f.ep.EndTime = f.ep.StartTime.Add(time.Hour)
	if _, err = f.run(t); err != nil {
		t.Fatalf("start inside the skew: %v", err)
	}
	f = newRepFixture(t)
	f.ep.StartTime = t0.Add(-2 * time.Hour)
	f.ep.EndTime = t0.Add(-DefaultMaxSkew + time.Second)
	if _, err = f.run(t); err != nil {
		t.Fatalf("end inside the skew: %v", err)
	}
}

func TestFinishRefusals(t *testing.T) {
	bad := func(name, want string, mut func(*repFixture)) {
		t.Run(name, func(t *testing.T) {
			f := newRepFixture(t)
			mut(f)
			cr, err := f.run(t)
			if err == nil {
				t.Fatalf("accepted: %+v", cr)
			}
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q does not contain %q", err, want)
			}
		})
	}
	bad("pvno", "pvno 4", func(f *repFixture) { f.rep.PVNO = 4 })
	bad("message type", "type 13", func(f *repFixture) { f.rep.MsgType = msgtype.KRB_TGS_REP })
	bad("enc part etype differs from the key", "sealed with type 17, the key is type 18", func(f *repFixture) {
		f.reseal = false
		f.rep.EncPart = types.EncryptedData{EType: 17, Cipher: pattern(60, 1)}
	})
	bad("enc part etype not allowed", "sealed with type 23, which is not allowed", func(f *repFixture) {
		f.reseal = false
		f.key.KeyType = 23
		f.rep.EncPart = types.EncryptedData{EType: 23, Cipher: pattern(60, 1)}
	})
	bad("cipher too short", "needs", func(f *repFixture) {
		f.reseal = false
		f.rep.EncPart = types.EncryptedData{EType: 18, Cipher: pattern(3, 1)}
	})
	bad("wrong key", "cannot decrypt the KDC reply", func(f *repFixture) {
		f.run(t) // seal under the right key
		f.reseal = false
		f.key.KeyValue = pattern(32, 99)
	})
	bad("wrong key usage", "cannot decrypt the KDC reply", func(f *repFixture) {
		f.run(t)
		f.reseal = false
		f.usage = keyusage.TGS_REP_ENCPART_SESSION_KEY
	})
	bad("plaintext is not an EncKDCRepPart", "EncKDCRepPart", func(f *repFixture) {
		f.reseal = false
		ed, err := sealFor(f.key, []byte("not asn.1 at all"), f.usage)
		if err != nil {
			t.Fatal(err)
		}
		f.rep.EncPart = ed
	})
	bad("nonce", "reply nonce 1, asked 4242", func(f *repFixture) { f.ep.Nonce = 1 })
	bad("client realm", "OTHER.REALM", func(f *repFixture) { f.rep.CRealm = "OTHER.REALM" })
	bad("client name", "bob@", func(f *repFixture) { f.rep.CName = types.PrincipalName{NameType: 1, NameString: []string{"bob"}} })
	bad("service realm", "OTHER.REALM", func(f *repFixture) { f.ep.SRealm = "OTHER.REALM" })
	bad("service name", "reply is for service krbtgt/OTHER", func(f *repFixture) {
		f.ep.SName = types.PrincipalName{NameType: 2, NameString: []string{"krbtgt", "OTHER"}}
	})
	bad("ticket realm", "ticket is addressed to", func(f *repFixture) { f.rep.Ticket.Realm = "OTHER.REALM" })
	bad("ticket name", "ticket is addressed to nfs/host", func(f *repFixture) {
		f.rep.Ticket.SName = types.PrincipalName{NameType: 2, NameString: []string{"nfs", "host"}}
	})
	bad("session key etype", "session key of type 23, 16 bytes", func(f *repFixture) {
		f.ep.Key = types.EncryptionKey{KeyType: 23, KeyValue: pattern(16, 1)}
	})
	bad("session key size", "session key of type 18, 16 bytes", func(f *repFixture) {
		f.ep.Key = types.EncryptionKey{KeyType: 18, KeyValue: pattern(16, 1)}
	})
	bad("ticket etype", "ticket is sealed with type 23", func(f *repFixture) { f.rep.Ticket.EncPart.EType = 23 })
	bad("no end time", "before it starts", func(f *repFixture) { f.ep.EndTime = time.Time{} })
	bad("end before start", "before it starts", func(f *repFixture) { f.ep.EndTime = f.ep.StartTime.Add(-time.Second) })
	bad("end equals start", "before it starts", func(f *repFixture) { f.ep.EndTime = f.ep.StartTime })
	bad("postdated", "ahead of the clock", func(f *repFixture) {
		f.ep.StartTime = t0.Add(DefaultMaxSkew + time.Second)
		f.ep.EndTime = f.ep.StartTime.Add(time.Hour)
	})
	bad("expired", "before the clock", func(f *repFixture) {
		f.ep.StartTime = t0.Add(-3 * time.Hour)
		f.ep.EndTime = t0.Add(-DefaultMaxSkew)
	})
}

// The session key allow-list follows the client's configuration, not a
// constant: with 17 only, an 18 key is refused and a 17 key (16 bytes) is not.
func TestFinishFollowsTheAllowList(t *testing.T) {
	f := newRepFixture(t)
	f.c.cfg.AllowedETypes = []int32{17}
	f.key = types.EncryptionKey{KeyType: 17, KeyValue: pattern(16, 1)}
	f.rep.Ticket.EncPart.EType = 17
	f.ep.Key = types.EncryptionKey{KeyType: 17, KeyValue: pattern(16, 5)}
	if _, err := f.run(t); err != nil {
		t.Fatalf("a type 17 reply with 17 allowed: %v", err)
	}
	f.ep.Key = types.EncryptionKey{KeyType: 18, KeyValue: pattern(32, 5)}
	if _, err := f.run(t); err == nil || !strings.Contains(err.Error(), "session key of type 18") {
		t.Fatalf("a type 18 session key with only 17 allowed: %v", err)
	}
}

func TestFinishErrorsAreClientRefusals(t *testing.T) {
	f := newRepFixture(t)
	f.ep.Nonce = 9
	_, err := f.run(t)
	if !errors.Is(err, ErrClient) {
		t.Fatalf("%v is not ErrClient", err)
	}
	f = newRepFixture(t)
	f.rep.PVNO = 3
	if _, err = f.run(t); !errors.Is(err, ErrMalformed) {
		t.Fatalf("%v is not ErrMalformed", err)
	}
}

func TestKeySize(t *testing.T) {
	for et, want := range map[int32]int{17: 16, 18: 32, 19: 16, 20: 32, 23: 16, 99: -1} {
		if got := keySize(et); got != want {
			t.Errorf("keySize(%d) = %d, want %d", et, got, want)
		}
	}
}
