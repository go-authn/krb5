package krb5

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-authn/directory"
	"github.com/go-authn/kdc"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

const testRealm = "KRB5.TEST"

type onePerson struct{ id *directory.Identity }

func (o onePerson) Identities() ([]*directory.Identity, error) {
	return []*directory.Identity{o.id}, nil
}
func (o onePerson) Describe() string                 { return "one person" }
func (o onePerson) Members(string) ([]string, error) { return nil, nil }

// kdcFixture is a go-authn/kdc server on a loopback UDP+TCP port pair, with
// alice/alicepw and the service nfs/localhost.
type kdcFixture struct {
	addr    string
	svcKT   *keytab.Keytab
	udpHits atomic.Int32
}

func startKDC(t testing.TB) *kdcFixture {
	t.Helper()
	kt := keytab.New()
	for _, p := range []string{"krbtgt/" + testRealm, "nfs/localhost"} {
		if err := kt.AddEntry(p, testRealm, "a key nobody types", time.Now(), 2, 18); err != nil {
			t.Fatal(err)
		}
	}
	srv, err := kdc.New(kdc.Config{
		Realm:                  testRealm,
		People:                 onePerson{directory.NewIdentity("alice", directory.WithPassword("alicepw"))},
		Services:               kt,
		AllowPasswordDerivedAS: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// The KDC listens on one port for both UDP and TCP. Ask the OS for the
	// TCP port first, then bind UDP to the same number: on Windows the
	// UDP allocator hands out sequential ports, so a UDP-first loop can
	// land all its attempts inside one TCP excluded port range (netsh int
	// ipv4 show excludedportrange) and fail every time with WSAEACCES.
	// An ephemeral TCP port is never inside an excluded TCP range.
	var pc net.PacketConn
	var ln net.Listener
	for i := 0; i < 50; i++ {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		pc, err = net.ListenPacket("udp", ln.Addr().String())
		if err == nil {
			break
		}
		ln.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeUDP(pc)
	go srv.ServeTCP(ln)
	t.Cleanup(func() { srv.Close(); pc.Close(); ln.Close() })
	return &kdcFixture{addr: pc.LocalAddr().String(), svcKT: kt}
}

func (f *kdcFixture) client(t testing.TB, mod func(*ClientConfig)) *Client {
	t.Helper()
	cfg := ClientConfig{Realm: testRealm, KDCs: []string{f.addr}, Timeout: 5 * time.Second}
	if mod != nil {
		mod(&cfg)
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func aliceKeytab(t testing.TB, etype int32) *KeytabFile {
	t.Helper()
	et, err := crypto.GetEtype(etype)
	if err != nil {
		t.Fatal(err)
	}
	k, err := et.StringToKey("alicepw", testRealm+"alice", et.GetDefaultStringToKeyParams())
	if err != nil {
		t.Fatal(err)
	}
	return &KeytabFile{Entries: []KeytabEntry{{
		Principal: PrincipalName{Realm: testRealm, Name: []string{"alice"}, NameType: 1},
		KVNO:      1,
		Key:       Key{EType: etype, Value: k},
	}}}
}

func checkTGT(t *testing.T, tgt *Credential) {
	t.Helper()
	if tgt.Client.String() != "alice@"+testRealm || tgt.Server.String() != "krbtgt/"+testRealm+"@"+testRealm {
		t.Fatalf("TGT %s for %s", tgt.Server, tgt.Client)
	}
	if tgt.Key.EType != 18 || len(tgt.Key.Value) != 32 || len(tgt.Ticket) == 0 {
		t.Fatalf("TGT key %d/%d ticket %d bytes", tgt.Key.EType, len(tgt.Key.Value), len(tgt.Ticket))
	}
	if !tgt.EndTime.After(time.Now()) || tgt.TicketFlags == 0 {
		t.Fatalf("TGT times/flags: end %s flags %#x", tgt.EndTime, tgt.TicketFlags)
	}
}

func TestClientASAndTGS(t *testing.T) {
	f := startKDC(t)
	c := f.client(t, nil)
	ctx := context.Background()

	for name, get := range map[string]func() (*Credential, error){
		"password":      func() (*Credential, error) { return c.TGTWithPassword(ctx, "alice", "alicepw") },
		"keytab aes256": func() (*Credential, error) { return c.TGTWithKeytab(ctx, "alice@"+testRealm, aliceKeytab(t, 18)) },
	} {
		t.Run(name, func(t *testing.T) {
			tgt, err := get()
			if err != nil {
				t.Fatal(err)
			}
			checkTGT(t, tgt)
			svc, err := c.ServiceTicket(ctx, tgt, "nfs/localhost")
			if err != nil {
				t.Fatal(err)
			}
			if svc.Server.String() != "nfs/localhost@"+testRealm || svc.Client.String() != tgt.Client.String() {
				t.Fatalf("service ticket %s for %s", svc.Server, svc.Client)
			}
			// The ticket is a real one: the service's own key opens it, and what is
			// inside is the session key the client was given.
			var tk messages.Ticket
			if err := tk.Unmarshal(svc.Ticket); err != nil {
				t.Fatal(err)
			}
			if err := tk.DecryptEncPart(f.svcKT, nil); err != nil {
				t.Fatalf("the service key cannot open the ticket: %v", err)
			}
			if k := tk.DecryptedEncPart.Key; k.KeyType != svc.Key.EType || string(k.KeyValue) != string(svc.Key.Value) {
				t.Fatal("session key in the ticket differs from the credential's")
			}
			if tk.DecryptedEncPart.CName.PrincipalNameString() != "alice" {
				t.Fatalf("ticket names %q", tk.DecryptedEncPart.CName.PrincipalNameString())
			}
		})
	}
}

func TestClientASEveryEtype(t *testing.T) {
	f := startKDC(t)
	// go-authn/kdc issues only type 18; the offer decides the outcome.
	for _, tc := range []struct {
		offer []int32
		code  int32 // 0: a TGT
	}{
		{[]int32{18}, 0}, {[]int32{17, 18}, 0}, {[]int32{20, 19, 18}, 0},
		{[]int32{17}, 14}, {[]int32{19, 20}, 14},
	} {
		c := f.client(t, func(cfg *ClientConfig) { cfg.AllowedETypes = tc.offer })
		tgt, err := c.TGTWithPassword(context.Background(), "alice", "alicepw")
		var ke *KDCError
		switch {
		case tc.code == 0 && err != nil:
			t.Errorf("offer %v: %v", tc.offer, err)
		case tc.code == 0 && tgt.Key.EType != 18:
			t.Errorf("offer %v: session key type %d", tc.offer, tgt.Key.EType)
		case tc.code != 0 && (!errors.As(err, &ke) || ke.Code != tc.code):
			t.Errorf("offer %v: %v, want KDC error %d", tc.offer, err, tc.code)
		}
	}
}

func TestClientWrongPasswordAndUnknownPrincipal(t *testing.T) {
	f := startKDC(t)
	c := f.client(t, nil)
	_, err := c.TGTWithPassword(context.Background(), "alice", "not-the-password")
	var ke *KDCError
	if !errors.As(err, &ke) && !errors.Is(err, ErrRejected) {
		t.Fatalf("wrong password: %v", err)
	}
	_, err = c.TGTWithPassword(context.Background(), "nobody", "x")
	if !errors.As(err, &ke) || ke.Code != 6 {
		t.Fatalf("unknown principal: %v", err)
	}
}

// A client whose clock is an hour off is refused by the KDC (go-authn/kdc says
// PREAUTH_FAILED with the clock named; MIT says SKEW), and the KDC's own clock
// reading comes back in the error.
func TestClientSkew(t *testing.T) {
	f := startKDC(t)
	c := f.client(t, func(cfg *ClientConfig) { cfg.Now = func() time.Time { return time.Now().Add(-time.Hour) } })
	_, err := c.TGTWithPassword(context.Background(), "alice", "alicepw")
	var ke *KDCError
	if !errors.As(err, &ke) || (ke.Code != CodeSkew && ke.Code != CodePreauthFailed) || !strings.Contains(ke.Text, "clock") {
		t.Fatalf("skewed client: %v", err)
	}
	if d := time.Since(ke.ServerTime); d > time.Minute || d < -time.Minute {
		t.Fatalf("server time %s is not the KDC's now", ke.ServerTime)
	}
}

// udpTooBig answers every UDP datagram with KRB_ERR_RESPONSE_TOO_BIG and passes
// TCP through, which is what a KDC does for a reply that does not fit.
func TestClientTCPFallback(t *testing.T) {
	f := startKDC(t)
	var udp, tcp atomic.Int32
	tooBigErr := func() []byte {
		e := messages.NewKRBError(testPrincipal("krbtgt", testRealm), testRealm, CodeResponseTooBig, "")
		b, err := e.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}()
	c := f.client(t, func(cfg *ClientConfig) {
		cfg.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network == "udp" {
				udp.Add(1)
				return &cannedConn{reply: tooBigErr}, nil
			}
			tcp.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
	})
	tgt, err := c.TGTWithPassword(context.Background(), "alice", "alicepw")
	if err != nil {
		t.Fatal(err)
	}
	checkTGT(t, tgt)
	if udp.Load() != 2 || tcp.Load() != 2 {
		t.Fatalf("2 requests expected: udp %d tcp %d", udp.Load(), tcp.Load())
	}
	// TCPOnly never touches UDP.
	udp.Store(0)
	c = f.client(t, func(cfg *ClientConfig) {
		cfg.TCPOnly = true
		cfg.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network == "udp" {
				udp.Add(1)
			}
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
	})
	if _, err := c.TGTWithPassword(context.Background(), "alice", "alicepw"); err != nil || udp.Load() != 0 {
		t.Fatalf("TCPOnly: %v, udp %d", err, udp.Load())
	}
}

func TestClientNextKDCOnNetworkError(t *testing.T) {
	f := startKDC(t)
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.Addr().String()
	dead.Close() // nothing listens there now
	c := f.client(t, func(cfg *ClientConfig) { cfg.KDCs = []string{deadAddr, f.addr}; cfg.TCPOnly = true })
	if _, err := c.TGTWithPassword(context.Background(), "alice", "alicepw"); err != nil {
		t.Fatal(err)
	}
	c = f.client(t, func(cfg *ClientConfig) { cfg.KDCs = []string{deadAddr}; cfg.TCPOnly = true })
	if _, err := c.TGTWithPassword(context.Background(), "alice", "alicepw"); err == nil || !strings.Contains(err.Error(), "no KDC answered") {
		t.Fatalf("dead KDC: %v", err)
	}
}

func testPrincipal(parts ...string) types.PrincipalName {
	return types.PrincipalName{NameType: 2, NameString: parts}
}

// cannedConn is a UDP "connection" that returns one fixed datagram.
type cannedConn struct {
	net.Conn
	reply []byte
}

func (c *cannedConn) Write(b []byte) (int, error)        { return len(b), nil }
func (c *cannedConn) Read(b []byte) (int, error)         { return copy(b, c.reply), nil }
func (c *cannedConn) Close() error                       { return nil }
func (c *cannedConn) SetDeadline(t time.Time) error      { return nil }
func (c *cannedConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *cannedConn) SetWriteDeadline(t time.Time) error { return nil }
