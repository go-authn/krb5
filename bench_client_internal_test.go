package krb5

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"
)

// These benchmarks compare the client with gokrb5's on the same in-process
// KDC (loopback, so the KDC's own work is in both numbers and the network is
// not). Run single core, interleaved: -cpu 1 -count N.
//
// NOT like for like on the AP-REQ: our authenticator carries a fresh subkey
// (RFC 4121 section 2 lets the initiator assert one; MIT does) and gokrb5's
// spnego.NewKRB5TokenAPREQ builds its authenticator without one (gokrb5
// v8.4.4 spnego/krb5Token.go:164-202), so ours does more work. Both flow
// benchmarks keep client construction off the clock (ours is built once;
// gokrb5's client caches tickets, so a fresh one is built per pass, with the
// timer stopped) so every pass runs the AS and TGS exchanges.

func gokrb5Client(b *testing.B, f *kdcFixture) *client.Client {
	b.Helper()
	host, port, _ := strings.Cut(f.addr, ":")
	if _, err := strconv.Atoi(port); err != nil {
		b.Fatal(err)
	}
	cfg := config.New()
	cfg.LibDefaults.DefaultRealm = testRealm
	cfg.LibDefaults.DNSLookupKDC = false
	cfg.LibDefaults.UDPPreferenceLimit = 1 // TCP: one connection per exchange, as the fixture serves both
	cfg.Realms = []config.Realm{{Realm: testRealm, KDC: []string{host + ":" + port}}}
	return client.NewWithPassword("alice", testRealm, "alicepw", cfg, client.DisablePAFXFAST(true))
}

// BenchmarkAPReqOurs builds the AP-REQ token from a service ticket: no network.
func BenchmarkAPReqOurs(b *testing.B) {
	f := startKDC(b)
	c := f.client(b, nil)
	tgt, err := c.TGTWithPassword(context.Background(), "alice", "alicepw")
	if err != nil {
		b.Fatal(err)
	}
	svc, err := c.ServiceTicket(context.Background(), tgt, "nfs/localhost")
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		in, err := c.Initiate(svc)
		if err != nil || len(in.Token()) == 0 {
			b.Fatal(err)
		}
	}
}

func BenchmarkAPReqGokrb5(b *testing.B) {
	f := startKDC(b)
	cl := gokrb5Client(b, f)
	if err := cl.Login(); err != nil {
		b.Fatal(err)
	}
	tkt, key, err := cl.GetServiceTicket("nfs/localhost")
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tok, err := spnego.NewKRB5TokenAPREQ(cl, tkt, key, []int{gssapi.ContextFlagMutual, gssapi.ContextFlagConf, gssapi.ContextFlagInteg}, []int{2})
		if err != nil {
			b.Fatal(err)
		}
		if _, err := tok.Marshal(); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkFlowOurs is AS (password) + TGS + AP-REQ against the loopback KDC.
func BenchmarkFlowOurs(b *testing.B) {
	f := startKDC(b)
	c := f.client(b, nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tgt, err := c.TGTWithPassword(context.Background(), "alice", "alicepw")
		if err != nil {
			b.Fatal(err)
		}
		svc, err := c.ServiceTicket(context.Background(), tgt, "nfs/localhost")
		if err != nil {
			b.Fatal(err)
		}
		if _, err := c.Initiate(svc); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFlowGokrb5(b *testing.B) {
	f := startKDC(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// A gokrb5 client holds its ticket cache and Destroy leaves it unusable,
		// so each pass needs a fresh one; its construction is off the clock.
		b.StopTimer()
		cl := gokrb5Client(b, f)
		b.StartTimer()
		if err := cl.Login(); err != nil {
			b.Fatal(err)
		}
		var tkt messages.Ticket
		var key types.EncryptionKey
		var err error
		if tkt, key, err = cl.GetServiceTicket("nfs/localhost"); err != nil {
			b.Fatal(err)
		}
		tok, err := spnego.NewKRB5TokenAPREQ(cl, tkt, key, []int{gssapi.ContextFlagMutual, gssapi.ContextFlagConf, gssapi.ContextFlagInteg}, []int{2})
		if err != nil {
			b.Fatal(err)
		}
		if _, err := tok.Marshal(); err != nil {
			b.Fatal(err)
		}
		cl.Destroy()
	}
}
