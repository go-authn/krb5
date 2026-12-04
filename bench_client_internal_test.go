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
		cl := gokrb5Client(b, f)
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
