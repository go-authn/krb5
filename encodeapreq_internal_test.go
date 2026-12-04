package krb5

import (
	"bytes"
	"context"
	"testing"

	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// TestInitiateAllocationBound guards the allocation count of building an
// AP-REQ (488 when measured; 701 for gokrb5's own, without a subkey). Counts
// are exact under load, so the bound is a real regression gate.
func TestInitiateAllocationBound(t *testing.T) {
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
	n := testing.AllocsPerRun(50, func() {
		if _, err := c.Initiate(svc); err != nil {
			t.Fatal(err)
		}
	})
	if n > 560 {
		t.Fatalf("Initiate allocates %.0f times, bound 560", n)
	}
}

// TestEncodeAPReqMatchesLibrary pins encodeAPReq to messages.APReq.Marshal on
// a ticket the KDC really issued.
func TestEncodeAPReqMatchesLibrary(t *testing.T) {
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
	var tkt messages.Ticket
	if err := tkt.Unmarshal(svc.Ticket); err != nil {
		t.Fatal(err)
	}
	sk := types.EncryptionKey{KeyType: svc.Key.EType, KeyValue: svc.Key.Value}
	ap, err := messages.NewAPReq(tkt, sk, types.Authenticator{})
	if err != nil {
		t.Fatal(err)
	}
	types.SetFlag(&ap.APOptions, flags.APOptionMutualRequired)
	want, err := ap.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := encodeAPReq(svc.Ticket, &ap)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("encodeAPReq differs from APReq.Marshal:\n got %x\nwant %x", got, want)
	}
	// A ticket with trailing bytes is not one DER element: the library path.
	padded := append(append([]byte{}, svc.Ticket...), 0)
	if got, err := encodeAPReq(padded, &ap); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("fallback differs: %v", err)
	}
}
