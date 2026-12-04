package krb5

import (
	"bytes"
	"context"
	"errors"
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

func TestDERComplete(t *testing.T) {
	long := func(n int) []byte { return bytes.Repeat([]byte{7}, n) }
	cases := []struct {
		name string
		in   []byte
		want bool
	}{
		{"empty", nil, false},
		{"one byte", []byte{0x61}, false},
		{"not a Ticket tag", []byte{0x62, 0x00}, false},
		{"universal tag", []byte{0x30, 0x00}, false},
		{"empty element", []byte{0x61, 0x00}, true},
		{"short form", append([]byte{0x61, 0x03}, long(3)...), true},
		{"short form, trailing byte", append([]byte{0x61, 0x03}, long(4)...), false},
		{"short form, truncated", append([]byte{0x61, 0x03}, long(2)...), false},
		{"indefinite length", []byte{0x61, 0x80, 0, 0}, false},
		{"four length octets", append([]byte{0x61, 0x84, 0, 0, 0, 1}, long(1)...), false},
		{"length octets cut off", []byte{0x61, 0x82, 0x01}, false},
		{"one length octet", append([]byte{0x61, 0x81, 200}, long(200)...), true},
		{"two length octets", append([]byte{0x61, 0x82, 0x01, 0x00}, long(256)...), true},
		{"three length octets", append([]byte{0x61, 0x83, 0x01, 0x00, 0x00}, long(65536)...), true},
		{"three length octets, short body", append([]byte{0x61, 0x83, 0x01, 0x00, 0x00}, long(65535)...), false},
	}
	for _, c := range cases {
		if got := derComplete(c.in); got != c.want {
			t.Errorf("%s: derComplete = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestEncodeAPReqReportsAMarshalFailure(t *testing.T) {
	old := marshalASN1
	marshalASN1 = func(any) ([]byte, error) { return nil, errors.New("boom") }
	defer func() { marshalASN1 = old }()
	if _, err := encodeAPReq([]byte{0x61, 0x00}, &messages.APReq{}); err == nil {
		t.Fatal("a failing encoder was not reported")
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
