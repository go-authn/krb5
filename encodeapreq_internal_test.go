package krb5

import (
	"bytes"
	"context"
	stdasn1 "encoding/asn1"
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

// TestEncodeAPReqForwardsTheTicketVerbatim pins the wire change of v0.6.1: a
// ticket the library decodes but would encode differently (an extra element
// inside the SEQUENCE) goes out exactly as received, not canonicalised.
func TestEncodeAPReqForwardsTheTicketVerbatim(t *testing.T) {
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
	var outer, inner stdasn1.RawValue
	if _, err := stdasn1.Unmarshal(svc.Ticket, &outer); err != nil {
		t.Fatal(err)
	}
	if _, err := stdasn1.Unmarshal(outer.Bytes, &inner); err != nil {
		t.Fatal(err)
	}
	extra := []byte{0xa9, 0x03, 0x02, 0x01, 0x00}
	odd := derTLV(nil, 0x61, derTLV(nil, 0x30, append(append([]byte{}, inner.Bytes...), extra...)))
	var tkt messages.Ticket
	if err := tkt.Unmarshal(odd); err != nil {
		t.Fatalf("the library refuses the extra element, so the shape no longer exercises the pass-through: %v", err)
	}
	sk := types.EncryptionKey{KeyType: svc.Key.EType, KeyValue: svc.Key.Value}
	ap, err := messages.NewAPReq(tkt, sk, types.Authenticator{})
	if err != nil {
		t.Fatal(err)
	}
	lib, err := ap.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := encodeAPReq(odd, &ap)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got, odd) {
		t.Fatal("the ticket was not forwarded byte for byte")
	}
	if bytes.Equal(got, lib) {
		t.Fatal("expected the library to canonicalise this ticket; the shape no longer exercises the pass-through")
	}
}

// FuzzEncodeAPReq: whatever ticket bytes the credential cache holds,
// encodeAPReq does not panic; a complete DER element comes out as one AP-REQ
// (APPLICATION 14) carrying the ticket verbatim, anything else is the
// library's answer.
func FuzzEncodeAPReq(f *testing.F) {
	for _, s := range [][]byte{
		nil, {0x61}, {0x61, 0x00}, {0x62, 0x00}, {0x61, 0x00, 0x00},
		{0x61, 0x05, 0x30, 0x03, 0xa9, 0x01, 0x00},
		derTLV(nil, 0x61, derTLV(nil, 0x30, bytes.Repeat([]byte{1}, 200))),
		derTLV(nil, 0x61, derTLV(nil, 0x30, bytes.Repeat([]byte{1}, 70000))),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, ticket []byte) {
		ap := messages.APReq{
			PVNO:                   5,
			MsgType:                14,
			APOptions:              types.NewKrbFlags(),
			EncryptedAuthenticator: types.EncryptedData{EType: 18, Cipher: []byte{1, 2, 3}},
		}
		types.SetFlag(&ap.APOptions, flags.APOptionMutualRequired)
		got, err := encodeAPReq(ticket, &ap)
		if !derComplete(ticket) {
			want, werr := ap.Marshal()
			if (err == nil) != (werr == nil) || !bytes.Equal(got, want) {
				t.Fatalf("not a complete element, but the library's answer was not returned")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		var rv stdasn1.RawValue
		rest, uerr := stdasn1.Unmarshal(got, &rv)
		if uerr != nil || len(rest) != 0 || rv.Class != stdasn1.ClassApplication || rv.Tag != 14 {
			t.Fatalf("output is not one AP-REQ element: %v", uerr)
		}
		var seq stdasn1.RawValue
		if _, err := stdasn1.Unmarshal(rv.Bytes, &seq); err != nil {
			t.Fatalf("no SEQUENCE inside the AP-REQ: %v", err)
		}
		body := seq.Bytes
		for tag := 0; tag < 5; tag++ {
			var el stdasn1.RawValue
			if body, err = stdasn1.Unmarshal(body, &el); err != nil || el.Class != stdasn1.ClassContextSpecific || el.Tag != tag {
				t.Fatalf("field [%d] missing or misplaced: %v", tag, err)
			}
			if tag == 3 && !bytes.Equal(el.Bytes, ticket) {
				t.Fatal("the ticket field is not the ticket verbatim")
			}
			if tag == 4 && len(el.Bytes) == 0 {
				t.Fatal("the authenticator is missing")
			}
		}
		if len(body) != 0 {
			t.Fatal("bytes after the five AP-REQ fields")
		}
	})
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
