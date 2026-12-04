package krb5

import (
	"bytes"
	"testing"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/asn1tools"
)

// TestWrapTokenMatchesReference pins wrapToken to the straightforward framing
// (marshal the OID, append, AddASNAppTag) across every DER length form.
func TestWrapTokenMatchesReference(t *testing.T) {
	for _, mech := range []asn1.ObjectIdentifier{mechKRB5, mechMSKRB5, {1, 2, 3, 4}} {
		for _, n := range []int{0, 1, 100, 124, 125, 126, 300, 70000, 1 << 24} {
			msg := bytes.Repeat([]byte{0xa5}, n)
			oid, err := asn1.Marshal(mech)
			if err != nil {
				t.Fatal(err)
			}
			want := asn1tools.AddASNAppTag(append(append(oid, 0x01, 0x00), msg...), 0)
			if got := wrapToken(mech, [2]byte{1, 0}, msg); !bytes.Equal(got, want) {
				t.Fatalf("mech %v, %d bytes: framing differs", mech, n)
			}
		}
	}
}
