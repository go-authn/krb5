package krb5

import (
	"errors"
	"strings"
	"testing"

	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/types"
)

// The refusals of a Context are the bare ErrBadMIC in both roles: the text of a
// verifier's error is visible to the sender of the token.

func TestContextRefusalsAreBare(t *testing.T) {
	ictx, actx, _ := establish(t)
	short := []byte{1, 2, 3}
	for role, c := range map[string]*Context{"initiator": ictx, "acceptor": actx} {
		t.Run(role, func(t *testing.T) {
			var mt gssapi.MICToken
			if mt.Unmarshal(short, c.initiator) == nil {
				t.Fatal("gokrb5 accepted a 3-byte MIC token")
			}
			if err := c.VerifyMIC(nil, short); err != ErrBadMIC {
				t.Errorf("VerifyMIC: %v, want the bare ErrBadMIC", err)
			}
			var wt gssapi.WrapToken
			if wt.Unmarshal(short, c.initiator) == nil {
				t.Fatal("gokrb5 accepted a 3-byte wrap token")
			}
			if _, err := c.Unwrap(short); err != ErrBadMIC {
				t.Errorf("Unwrap: %v, want the bare ErrBadMIC", err)
			}
			// A token that parses but does not verify.
			good, err := c.MIC([]byte("m"))
			if err != nil {
				t.Fatal(err)
			}
			peer := ictx
			if c == ictx {
				peer = actx
			}
			if err := peer.VerifyMIC([]byte("other"), good); err != ErrBadMIC {
				t.Errorf("VerifyMIC mismatch: %v, want the bare ErrBadMIC", err)
			}
		})
	}
}

func TestSigningWithAKeyThatCannotSignIsAnError(t *testing.T) {
	c := &Context{key: types.EncryptionKey{KeyType: 99, KeyValue: make([]byte, 32)}}
	if tok, err := c.MIC([]byte("m")); err == nil || tok != nil || !strings.Contains(err.Error(), "signing") {
		t.Errorf("MIC: %q %v", tok, err)
	}
	if tok, err := c.Wrap([]byte("m")); err == nil || tok != nil || !strings.Contains(err.Error(), "wrapping") {
		t.Errorf("Wrap: %q %v", tok, err)
	}
}

func TestUnsealRefusesItsOwnTokenByName(t *testing.T) {
	ictx, actx, _ := establish(t)
	for role, c := range map[string]*Context{"initiator": ictx, "acceptor": actx} {
		sealed, err := c.Seal([]byte("mine"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Unseal(sealed); !errors.Is(err, ErrBadMIC) || !strings.Contains(err.Error(), "sent by this side") {
			t.Errorf("%s: %v", role, err)
		}
	}
}
