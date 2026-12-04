package krb5

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/jcmturner/gokrb5/v8/gssapi"
)

// The text of a verifier's error reaches whoever sent the token. It must be
// the bare ErrBadMIC: nothing about the value the verifier expected.

func requireBare(t *testing.T, what string, err error, secret []byte) {
	t.Helper()
	if !errors.Is(err, ErrBadMIC) {
		t.Fatalf("%s: %v, want ErrBadMIC", what, err)
	}
	if err.Error() != ErrBadMIC.Error() {
		t.Errorf("%s: error text %q carries more than %q", what, err.Error(), ErrBadMIC.Error())
	}
	if errors.Unwrap(err) != nil {
		t.Errorf("%s: error wraps %v", what, errors.Unwrap(err))
	}
	if h := hex.EncodeToString(secret); len(secret) > 0 && strings.Contains(strings.ToLower(err.Error()), h) {
		t.Errorf("%s: error text holds the computed checksum", what)
	}
}

func TestVerifierErrorsAreBare(t *testing.T) {
	c := testContext(t)
	msg := []byte("a message")

	good := initiatorMIC(t, c, msg)
	bad := append([]byte(nil), good...)
	for i := 16; i < len(bad); i++ {
		bad[i] = 0
	}
	requireBare(t, "VerifyMIC mismatch", c.VerifyMIC(msg, bad), good[16:])
	requireBare(t, "VerifyMIC short", c.VerifyMIC(msg, good[:5]), nil)

	wt, err := gssapi.NewInitiatorWrapToken(msg, c.key)
	if err != nil {
		t.Fatal(err)
	}
	wgood, err := wt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	const ec = 12 // the AES-SHA1 checksum length gokrb5 appends
	wbad := append([]byte(nil), wgood...)
	for i := len(wbad) - ec; i < len(wbad); i++ {
		wbad[i] = 0
	}
	if bytes.Equal(wbad, wgood) {
		t.Fatal("the corrupted wrap token equals the good one")
	}
	_, err = c.Unwrap(wbad)
	requireBare(t, "Unwrap mismatch", err, wgood[len(wgood)-ec:])
	_, err = c.Unwrap(wgood[:5])
	requireBare(t, "Unwrap short", err, nil)

	sealed := sealAsInitiator(t, c, msg, 0)
	sbad := append([]byte(nil), sealed...)
	sbad[len(sbad)-1] ^= 0xff
	_, err = c.Unseal(sbad)
	requireBare(t, "Unseal corrupted", err, nil)
}
