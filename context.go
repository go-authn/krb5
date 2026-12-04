package krb5

import (
	"errors"
	"fmt"
	"time"

	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/types"
)

// Context is one authenticated conversation with one client.
//
// It is created by [Acceptor.Accept] and holds the key that exchange
// established. Everything it signs or verifies is bound to that key, so a
// context is exactly as long-lived as the ticket behind it — see [Context.Expires].
//
// A Context is NOT safe for concurrent use.
type Context struct {
	principal string
	user      string
	realm     string
	key       types.EncryptionKey
	peerSeq   uint64
	expires   time.Time

	// initiator is true on the side that opened the context ([Client.Initiate]):
	// it signs with the initiator's key usages and reads the acceptor's.
	initiator bool
	// acceptorSubkey is true when the context key is a subkey the acceptor
	// asserted in its AP-REP; every token then says so (RFC 4121 §4.2.2).
	acceptorSubkey bool
}

// usages are the RFC 4121 §2 key usages of one side: what it signs and seals
// with, and what it checks the other side's tokens against.
type usages struct{ signOut, signIn, sealOut, sealIn uint32 }

func (c *Context) usages() usages {
	if c.initiator {
		return usages{keyusage.GSSAPI_INITIATOR_SIGN, keyusage.GSSAPI_ACCEPTOR_SIGN,
			keyusage.GSSAPI_INITIATOR_SEAL, keyusage.GSSAPI_ACCEPTOR_SEAL}
	}
	return usages{keyusage.GSSAPI_ACCEPTOR_SIGN, keyusage.GSSAPI_INITIATOR_SIGN,
		keyusage.GSSAPI_ACCEPTOR_SEAL, keyusage.GSSAPI_INITIATOR_SEAL}
}

// sentFlags are the flags this side's tokens carry, before Sealed.
func (c *Context) sentFlags() byte {
	var f byte
	if !c.initiator {
		f |= gssapi.MICTokenFlagSentByAcceptor
	}
	if c.acceptorSubkey {
		f |= gssapi.MICTokenFlagAcceptorSubkey
	}
	return f
}

// Principal is who the client proved itself to be, in full Kerberos spelling
// ("alice@EXAMPLE.ORG").
//
// This is an authenticated answer, which is the whole point of the exchange:
// unlike an AUTH_UNIX uid or an SMB username, the client could not have
// produced it without holding the key.
func (c *Context) Principal() string { return c.principal }

// User is the principal without its realm, and Realm is the realm alone.
//
// Mapping a principal onto a local account is the CALLER's decision and a
// policy question, not a string operation: alice@EXAMPLE.ORG and
// alice@PARTNER.ORG are different people who both answer to "alice".
func (c *Context) User() string  { return c.user }
func (c *Context) Realm() string { return c.realm }

// Expires is when the ticket behind this context stops being valid. A server
// holding long-lived connections should stop honouring a context past it.
func (c *Context) Expires() time.Time { return c.expires }

// SessionKey is a copy of the context key: the subkey the client put in its
// authenticator, or the ticket's session key when it sent none (RFC 4121
// §4.2.2 / §4.3). Protocols that derive their own keys from the GSS-API one
// need it -- [MS-SMB2] 3.3.5.5.3 takes Session.SessionKey from its first 16
// bytes and derives the signing and encryption keys from that.
//
// ⛔ It is a SECRET: whoever holds it can sign and seal as either side for as
// long as the ticket lasts. Never log it, put it in an error, or keep it past
// [Context.Expires]. Each call returns a fresh copy, so overwriting it does not
// touch the context.
func (c *Context) SessionKey() []byte { return append([]byte(nil), c.key.KeyValue...) }

// SessionKeyType is the encryption type of [Context.SessionKey] (RFC 3961
// numbers: 17 and 18 for AES128 and AES256 CTS-HMAC-SHA1-96, 23 for RC4-HMAC).
func (c *Context) SessionKeyType() int32 { return c.key.KeyType }

// PeerSequence is the sequence number the client started at, from its
// authenticator. Protocols that carry their own sequence — RPCSEC_GSS does —
// check messages against it.
func (c *Context) PeerSequence() uint64 { return c.peerSeq }

// ErrBadMIC reports a message whose signature does not match. It is the only
// answer VerifyMIC, Unwrap and Unseal give once a token has the shape of one
// and the key is involved: which of the length, the header or the checksum
// disagreed is not a sender's business. Unseal also names a token that is too
// short to hold a header, one that is not a wrap token, and one that is not
// sealed; none of those depends on the key.
var ErrBadMIC = errors.New("krb5: bad message signature")

// VerifyMIC checks that msg was signed by the client on this context.
//
// The signature is over msg and the token header together, so a token lifted
// from one message will not verify against another.
func (c *Context) VerifyMIC(msg, token []byte) error {
	var mt gssapi.MICToken
	// Verifier errors are never wrapped: the text of a verifier's error is
	// attacker-visible, and must say nothing about the expected value.
	// One condition: a token that does not parse and one that does not verify
	// are the same answer, so they are one refusal.
	mt.Payload = msg // Unmarshal leaves the payload alone
	if mt.Unmarshal(token, c.initiator) != nil || !micVerifies(&mt, c.key, c.usages().signIn) {
		return ErrBadMIC
	}
	return nil
}

// MIC signs msg in this side's role (acceptor or initiator) and returns the
// token to send to the peer.
//
// The key usage differs from the one [Context.VerifyMIC] checks: an acceptor
// signs with 23 and verifies with 25, an initiator the reverse (RFC 4121 §2).
// That asymmetry is what stops a token this side produced from being replayed
// back at it as though the peer had signed it.
func (c *Context) MIC(msg []byte) ([]byte, error) {
	mt := gssapi.MICToken{
		Flags:     c.sentFlags(),
		SndSeqNum: 0,
		Payload:   msg,
	}
	if err := mt.SetChecksum(c.key, c.usages().signOut); err != nil {
		return nil, fmt.Errorf("krb5: signing: %w", err)
	}
	return mt.Marshal()
}

// ErrSealed reports that [Context.Unwrap] was given a wrap token carrying
// confidentiality: its payload is ciphertext, which [Context.Unseal] reads.
// It is a DISTINCT error from [ErrBadMIC] on purpose: a sealed token is
// well-formed and correctly signed, and returning it as a bad signature would
// send an operator looking at keys and clocks for the wrong call.
var ErrSealed = errors.New("krb5: wrap token is sealed (sec=krb5p): read it with Unseal, not Unwrap")

// Unwrap reads a wrap token the client sent and returns its payload.
func (c *Context) Unwrap(token []byte) ([]byte, error) {
	var wt gssapi.WrapToken
	parseErr := wt.Unmarshal(token, c.initiator)
	if parseErr == nil && wt.Flags&gssapi.MICTokenFlagSealed != 0 {
		return nil, ErrSealed
	}
	if parseErr != nil || !wrapVerifies(&wt, c.key, c.usages().sealIn) {
		return nil, ErrBadMIC
	}
	return wt.Payload, nil
}

// micVerifies and wrapVerifies fold the verifier's error into its verdict, so
// that no text of it can leave the package.
func micVerifies(mt *gssapi.MICToken, key types.EncryptionKey, usage uint32) bool {
	ok, err := mt.Verify(key, usage)
	return err == nil && ok
}

func wrapVerifies(wt *gssapi.WrapToken, key types.EncryptionKey, usage uint32) bool {
	ok, err := wt.Verify(key, usage)
	return err == nil && ok
}

// Wrap packages msg in this side's role (acceptor or initiator), signed but not
// encrypted.
func (c *Context) Wrap(msg []byte) ([]byte, error) {
	wt := gssapi.WrapToken{
		Flags:     c.sentFlags(),
		EC:        12,
		RRC:       0,
		SndSeqNum: 0,
		Payload:   msg,
	}
	if err := wt.SetCheckSum(c.key, c.usages().sealOut); err != nil {
		return nil, fmt.Errorf("krb5: wrapping: %w", err)
	}
	return wt.Marshal()
}
