package krb5

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
	"unicode"

	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// Bounds on what a KDC (or something pretending to be one) can make a client
// read, allocate or compute.
const (
	// MaxKDCMessage is the largest KDC reply the client reads, over UDP or TCP.
	// The TCP length prefix is checked against it BEFORE any buffer exists, so a
	// 4-byte frame cannot ask for 4 GiB.
	MaxKDCMessage = 1 << 20
	// udpLimit is the request size above which the client goes straight to TCP
	// (RFC 4120 §7.2.1 allows UDP for small messages only).
	udpLimit = 1400
	// maxPAData bounds the PA-DATA a reply may carry; etype-info2 entries are
	// bounded the same way, so a reply cannot make the client derive keys
	// without end.
	maxPAData = 32
	// maxSalt bounds a salt taken from the wire.
	maxSalt = 1024
	// maxETextRunes bounds what a KRB-ERROR may put in an error string.
	maxETextRunes = 256
)

// Kerberos error codes the client acts on (RFC 4120 §7.5.9).
const (
	CodePreauthFailed   = 24
	CodePreauthRequired = 25
	CodeSkew            = 37
	CodeResponseTooBig  = 52
)

// KDCError is a KRB-ERROR the KDC returned. It is unauthenticated on the wire
// (RFC 4120 §5.9.1 carries no checksum): anyone on the path can forge one, so
// the client never trusts its content beyond using it to decide what to try
// next, and bounds and sanitises what it prints.
type KDCError struct {
	Code       int32
	Text       string
	ServerTime time.Time
}

func (e *KDCError) Error() string {
	s := "krb5: KDC error: " + errorcode.Lookup(e.Code)
	if e.Text != "" {
		s += ": " + e.Text
	}
	return s
}

// safe runs a decoder that is not ours and turns its panic into an error:
// gokrb5's ASN.1 decoders are not written for hostile input.
func safe(what string, f func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = malformed("%s: decoder panic: %v", what, r)
		}
	}()
	return f()
}

func printable(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n++; n > maxETextRunes {
			b.WriteString("...")
			break
		}
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			b.WriteByte('?')
		}
	}
	return b.String()
}

// Message kinds, by APPLICATION tag (RFC 4120 §5.4.2, §5.9.1).
const (
	tagASRep    = 0x6b // [APPLICATION 11]
	tagTGSRep   = 0x6d // [APPLICATION 13]
	tagKRBError = 0x7e // [APPLICATION 30]
)

func decodeKRBError(b []byte) (*KDCError, []byte, error) {
	if len(b) > MaxKDCMessage {
		return nil, nil, malformed("KRB-ERROR larger than %d bytes", MaxKDCMessage)
	}
	var m messages.KRBError
	if err := safe("KRB-ERROR", func() error { return m.Unmarshal(b) }); err != nil {
		return nil, nil, fmt.Errorf("%w: KRB-ERROR: %v", ErrMalformed, err)
	}
	return &KDCError{Code: m.ErrorCode, Text: printable(m.EText), ServerTime: m.STime}, m.EData, nil
}

func decodeASRep(b []byte) (*messages.ASRep, error) {
	if len(b) > MaxKDCMessage {
		return nil, malformed("AS-REP larger than %d bytes", MaxKDCMessage)
	}
	var m messages.ASRep
	if err := safe("AS-REP", func() error { return m.Unmarshal(b) }); err != nil {
		return nil, fmt.Errorf("%w: AS-REP: %v", ErrMalformed, err)
	}
	if len(m.PAData) > maxPAData {
		return nil, malformed("AS-REP carries %d PA-DATA", len(m.PAData))
	}
	return &m, nil
}

func decodeTGSRep(b []byte) (*messages.TGSRep, error) {
	if len(b) > MaxKDCMessage {
		return nil, malformed("TGS-REP larger than %d bytes", MaxKDCMessage)
	}
	var m messages.TGSRep
	if err := safe("TGS-REP", func() error { return m.Unmarshal(b) }); err != nil {
		return nil, fmt.Errorf("%w: TGS-REP: %v", ErrMalformed, err)
	}
	return &m, nil
}

// decodeMethodData reads the e-data of a KDC_ERR_PREAUTH_REQUIRED error
// (RFC 4120 §5.2.7: METHOD-DATA).
func decodeMethodData(b []byte) (types.PADataSequence, error) {
	if len(b) > MaxKDCMessage {
		return nil, malformed("METHOD-DATA larger than %d bytes", MaxKDCMessage)
	}
	var pas types.PADataSequence
	if err := safe("METHOD-DATA", func() error { return pas.Unmarshal(b) }); err != nil {
		return nil, fmt.Errorf("%w: METHOD-DATA: %v", ErrMalformed, err)
	}
	if len(pas) > maxPAData {
		return nil, malformed("METHOD-DATA carries %d entries", len(pas))
	}
	return pas, nil
}

// kdcDialer opens a connection; it is net.Dialer.DialContext by default.
type kdcDialer func(ctx context.Context, network, addr string) (net.Conn, error)

// roundTrip sends one request to one KDC, over UDP first and over TCP when the
// request is large or the KDC answers KRB_ERR_RESPONSE_TOO_BIG (RFC 4120
// §7.2.2). It returns the raw reply, whatever kind.
func roundTrip(ctx context.Context, dial kdcDialer, addr string, req []byte, tcpOnly bool) ([]byte, error) {
	if !tcpOnly && len(req) <= udpLimit {
		reply, err := udpExchange(ctx, dial, addr, req)
		if err != nil {
			return nil, err
		}
		if !tooBig(reply) {
			return reply, nil
		}
	}
	return tcpExchange(ctx, dial, addr, req)
}

// tooBig reports whether reply is a KRB-ERROR with code RESPONSE_TOO_BIG.
func tooBig(reply []byte) bool {
	if len(reply) == 0 || reply[0] != tagKRBError {
		return false
	}
	e, _, err := decodeKRBError(reply)
	return err == nil && e.Code == CodeResponseTooBig
}

func udpExchange(ctx context.Context, dial kdcDialer, addr string, req []byte) ([]byte, error) {
	c, err := dial(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if d, ok := ctx.Deadline(); ok {
		c.SetDeadline(d)
	}
	if _, err := c.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, 64<<10)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func tcpExchange(ctx context.Context, dial kdcDialer, addr string, req []byte) ([]byte, error) {
	c, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if d, ok := ctx.Deadline(); ok {
		c.SetDeadline(d)
	}
	frame := make([]byte, 4, 4+len(req))
	binary.BigEndian.PutUint32(frame, uint32(len(req)))
	if _, err := c.Write(append(frame, req...)); err != nil {
		return nil, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxKDCMessage {
		return nil, malformed("KDC reply frame of %d bytes (limit %d)", n, MaxKDCMessage)
	}
	out := make([]byte, n)
	if _, err := io.ReadFull(c, out); err != nil {
		return nil, err
	}
	return out, nil
}

// exchange sends req to each KDC in order until one answers. A network error
// moves on to the next KDC; any reply, an error reply included, is final.
func exchange(ctx context.Context, dial kdcDialer, kdcs []string, req []byte, tcpOnly bool) ([]byte, error) {
	var errs []error
	for _, addr := range kdcs {
		reply, err := roundTrip(ctx, dial, addr, req, tcpOnly)
		if err == nil {
			if len(reply) == 0 {
				errs = append(errs, fmt.Errorf("%s: empty reply", addr))
				continue
			}
			return reply, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		errs = append(errs, fmt.Errorf("%s: %w", addr, err))
	}
	if len(errs) == 0 {
		return nil, errors.New("krb5: no KDC configured")
	}
	return nil, fmt.Errorf("krb5: no KDC answered: %w", errors.Join(errs...))
}
