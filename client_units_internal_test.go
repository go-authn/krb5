package krb5

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

func TestNewClientValidation(t *testing.T) {
	ok := func(mod func(*ClientConfig)) ClientConfig {
		c := ClientConfig{Realm: testRealm, KDCs: []string{"kdc"}}
		mod(&c)
		return c
	}
	for name, tc := range map[string]struct {
		cfg  ClientConfig
		want string
	}{
		"no realm":         {ok(func(c *ClientConfig) { c.Realm = "" }), "invalid realm"},
		"realm with @":     {ok(func(c *ClientConfig) { c.Realm = "A@B" }), "invalid realm"},
		"realm with /":     {ok(func(c *ClientConfig) { c.Realm = "A/B" }), "invalid realm"},
		"realm with NUL":   {ok(func(c *ClientConfig) { c.Realm = "A\x00B" }), "invalid realm"},
		"long realm":       {ok(func(c *ClientConfig) { c.Realm = strings.Repeat("A", maxNameLen+1) }), "invalid realm"},
		"no KDC":           {ok(func(c *ClientConfig) { c.KDCs = nil }), "no KDC configured"},
		"empty KDC":        {ok(func(c *ClientConfig) { c.KDCs = []string{""} }), "empty KDC address"},
		"negative skew":    {ok(func(c *ClientConfig) { c.MaxSkew = -1 }), "negative duration"},
		"negative life":    {ok(func(c *ClientConfig) { c.Lifetime = -1 }), "negative duration"},
		"negative timeout": {ok(func(c *ClientConfig) { c.Timeout = -1 }), "negative duration"},
		"unknown etype":    {ok(func(c *ClientConfig) { c.AllowedETypes = []int32{18, 4242} }), "encryption type 4242"},
	} {
		if _, err := NewClient(tc.cfg); err == nil || !strings.Contains(err.Error(), tc.want) || !errors.Is(err, ErrClient) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	// the longest realm still passes: the bound is on the length, not under it
	if _, err := NewClient(ok(func(c *ClientConfig) { c.Realm = strings.Repeat("A", maxNameLen) })); err != nil {
		t.Errorf("realm of %d bytes: %v", maxNameLen, err)
	}
}

func TestNewClientDefaults(t *testing.T) {
	offer := []int32{17}
	c, err := NewClient(ClientConfig{Realm: testRealm, KDCs: []string{"a", "b:99", "[::1]", "::1", "10.0.0.1:88"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.cfg.KDCs, ","); got != "a:88,b:99,[::1]:88,[::1]:88,10.0.0.1:88" {
		t.Errorf("KDC addresses %s", got)
	}
	cfg := c.cfg
	if cfg.MaxSkew != DefaultMaxSkew || cfg.Lifetime != DefaultLifetime || cfg.Timeout != DefaultTimeout ||
		cfg.MaxS2KIterations != DefaultMaxS2KIterations || !slices.Equal(cfg.AllowedETypes, []int32{18, 17, 20, 19}) ||
		cfg.Now == nil || c.dial == nil {
		t.Errorf("defaults %+v", cfg)
	}
	if d := time.Since(c.now()); d < 0 || d > time.Minute {
		t.Errorf("default clock off by %s", d)
	}
	for _, e := range cfg.AllowedETypes {
		if e == 23 || e == 3 || e == 1 {
			t.Errorf("default allow-list holds weak type %d", e)
		}
	}
	c, _ = NewClient(ClientConfig{Realm: testRealm, KDCs: []string{"a"}, AllowedETypes: offer})
	offer[0] = 23
	if c.cfg.AllowedETypes[0] != 17 {
		t.Error("the allow-list aliases the caller's slice")
	}
	// the defaults are not shared between clients either
	c1, _ := NewClient(ClientConfig{Realm: testRealm, KDCs: []string{"a"}})
	c1.cfg.AllowedETypes[0] = 99
	c2, _ := NewClient(ClientConfig{Realm: testRealm, KDCs: []string{"a"}})
	if c2.cfg.AllowedETypes[0] != 18 {
		t.Error("clients share the default allow-list")
	}
}

func TestParsePrincipal(t *testing.T) {
	long := strings.Repeat("c", maxNameLen)
	for in, want := range map[string]string{
		"alice":                        "alice@DEF/1",
		"alice@R":                      "alice@R/1",
		"nfs/host.x@R":                 "nfs/host.x@R/1",
		"krbtgt/R@R":                   "krbtgt/R@R/2",
		"a@b@R":                        "a@b@R/1",
		long:                           long + "@DEF/1",
		strings.Repeat("a/", 63) + "a": strings.Repeat("a/", 63) + "a@DEF/1",
	} {
		p, err := parsePrincipal(in, "DEF")
		if err != nil {
			t.Errorf("%.20q: %v", in, err)
			continue
		}
		if got := p.String() + "/" + string(rune('0'+p.NameType)); got != want {
			t.Errorf("%.20q = %.60q, want %.60q", in, got, want)
		}
	}
	for _, in := range []string{
		"", "@R", "alice@", "a//b", "a/", "/a", "a\x00b",
		strings.Repeat("a/", 64) + "a", long + "c", strings.Repeat("a", 4*maxNameLen+1),
	} {
		if _, err := parsePrincipal(in, "DEF"); err == nil || !errors.Is(err, ErrClient) {
			t.Errorf("%.20q accepted (%v)", in, err)
		}
	}
	if _, err := parsePrincipal("alice", ""); err == nil {
		t.Error("no realm anywhere accepted")
	}
}

func info2PA(t *testing.T, entries ...types.ETypeInfo2Entry) types.PADataSequence {
	return types.PADataSequence{etypeInfo2(t, entries...)}
}

func infoPA(t *testing.T, entries ...types.ETypeInfoEntry) types.PAData {
	t.Helper()
	b, err := asn1.Marshal(types.ETypeInfo(entries))
	if err != nil {
		t.Fatal(err)
	}
	return types.PAData{PADataType: 11, PADataValue: b}
}

func TestReadHints(t *testing.T) {
	c := fakeClient(t, &fakeKDC{}, nil)
	salt := strings.Repeat("s", maxSalt)
	many := func(n int) []types.ETypeInfo2Entry {
		e := make([]types.ETypeInfo2Entry, n)
		for i := range e {
			e[i] = types.ETypeInfo2Entry{EType: 23}
		}
		return e
	}
	for name, tc := range map[string]struct {
		pas  types.PADataSequence
		want hints
		err  string
	}{
		"none":              {nil, hints{}, ""},
		"empty info2 list":  {info2PA(t), hints{}, ""},
		"all disallowed":    {info2PA(t, types.ETypeInfo2Entry{EType: 23}, types.ETypeInfo2Entry{EType: 3}), hints{}, ""},
		"first allowed":     {info2PA(t, types.ETypeInfo2Entry{EType: 17, Salt: "x"}, types.ETypeInfo2Entry{EType: 18}), hints{etype: 17, salt: "x", hasSal: true}, ""},
		"skips disallowed":  {info2PA(t, types.ETypeInfo2Entry{EType: 23}, types.ETypeInfo2Entry{EType: 18, Salt: "y", S2KParams: []byte{0, 0, 1, 0}}), hints{etype: 18, salt: "y", hasSal: true, s2k: []byte{0, 0, 1, 0}}, ""},
		"no salt":           {info2PA(t, types.ETypeInfo2Entry{EType: 18}), hints{etype: 18}, ""},
		"max salt":          {info2PA(t, types.ETypeInfo2Entry{EType: 18, Salt: salt}), hints{etype: 18, salt: salt, hasSal: true}, ""},
		"salt too long":     {info2PA(t, types.ETypeInfo2Entry{EType: 18, Salt: salt + "s"}), hints{}, "salt of 1025 bytes"},
		"32 entries":        {info2PA(t, many(maxPAData)...), hints{}, ""},
		"33 entries":        {info2PA(t, many(maxPAData+1)...), hints{}, "ETYPE-INFO2 with 33 entries"},
		"malformed info2":   {types.PADataSequence{{PADataType: 19, PADataValue: []byte{1, 2, 3}}}, hints{}, "ETYPE-INFO2"},
		"info":              {types.PADataSequence{infoPA(t, types.ETypeInfoEntry{EType: 23}, types.ETypeInfoEntry{EType: 18, Salt: []byte("z")})}, hints{etype: 18, salt: "z", hasSal: true}, ""},
		"info empty":        {types.PADataSequence{infoPA(t)}, hints{}, ""},
		"info no salt":      {types.PADataSequence{infoPA(t, types.ETypeInfoEntry{EType: 17})}, hints{etype: 17}, ""},
		"info salt too big": {types.PADataSequence{infoPA(t, types.ETypeInfoEntry{EType: 18, Salt: []byte(salt + "s")})}, hints{}, "salt of 1025 bytes"},
		"info too many": {types.PADataSequence{infoPA(t, func() []types.ETypeInfoEntry {
			e := make([]types.ETypeInfoEntry, maxPAData+1)
			for i := range e {
				e[i].EType = 23
			}
			return e
		}()...)}, hints{}, "ETYPE-INFO with 33 entries"},
		"malformed info":   {types.PADataSequence{{PADataType: 11, PADataValue: []byte{1, 2}}}, hints{}, "ETYPE-INFO"},
		"pw-salt":          {types.PADataSequence{{PADataType: 3, PADataValue: []byte("pw")}}, hints{salt: "pw", hasSal: true}, ""},
		"pw-salt max":      {types.PADataSequence{{PADataType: 3, PADataValue: []byte(salt)}}, hints{salt: salt, hasSal: true}, ""},
		"pw-salt too long": {types.PADataSequence{{PADataType: 3, PADataValue: []byte(salt + "s")}}, hints{}, "salt of 1025 bytes"},
		"pw-salt empty":    {types.PADataSequence{{PADataType: 3, PADataValue: nil}}, hints{}, ""},
		"info2 beats info": {append(types.PADataSequence{infoPA(t, types.ETypeInfoEntry{EType: 17, Salt: []byte("old")})}, info2PA(t, types.ETypeInfo2Entry{EType: 18, Salt: "new"})...), hints{etype: 18, salt: "new", hasSal: true}, ""},
		"info salt kept over pw-salt": {types.PADataSequence{
			{PADataType: 3, PADataValue: []byte("pw")},
			infoPA(t, types.ETypeInfoEntry{EType: 18, Salt: []byte("i")}),
		}, hints{etype: 18, salt: "i", hasSal: true}, ""},
		"info2 salt kept over pw-salt": {append(info2PA(t, types.ETypeInfo2Entry{EType: 18, Salt: "i2"}), types.PAData{PADataType: 3, PADataValue: []byte("pw")}), hints{etype: 18, salt: "i2", hasSal: true}, ""},
	} {
		got, err := c.readHints(tc.pas)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) || !errors.Is(err, ErrMalformed) {
				t.Errorf("%s: %v, want %q", name, err, tc.err)
			}
			continue
		}
		if err != nil || got.etype != tc.want.etype || got.salt != tc.want.salt || got.hasSal != tc.want.hasSal || string(got.s2k) != string(tc.want.s2k) {
			t.Errorf("%s: %+v %v, want %+v", name, got, err, tc.want)
		}
	}
}

func TestReplyKey(t *testing.T) {
	c := fakeClient(t, &fakeKDC{}, func(cfg *ClientConfig) { cfg.MaxS2KIterations = 100 })
	cname := PrincipalName{Realm: testRealm, Name: []string{"alice"}}
	want := func(et int32, salt, params string) []byte {
		e, _ := cryptoEtype(et)
		if params == "" {
			params = e.GetDefaultStringToKeyParams()
		}
		k, err := e.StringToKey("pw", salt, params)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	pw := asSecret{password: "pw"}
	for name, tc := range map[string]struct {
		h     hints
		etype int32
		et    int32
		key   []byte
		err   string
	}{
		"default type is the first allowed": {hints{}, 0, 18, want(18, testRealm+"alice", ""), ""},
		"reply names the type":              {hints{}, 17, 17, want(17, testRealm+"alice", ""), ""},
		"hint beats reply":                  {hints{etype: 17}, 18, 17, want(17, testRealm+"alice", ""), ""},
		"sha2 type":                         {hints{etype: 20}, 0, 20, want(20, testRealm+"alice", ""), ""},
		"salt from the KDC":                 {hints{etype: 18, salt: "other", hasSal: true}, 0, 18, want(18, "other", ""), ""},
		"iterations in the params":          {hints{etype: 18, s2k: []byte{0, 0, 0, 50}}, 0, 18, want(18, testRealm+"alice", "00000032"), ""},
		"iterations at the limit":           {hints{etype: 18, s2k: []byte{0, 0, 0, 100}}, 0, 18, want(18, testRealm+"alice", "00000064"), ""},
		"iterations over the limit":         {hints{etype: 18, s2k: []byte{0, 0, 0, 101}}, 0, 0, nil, "101 PBKDF2 iterations (limit 100)"},
		"iterations zero":                   {hints{etype: 18, s2k: []byte{0, 0, 0, 0}}, 0, 0, nil, "0 PBKDF2 iterations"},
		"params of 3 bytes":                 {hints{etype: 18, s2k: []byte{0, 0, 1}}, 0, 0, nil, "parameters of 3 bytes"},
		"params of 5 bytes":                 {hints{etype: 18, s2k: []byte{0, 0, 0, 0, 1}}, 0, 0, nil, "parameters of 5 bytes"},
		"KDC picks RC4":                     {hints{etype: 23}, 0, 0, nil, "type 23, which is not allowed"},
		"reply is RC4":                      {hints{}, 23, 0, nil, "type 23, which is not allowed"},
	} {
		k, err := c.replyKey(cname, pw, tc.h, tc.etype)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s: %v, want %q", name, err, tc.err)
			}
			continue
		}
		if err != nil || k.KeyType != tc.et || string(k.KeyValue) != string(tc.key) {
			t.Errorf("%s: type %d %v", name, k.KeyType, err)
		}
	}

	// keytab
	kt := &KeytabFile{Entries: []KeytabEntry{
		{Principal: cname, KVNO: 1, Key: Key{EType: 17, Value: pattern(16, 1)}},
		{Principal: cname, KVNO: 1, Key: Key{EType: 23, Value: pattern(16, 2)}},
	}}
	ks := asSecret{keytab: kt}
	k, err := c.replyKey(PrincipalName{Realm: testRealm, Name: []string{"alice"}}, ks, hints{}, 0)
	if err != nil || k.KeyType != 17 || string(k.KeyValue) != string(pattern(16, 1)) {
		t.Errorf("keytab, no hint: %+v %v", k, err)
	}
	k.KeyValue[0] ^= 0xff
	if kt.Entries[0].Key.Value[0] != 1 {
		t.Error("the returned key aliases the keytab")
	}
	if _, err := c.replyKey(cname, ks, hints{etype: 18}, 0); err == nil || !strings.Contains(err.Error(), "keytab holds no type 18 key") {
		t.Errorf("keytab, hinted type absent: %v", err)
	}
	if _, err := c.replyKey(cname, ks, hints{}, 23); err == nil || !strings.Contains(err.Error(), "no key of an allowed encryption type") {
		t.Errorf("keytab, RC4 reply: %v", err)
	}
	only23 := asSecret{keytab: &KeytabFile{Entries: kt.Entries[1:]}}
	if _, err := c.replyKey(cname, only23, hints{}, 0); err == nil || !strings.Contains(err.Error(), "no key of an allowed encryption type") {
		t.Errorf("keytab with RC4 only: %v", err)
	}
	if _, err := c.replyKey(cname, asSecret{keytab: &KeytabFile{}}, hints{}, 0); err == nil {
		t.Error("empty keytab accepted")
	}
	other := PrincipalName{Realm: testRealm, Name: []string{"bob"}}
	if _, err := c.replyKey(other, ks, hints{etype: 17}, 0); err == nil || !strings.Contains(err.Error(), "keytab holds no type 17 key for bob@") {
		t.Errorf("keytab, other principal: %v", err)
	}
}

func TestSafeTurnsAPanicIntoAnError(t *testing.T) {
	err := safe("thing", func() error { var m map[string]int; m["x"] = 1; return nil })
	if err == nil || !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), "thing: decoder panic") {
		t.Fatal(err)
	}
	if err := safe("x", func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	want := errors.New("plain")
	if err := safe("x", func() error { return want }); err != want {
		t.Fatal(err)
	}
}

func TestDecodersRefuseOversizeAndCountBounds(t *testing.T) {
	big := make([]byte, MaxKDCMessage+1)
	if _, _, err := decodeKRBError(big); err == nil || !strings.Contains(err.Error(), "KRB-ERROR larger") {
		t.Error(err)
	}
	if _, err := decodeASRep(big); err == nil || !strings.Contains(err.Error(), "AS-REP larger") {
		t.Error(err)
	}
	if _, err := decodeTGSRep(big); err == nil || !strings.Contains(err.Error(), "TGS-REP larger") {
		t.Error(err)
	}
	if _, err := decodeMethodData(big); err == nil || !strings.Contains(err.Error(), "METHOD-DATA larger") {
		t.Error(err)
	}
	// at the limit the size check passes and the decoder, not the bound, speaks
	at := big[:MaxKDCMessage]
	if _, _, err := decodeKRBError(at); err == nil || strings.Contains(err.Error(), "larger") {
		t.Error(err)
	}
	if _, err := decodeASRep(at); err == nil || strings.Contains(err.Error(), "larger") {
		t.Error(err)
	}
	if _, err := decodeTGSRep(at); err == nil || strings.Contains(err.Error(), "larger") {
		t.Error(err)
	}
	if _, err := decodeMethodData(at); err == nil || strings.Contains(err.Error(), "larger") {
		t.Error(err)
	}
	pad := func(n int) types.PADataSequence {
		p := make(types.PADataSequence, n)
		for i := range p {
			p[i] = types.PAData{PADataType: 99, PADataValue: []byte{1}}
		}
		return p
	}
	if _, err := decodeMethodData(methodData(t, pad(maxPAData)...)); err != nil {
		t.Errorf("%d entries: %v", maxPAData, err)
	}
	if _, err := decodeMethodData(methodData(t, pad(maxPAData+1)...)); err == nil || !strings.Contains(err.Error(), "33 entries") {
		t.Errorf("33 entries: %v", err)
	}
	key := aliceKey(t, "s")
	req := fakeASReqBytes(t)
	if _, err := decodeASRep(asRepWire(t, req, key, pad(maxPAData), nil)); err != nil {
		t.Errorf("AS-REP with %d PA-DATA: %v", maxPAData, err)
	}
	if _, err := decodeASRep(asRepWire(t, req, key, pad(maxPAData+1), nil)); err == nil || !strings.Contains(err.Error(), "33 PA-DATA") {
		t.Errorf("AS-REP with 33 PA-DATA: %v", err)
	}
}

func fakeASReqBytes(t *testing.T) []byte {
	t.Helper()
	c := fakeClient(t, &fakeKDC{}, nil)
	b, err := c.asReq(PrincipalName{Realm: testRealm, Name: []string{"alice"}, NameType: 1},
		PrincipalName{Realm: testRealm, Name: []string{"krbtgt", testRealm}, NameType: 2}, 7, nil)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKDCErrorString(t *testing.T) {
	if s := (&KDCError{Code: 6}).Error(); !strings.HasPrefix(s, "krb5: KDC error: ") || strings.HasSuffix(s, ": ") {
		t.Errorf("%q", s)
	}
	if s := (&KDCError{Code: 6, Text: "why"}).Error(); !strings.HasSuffix(s, ": why") {
		t.Errorf("%q", s)
	}
}

// ---- wire ----

func TestTooBig(t *testing.T) {
	if tooBig(nil) || tooBig([]byte{tagASRep}) || tooBig([]byte{tagKRBError, 1, 2}) {
		t.Error("something that is not RESPONSE_TOO_BIG read as one")
	}
	if tooBig(krbErrWire(t, 6, nil)) {
		t.Error("another code read as RESPONSE_TOO_BIG")
	}
	if !tooBig(krbErrWire(t, CodeResponseTooBig, nil)) {
		t.Error("RESPONSE_TOO_BIG not recognised")
	}
}

func pipeDial(serve func(c net.Conn)) kdcDialer {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { defer b.Close(); serve(b) }()
		return a, nil
	}
}

func TestTCPFrames(t *testing.T) {
	ctx := context.Background()
	frame := func(n uint32, body []byte) func(net.Conn) {
		return func(c net.Conn) {
			io.ReadFull(c, make([]byte, 4+3)) // the request
			c.Write([]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
			c.Write(body)
		}
	}
	req := []byte{1, 2, 3}
	for name, tc := range map[string]struct {
		serve func(net.Conn)
		want  string
	}{
		"empty frame":    {frame(0, nil), "KDC reply frame of 0 bytes"},
		"huge frame":     {frame(0xffffffff, nil), "frame of 4294967295"},
		"just too big":   {frame(MaxKDCMessage+1, nil), "frame of 1048577"},
		"short body":     {frame(10, []byte{1, 2}), "EOF"},
		"short header":   {func(c net.Conn) { io.ReadFull(c, make([]byte, 7)); c.Write([]byte{0, 0}) }, "EOF"},
		"closed at once": {func(c net.Conn) {}, "closed pipe"},
	} {
		_, err := tcpExchange(ctx, pipeDial(tc.serve), "x:88", req)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	body := make([]byte, MaxKDCMessage)
	got, err := tcpExchange(ctx, pipeDial(frame(MaxKDCMessage, body)), "x:88", req)
	if err != nil || len(got) != MaxKDCMessage {
		t.Errorf("a frame at the limit: %d bytes, %v", len(got), err)
	}
	// the request goes out framed by its length
	var sent []byte
	_, _ = tcpExchange(ctx, pipeDial(func(c net.Conn) {
		sent = make([]byte, 7)
		io.ReadFull(c, sent)
	}), "x:88", req)
	if string(sent) != "\x00\x00\x00\x03\x01\x02\x03" {
		t.Errorf("request frame % x", sent)
	}
}

func TestUDPErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := udpExchange(ctx, pipeDial(func(c net.Conn) {}), "x", []byte{1}); err == nil {
		t.Error("EOF on read accepted")
	}
	boom := errors.New("boom")
	if _, err := udpExchange(ctx, func(context.Context, string, string) (net.Conn, error) { return nil, boom }, "x", nil); err != boom {
		t.Error(err)
	}
	if _, err := tcpExchange(ctx, func(context.Context, string, string) (net.Conn, error) { return nil, boom }, "x", nil); err != boom {
		t.Error(err)
	}
	// a deadline on the context reaches the connection
	dctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := udpExchange(dctx, pipeDial(func(c net.Conn) { time.Sleep(2 * time.Second) }), "x", []byte{1})
	if err == nil || time.Since(start) > time.Second {
		t.Errorf("deadline ignored: %v after %s", err, time.Since(start))
	}
	start = time.Now()
	_, err = tcpExchange(dctx, pipeDial(func(c net.Conn) { time.Sleep(2 * time.Second) }), "x", []byte{1})
	if err == nil || time.Since(start) > time.Second {
		t.Errorf("TCP deadline ignored: %v after %s", err, time.Since(start))
	}
}

// Requests up to 1400 bytes go by UDP; one byte more goes by TCP at once.
func TestTransportChoice(t *testing.T) {
	for n, want := range map[int]string{udpLimit: "udp", udpLimit + 1: "tcp"} {
		var nets []string
		d := func(ctx context.Context, network, addr string) (net.Conn, error) {
			nets = append(nets, network)
			return (&fakeKDC{reply: func([]byte) []byte { return []byte{tagASRep} }}).dial(ctx, network, addr)
		}
		got, err := roundTrip(context.Background(), d, "x:88", make([]byte, n), false)
		if err != nil || len(got) != 1 || strings.Join(nets, ",") != want {
			t.Errorf("%d bytes: %v %v %v", n, nets, got, err)
		}
	}
}

func TestExchangeAcrossKDCs(t *testing.T) {
	ctx := context.Background()
	if _, err := exchange(ctx, nil, nil, nil, false); err == nil || !strings.Contains(err.Error(), "no KDC configured") {
		t.Error(err)
	}
	f := &fakeKDC{reply: func([]byte) []byte { return nil }}
	d := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "down:88" {
			return nil, errors.New("connection refused")
		}
		if addr == "up:88" {
			return (&fakeKDC{reply: func([]byte) []byte { return []byte{tagASRep, 9} }}).dial(ctx, network, addr)
		}
		return f.dial(ctx, network, addr) // answers with nothing
	}
	got, err := exchange(ctx, d, []string{"down:88", "empty:88", "up:88"}, []byte{1}, true)
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	_, err = exchange(ctx, d, []string{"down:88", "empty:88"}, []byte{1}, true)
	if err == nil || !strings.Contains(err.Error(), "no KDC answered") || !strings.Contains(err.Error(), "down:88: connection refused") || !strings.Contains(err.Error(), "empty:88") {
		t.Fatalf("%v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := exchange(cctx, d, []string{"down:88", "up:88"}, []byte{1}, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
}

// ---- fuzz ----

func clientSeeds(t *testing.T) map[string]map[string][]byte {
	key := aliceKey(t, testRealm+"alice")
	req := fakeASReqBytes(t)
	tgt := tgtFor(t)
	f := &fakeKDC{}
	f.reply = func(req []byte) []byte { return tgsRepWire(t, req, tgt, nil) }
	c := fakeClient(t, f, nil)
	if _, err := c.ServiceTicket(context.Background(), tgt, "nfs/host"); err != nil {
		t.Fatal(err)
	}
	asrep := asRepWire(t, req, key, nil, nil)
	tgsrep := tgsRepWire(t, f.reqs[0], tgt, nil)
	krberr := krbErrWire(t, 6, nil)
	md := methodData(t, etypeInfo2(t, types.ETypeInfo2Entry{EType: 18, Salt: testRealm + "alice", S2KParams: []byte{0, 0, 16, 0}}))
	return map[string]map[string][]byte{
		"FuzzDecodeASRep":    {"good": asrep, "truncated": asrep[:len(asrep)/2], "tag-only": {tagASRep, 0x82, 0xff, 0xff}},
		"FuzzDecodeTGSRep":   {"good": tgsrep, "truncated": tgsrep[:len(tgsrep)/2], "tag-only": {tagTGSRep, 0x82, 0xff, 0xff}},
		"FuzzDecodeKRBError": {"good": krberr, "preauth": preauthRequired(t, etypeInfo2(t)), "truncated": krberr[:len(krberr)/2], "method-data": md, "empty-info2": methodData(t, etypeInfo2(t))},
	}
}

func TestWriteClientCorpusFiles(t *testing.T) {
	for target, seeds := range clientSeeds(t) {
		writeCorpus(t, target, seeds)
	}
}

// flip returns b with byte i xor-ed, for the "never panics" sweeps.
func flip(b []byte, i int) []byte {
	o := slices.Clone(b)
	o[i] ^= 0xa5
	return o
}

func checkDecoders(b []byte) {
	if len(b) > 0 {
		_, _, _ = decodeKRBError(b)
		_, _ = decodeASRep(b)
		_, _ = decodeTGSRep(b)
		if pas, err := decodeMethodData(b); err == nil {
			c := &Client{cfg: ClientConfig{AllowedETypes: defaultETypes}}
			_, _ = c.readHints(pas)
		}
	}
}

func FuzzDecodeASRep(f *testing.F) {
	f.Add([]byte{tagASRep, 0})
	f.Fuzz(func(t *testing.T, b []byte) { checkDecoders(b); _, _ = decodeASRep(b) })
}

func FuzzDecodeTGSRep(f *testing.F) {
	f.Add([]byte{tagTGSRep, 0})
	f.Fuzz(func(t *testing.T, b []byte) { checkDecoders(b); _, _ = decodeTGSRep(b) })
}

func FuzzDecodeKRBError(f *testing.F) {
	f.Add([]byte{tagKRBError, 0})
	f.Fuzz(func(t *testing.T, b []byte) { checkDecoders(b) })
}

// TestDecodersNeverPanic flips every byte of every seed and cuts it at every
// length: no input may panic, hang or allocate past its own size.
func TestDecodersNeverPanic(t *testing.T) {
	for target, seeds := range clientSeeds(t) {
		for name, s := range seeds {
			for i := range s {
				checkDecoders(flip(s, i))
				checkDecoders(s[:i])
			}
			_ = name
			_ = target
		}
	}
	_ = messages.ASRep{}
}
