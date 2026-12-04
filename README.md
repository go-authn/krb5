# krb5

[![Go Reference](https://pkg.go.dev/badge/github.com/go-authn/krb5.svg)](https://pkg.go.dev/github.com/go-authn/krb5)
[![License](https://img.shields.io/badge/license-BSD--3--Clause-0A6E96?style=flat-square)](LICENSE)
[![CI](https://github.com/go-authn/krb5/actions/workflows/ci.yml/badge.svg)](https://github.com/go-authn/krb5/actions/workflows/ci.yml)

**Accept Kerberos tickets in Go, with no cgo.** Pure Go, `CGO_ENABLED=0`, over
[gokrb5](https://github.com/jcmturner/gokrb5) for the ticket decryption.

```go
a, err := krb5.Load("/etc/krb5.keytab")
ctx, apRep, err := a.Accept(token)   // apRep goes back to the client
fmt.Println(ctx.Principal())         // alice@EXAMPLE.ORG — an authenticated answer
```

The acceptor half holds a keytab (the client half is described below),
verifies the AP-REQ a client presents, answers with the AP-REP that proves the
service is genuine, and then signs and verifies messages under the session key. It never talks to a KDC and never issues a ticket, so whose
tickets it accepts is somebody else's decision: MIT, Heimdal, Active Directory
and FreeIPA all produce tickets it verifies.

`krb5.Load(path)` reads a keytab from disk and `krb5.New(kt)` takes one already
loaded. `Principal("nfs/host.example.org")` restricts an acceptor to one service
of a keytab that holds several, and `ClockSkew(seconds)` changes the five
minutes gokrb5 and MIT allow. Each acceptor keeps its own replay cache, capped
(`ReplayCacheSize(n)`, 65536 by default; a full cache refuses rather than
forgets), and a ticket-granting ticket is never accepted as a service ticket,
although a service should still get its own keytab, never the KDC's: the krbtgt
key forges any ticket. A `Context` says who: `Principal()`, or `User()`
and `Realm()` apart, since mapping a principal to a local account is the
caller's policy (alice@EXAMPLE.ORG and alice@PARTNER.ORG both answer to
"alice"), and `Expires()`, past which a server holding long-lived connections
should stop honouring it. Messages are signed with `MIC`/`VerifyMIC` and
`Wrap`/`Unwrap`, and sealed with `Seal`/`Unseal`.

`SessionKey()` and `SessionKeyType()` hand the context key to a protocol that
derives its own keys from it: SMB takes the first 16 bytes as its session key
([MS-SMB2] 3.3.5.5.3). It is a copy, and a secret — never log it.

Tokens are accepted under either krb5 mechanism OID: the standard
1.2.840.113554.1.2.2 and Microsoft's 1.2.840.48018.1.2.2, which Windows' SPNEGO
offers first. The AP-REP is framed under the OID the client used, as MIT does
(`accept_sec_context.c`, `mech_used`).

## Why it exists

[gokrb5](https://github.com/jcmturner/gokrb5) is a client library. It verifies
an AP-REQ and then cannot answer one:

```go
case TOK_ID_KRB_AP_REP:
    return []byte{}, errors.New("marshal of AP_REP GSSAPI MechToken not supported by gokrb5")
```

Every GSS-API client asks for mutual authentication — MIT's own `gss-client`
sets `GSS_C_MUTUAL_FLAG` and offers no way to turn it off — so a service that
cannot produce an AP-REP completes no context at all. Building it is most of
what this package adds; gokrb5 does the ticket decryption underneath.

## The client side (v0.6.0)

```go
c, _ := krb5.NewClient(krb5.ClientConfig{Realm: "EXAMPLE.ORG", KDCs: []string{"kdc.example.org:88"}})
tgt, _ := c.TGTWithPassword(ctx, "alice", pw)          // AS exchange (or TGTWithKeytab)
svc, _ := c.ServiceTicket(ctx, tgt, "nfs/host.example.org") // TGS exchange
in, _ := c.Initiate(svc)                               // send in.Token()
sc, _ := in.Finish(reply)                              // the acceptor's AP-REP
```

`Initiate` builds the RFC 4121 AP-REQ asking for mutual authentication,
integrity and confidentiality, with a fresh subkey; `Finish` accepts the reply
only if it decrypts under the ticket's session key and repeats our own time and
microseconds, so an impostor without the service key is refused with
`ErrMutualAuth` (other refusals, such as an oversized or malformed reply, have
their own errors). The `Context` it returns signs, seals and checks in both
roles (MIC, Wrap, Seal), but see the limit on replay below, and the context key
is never of a type the credential could not itself use: the allow-list (AES by
default) applies to the acceptor's subkey too. Every reply is size-bounded before it is decoded, and a panic in a gokrb5
decoder becomes `ErrMalformed`. Tested against MIT krb5 in both directions.

Messages and cryptography come from gokrb5, as in the acceptor and the KDC;
nothing is vendored. Not implemented: delegation and channel bindings.

**Limits of the context, tracked in
[issue 39](https://github.com/go-authn/krb5/issues/39):**

- **No replay protection inside a context.** Every token goes out with sequence
  number 0 and the received sequence number is never checked (RFC 4121 §4.2.1
  has the sender increment it after each token), so an exact replay of a signed
  or sealed token is accepted by the same context. A protocol that carries its
  own sequence is covered by it; one that relies on GSS-level replay
  detection is not.
- A negative AP-REP sequence number is refused by the initiator.
- Session keys of the older types (des3, rc4-hmac) get RFC 4121 tokens when
  the caller adds them to the allowed types. RFC 4121 section 1 allows that
  only when both peers know from context establishment that the other can
  process those tokens, so a peer using the RFC 1964 or RFC 4757 tokens for
  these types will not interoperate. The acceptor has no such allow-list, so
  the limit is wider there.
- Either Kerberos mechanism OID is accepted on input, whichever the peer used.
- A keytab miss in the acceptor can name the key version and type it looked
  for in the error text.

Against gokrb5 on the same loopback KDC, allocations per operation (exact; the
flow count moves by a few between runs):

| Operation | ours | gokrb5 |
|---|---|---|
| AP-REQ build | 489 allocs, 27517 B | 701 allocs, 37576 B |
| AS + TGS + AP-REQ | 8320 allocs, 604976 B | 8169 allocs, 407792 B |

Time per operation, medians of 10 interleaved rounds on one core (x86_64, Go
1.27.4, `taskset -c 13`, `GOMAXPROCS=1`, 1-minute load under 2), v0.6.1:

| Operation | ours | gokrb5 |
|---|---|---|
| AP-REQ build | 19656 ns | 23822 ns |
| AS + TGS + AP-REQ | 1486362 ns | 2659811 ns |

The AP-REQ rows are not like for like: our authenticator carries a fresh
subkey and gokrb5's `spnego.NewKRB5TokenAPREQ` builds its authenticator without
one (v8.4.4, `spnego/krb5Token.go:164-202`). The subkey is optional: RFC 4120
§5.5.1 calls it the client's choice of key for this application session, used
instead of the ticket's session key when present, and RFC 4121 §2 says the
context key is then the initiator's subkey (or the acceptor's, if it asserts
one), and the ticket's session key otherwise. We send one so that the context
key is not the ticket's. The flow benchmarks keep client
construction off the clock on both sides. The benchmark is
`bench_client_internal_test.go`.

## Credential files

`ParseCCache` / `LoadCCache` read an MIT FILE credential cache (versions 3
and 4) and `ParseKeytab` / `LoadKeytab` read an MIT keytab (0x0501, 0x0502).
Both are size-bounded (16 MiB), check every length against the bytes that
remain before allocating, and return an error wrapping `ErrMalformed` on
truncated or hostile input — the class of jcmturner/gokrb5#524, where a
malformed cache panics the process. Both are fuzzed with a committed corpus
and tested against the cache MIT `kinit` and the keytab MIT `ktadd` write.
On a v4 cache of two credentials the parser is about 3x faster than gokrb5's
with a quarter of the allocations (46 vs 208).

## What it does not do

**Nothing a KDC does.** It asks a KDC for tickets but never issues one, and
holds no principal database.

`Unwrap` still refuses a SEALED token, with a distinct error: a caller reading
an integrity-only token must not be handed ciphertext that reads like a
message. Sealed tokens go through `Seal` and `Unseal`, which is `sec=krb5p`.

**Acceptor subkeys.** It asserts none, so the context key is the subkey the
initiator put in its authenticator — RFC 4121 §2 — which keeps the key usage
numbers unambiguous on both sides.

## Dependencies and vulnerabilities

gokrb5 v8.4.4 (the latest release) pins old `golang.org/x/net` and
`golang.org/x/crypto`; v0.3.3 raises them to v0.62.0 and v0.58.0 so that
`govulncheck -show verbose ./...` no longer lists the 45 advisories those old
versions carried. None was reachable from this package. One module-level
advisory remains, GO-2026-5932 (`x/crypto/openpgp` is unmaintained; no fixed
version exists), and nothing here imports that package.

## The judge

The tests are not run against a stand-in. A real MIT KDC issues a ticket and
MIT's own `gss-client` presents it, against this package standing in for
`gss-server`. A fake built from one's own reading of RFC 4121 can only confirm
that reading.

```sh
test/kdc.sh /tmp/krbtest
set -a; . /tmp/krbtest/env; set +a
go test ./...
```

`test/kdc.sh` builds a throwaway realm on loopback, unprivileged, and touches
nothing the machine already has. Setting `KRB5_REQUIRE_JUDGE=1` turns "the
fixture is missing" from a skip into a failure — every lane that has MIT
to judge with sets it (the Linux test lane, the race detector and coverage),
because a differential test that can quietly not run is not a control. The
macOS, Windows and cross-architecture lanes have no realm, and there the
judge skips.

The sample protocol's framing was measured by putting a recording proxy
between the real client and the real server, not read out of its source.

## Licence

BSD-3-Clause.
