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

This is the **acceptor** half of Kerberos and only that half. It holds a
keytab, verifies the AP-REQ a client presents, answers with the AP-REP that
proves the service is genuine, and then signs and verifies messages under the
session key. It never talks to a KDC and never issues a ticket, so whose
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

## Credential files (client side, unreleased)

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

**Nothing a KDC does.** No AS-REQ, no TGS-REQ, no principal database.

`Unwrap` still refuses a SEALED token, with a distinct error: a caller reading
an integrity-only token must not be handed ciphertext that reads like a
message. Sealed tokens go through `Seal` and `Unseal`, which is `sec=krb5p`.

**Acceptor subkeys.** It asserts none, so the context key is the subkey the
initiator put in its authenticator — RFC 4121 §4.3 — which keeps the key usage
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
