# Changelog

## v0.6.2

- Documentation and tests only. `Initiate` forwards the service ticket as the
  KDC sent it (since v0.6.1), so a ticket the library decodes but would encode
  differently (a UTF8String realm, an explicit kvno 0, an extra trailing
  element) now goes out as received; the code comments say so and a test pins
  it. New fuzz target `FuzzEncodeAPReq` with a committed corpus.

## v0.6.1

- `Initiate` builds the AP-REQ in 489 allocations instead of 785, 17% faster
  than gokrb5's, by embedding the ticket DER it already holds (issue 42).

## v0.6.0

The client side.

- `ParseCCache`/`LoadCCache` and `ParseKeytab`/`LoadKeytab` read MIT credential
  caches (v3, v4) and keytabs, bounded and fuzzed.
- `NewClient` with `TGTWithPassword`, `TGTWithKeytab` and `ServiceTicket`: the
  AS and TGS exchanges, with allow-listed etypes and bounded replies.
- `Client.Initiate` and `Initiator.Finish`: the GSS-API initiator (RFC 4121),
  mutual authentication checked against our own time and microseconds, and a
  `Context` that works in both roles. Tested against MIT krb5 both ways.
- The authenticator stamp is unique within a process (except after a clock step
  back of more than one second, or once calls have outrun the clock by more
  than 10^6 in total) but leads the clock by at most one second, so a clock
  that was ahead and was corrected never leaves later AP-REQs refused with a
  skew error.
- Verifier errors (`VerifyMIC`, `Unwrap`, `Unseal`) are the bare `ErrBadMIC` in
  both roles.
- Benchmarks against gokrb5 in `bench_client_internal_test.go` (allocation
  counts; see the README for what is and is not like for like).
- Known limits, listed in the README under "The client side" and tracked in
  [issue 39](https://github.com/go-authn/krb5/issues/39): a `Context` does no
  replay detection (sequence number 0 out, received sequence never checked, so
  an exact replay of a signed token is accepted within a context); a negative
  AP-REP sequence number is refused; des3 and rc4 session keys get RFC 4121
  tokens when allowed (the acceptor has no allow-list); either mechanism OID is accepted on input; a keytab miss can
  name the key version and type it looked for in its error.

## v0.5.2

- `VerifyMIC`, `Unwrap` and `Unseal` no longer wrap the verifier's error: a
  refused token returns the bare `ErrBadMIC`, whose text says nothing about
  the value that was expected.

## v0.5.0

Security audit 2026-11-21 (suspicions, go-authn/krb5). Breaking: behaviour
that was accepted is now refused.

- The replay cache is this package's own, per acceptor, replacing gokrb5's
  process-wide `service.Cache`. gokrb5's keyed on the client name without its
  realm (alice@A and alice@B in the same microsecond collided and the genuine
  second one was refused), checked and added in two separately locked steps
  (concurrent copies of one AP-REQ were all accepted: 2 of 24 measured), and
  kept one entry per authenticator without bound. The new cache decides in one
  critical section, keys on realm, client, service and time, is capped (total
  and per client, a full cache refuses) and forgets after twice the skew.
  New option `ReplayCacheSize(n)`, default 65536.
- A ticket-granting ticket (cleartext sname `krbtgt/...`) is refused as a
  service ticket. A keytab shared with the KDC holds the krbtgt key, and an
  acceptor without `Principal` looks the key up by the ticket's sname.

## v0.4.1

Security fixes for acceptors built with the `Principal` option.

- A ticket whose cleartext service name is empty made `Accept` panic inside
  gokrb5. `Accept` now refuses any ticket whose cleartext sname differs from
  the configured principal, before gokrb5 sees it, and recovers from a panic
  in gokrb5 as a refusal.
- Rewriting the cleartext sname defeated gokrb5's replay cache, so a captured
  AP-REQ could be replayed. The same sname check closes it.

Acceptors without `Principal` are unchanged.
