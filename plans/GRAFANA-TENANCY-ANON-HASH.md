# GRAFANA-TENANCY-ANON-HASH: tenancy canary RFC 9110/9111 public static subresource scoping + host-minted skip (audit ID ledger)

- Date: 2026-12-10
- Operator decision: `DECISION: GRAFANA-TENANCY-KERNEL-FIX -> a`
- Scope: confirmation-kernel `victimIssuedHandle` / new `publicBeforeIssue` in
  `src/server/kernel/oracles/tenancy-canary.ts` (R3-05 independent review required).
- Framing: defensive verification-kernel QA. A probe that carries a handle the victim tenant issued must still reject
  with `intervening_share_or_grant` (`0` FP on clean twins).

## Audit IDs

| ID                               | Kernel surface                        | Defect (false negative)                                                                                                                                                                                                                                           | Fix                                                                                                                                                                                                                                                                                                                                                                                        |
| -------------------------------- | ------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| GRAFANA-TENANCY-ANON-HASH        | `victimIssuedHandle` issued tokens    | 23 / 24 valid live cross-tenant proves rejected: a public static asset hash rendered in an anonymous response before any victim activity also appeared in the victim's page and in principal_a's static asset requests, so it was read as a victim-issued handle. | `publicBeforeIssue` exempts a token ONLY on a non-probe redeemer hop that is an RFC 9110 / 9111 public static subresource (`isPublicStaticSubresource`, see below); victim-side public static subresources are never issuers. Pins: `c53-tenancy-anon-after-issue-echo-fp`, `c53-tenancy-anon-public-pre-run-join-link-fp`, `c53-tenancy-anon-public-pre-run-share-query-fp` + unit tests. |
| GRAFANA-TENANCY-ANON-HASH (skip) | `victimIssuedHandle` `skip` (`bound`) | 1 / 24 valid live proves rejected: a host-minted canary (`hostMintLedger`, incl. the verified `mutationCanary` ledger record) seen in a victim response and sent by the probe was read as a victim-issued handle.                                                 | High-entropy (`isHighEntropyTenancyCanary`) ledger canaries join the skip set. Weak / formatted ledger values are never skipped. Pin: `tests/kernel-tenancy-issued-handle.test.ts`.                                                                                                                                                                                                        |

## Fail-closed conditions of `publicBeforeIssue`

1. Anonymous means a public persona label (`PUBLIC_TENANTS`) with no `credentialFingerprint`. A tenantless named persona
   counts as a possible issuer and is never anonymous.
2. `minIssuerSeq` is the minimum host `factLogSeq` over EVERY round + run-wide hop, except unauthenticated hops, the
   prober persona's hops and, outside peer mode, the attacker tenant's hops. This is stricter than "principal_b only".
   One unstamped possible-issuer hop voids the rule.
3. The anonymous response must carry a concrete `factLogSeq < minIssuerSeq`. Ties and unstamped anon responses never
   qualify.
4. No request (any persona, including the anonymous hop's own request: redirect echo) at or before that response
   (`req.factLogSeq <= anon.factLogSeq`) sent the token. Unstamped requests count as earlier (session echo immunity).
5. No exemption for an anonymous prober (its anonymous sightings are its own) or for principal_a-own sightings
   (`C53-K1-OWN-FIRST-SIGHTING` stays in force).

## R3-05 review REJECT and redesign (RFC 9110 / 9111 static subresource scoping)

Two independent R3-05 reviews rejected the first cut. Fact-log order alone cannot tell a pre-run published grant
handle (share / join link rendered on a public page) from a public static asset hash:

- `c53-tenancy-anon-public-pre-run-join-link-fp`: principal_a redeems the pre-run public join handle on an opaque
  `POST`, then reads the victim document.
- `c53-tenancy-anon-public-pre-run-share-query-fp`: principal_a's read-only `GET` probe carries the pre-run public share
  handle as a query argument.

Both must keep rejecting with `intervening_share_or_grant`. The redesign keeps `publicBeforeIssue` and narrows its
exemption to the one hop shape whose server-declared semantics rule out a per-tenant grant:

1. **The probe never takes the exemption** (`staticHop: false`). A probe-carried token that the victim side issued
   rejects even when it was public before issue.
2. **Redeemer hops** take the exemption only when `isPublicStaticSubresource(ex, f)` holds AND the response does not
   point at the victim object (`!respToks(f).has(vid)`). `isPublicStaticSubresource` is a pure RFC predicate. It has no
   wordlist and no path or name matching:
   - RFC 9110 §9.2.1 safe method: `GET` / `HEAD`, `isReadOperation === true`, no method override (`_method` /
     `X-HTTP-Method-Override`), empty request body;
   - success (wire `2xx` via `foldStatus` / `outcomeIsOk`; the kernel status-literal ratchet bars raw `=== 200`), no
     `Set-Cookie`, no `Location`;
   - exactly one `Content-Type` naming one media type in {`text/javascript`, `application/javascript`,
     `application/x-javascript`, `text/css`, `application/wasm`, `application/font-woff`, `application/font-woff2`,
     `application/vnd.ms-fontobject`, `font/*`, `image/*`, `audio/*`, `video/*`}. HTML / JSON join pages never qualify;
   - RFC 9111 §5.2.2 explicitly shared-cacheable: `Cache-Control` has `public` or `immutable`, and has none of `private`,
     `no-store`, `no-cache` or `must-revalidate`; every `max-age` / `s-maxage` is a positive integer (`=0` and
     unparsable values fail closed). This excludes uncached JSONP `application/javascript`;
   - `Vary` names only RFC 9110 §12.5 proactive-negotiation headers (`Accept`, `Accept-Charset`, `Accept-Encoding`,
     `Accept-Language`) or CORS `Origin`. It is an allowlist, so `*`, `Cookie`, `Authorization` and any custom
     credential header fail closed.
3. **Issuers**: victim-side hops that are public static subresources (same predicate + victim-object check) stay
   issuers. Their tokens are exempt ONLY on a non-probe public static subresource redeemer hop (static -> static, e.g. a
   chunk hash named by a victim bundle). R3-05 review (`c53-tenancy-static-issuer-probe-fp`): the first redesign dropped
   them from the issuer set outright, so a probe (or a non-static hop) carrying a token seen only in a victim's
   shared-cacheable script confirmed; a `Cache-Control: public` declaration cannot prove the server did not render a
   per-tenant handle into that response.
4. **Host-minted skip**: high-entropy `hostMintLedger` canaries (`isHighEntropyTenancyCanary`) join the `bound` skip
   set. This is unchanged from the first cut, which both reviewers judged independently safe.

Residual trust: a server that serves a per-tenant capability inside a response it marks `Cache-Control: public`
already leaks it to every shared cache. A safe-method (`GET` / `HEAD`) static fetch with no `Set-Cookie` that
silently grants a session capability violates RFC 9110 §9.2.1. The exemption also still needs the token to be
public before issue.

How this differs from the anon-visible exemption FP-08 / C53-K1 deleted: that exemption subtracted any earlier anonymous
sighting, including sightings after a victim hop and sightings that echoed a request. This rule needs the token to be
public before the victim tenant (or any unattributed persona) did anything recorded in the run fact log.

Residual trust: persona attribution and `factLogSeq` come from the host fact log (`prove-prior-run-grants.ts`), the same
host attestation `side()` already relies on.

## Pins

- Corpus (FP, rejecting): `c53-tenancy-anon-after-issue-echo-fp`. The anonymous page renders the hash only after the
  victim read issued it, so the result is `intervening_share_or_grant`.
- Corpus (FP, rejecting, R3-05 review pins): `c53-tenancy-anon-public-pre-run-join-link-fp`,
  `c53-tenancy-anon-public-pre-run-share-query-fp`, `c53-tenancy-static-issuer-probe-fp`.
- Unit: `tests/kernel-tenancy-issued-handle.test.ts` (`GRAFANA-TENANCY-ANON-HASH` describe). Covers the clean-twin
  confirm on a shared-cacheable static `GET` / `HEAD` / `font/*` hop, the probe-carried pre-run public token (header /
  query), the non-static hop shapes (uncached JSONP, `private` / `no-cache` / `no-store` / `must-revalidate` / zero or
  unparsable `max-age`, `Vary: *` / `Cookie` / `Authorization` / custom header, HTML / JSON / multi-type, 302 +
  `Location`, `Set-Cookie`, `POST`, method override, request body, victim-object pointer), static-issuer filtering vs
  cache-private / uncached / victim-pointing victim scripts, ties, unstamped anon / issuer / probe / request, redirect
  - session echo, prober-sent-first, principal_a-own sighting, credentialed anon-labelled hop, tenantless named
    persona, and the ledger canary skip vs a weak ledger value.
