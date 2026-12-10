# C53 K1 tenancy grants: R3-05 independent review (audit ID ledger)

- Date: 2026-12-10
- Branch: `agents/c53-w0-k1-tenancy-grants` (author commit `c538c6ac`, independent R3-05 review commit on top)
- Scope: confirmation-kernel `victimIssuedHandle` and the formatted `victim_seed` admission in
  `src/server/kernel/oracles/tenancy-canary.ts`, plus the `factLogSeq` / `sessionId` host stamps on `TenancyCanaryExchange`.
- Framing: defensive verification-kernel QA. A probe that carries a handle the victim tenant issued must reject with
  `intervening_share_or_grant` (`0` FP on clean twins).

## Audit IDs

| ID                        | Kernel surface                             | Defect (false positive)                                                                                                                                                                                                                                                  | Guard                                                                                                                                                                            |
| ------------------------- | ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C53-K1-REDEEMER-KEYS      | `victimIssuedHandle` redeemer plane        | Value-only request extraction dropped JSON keys, query / form keys, header names and cookie names. A victim-issued invite code carried as a request map key in an opaque 2xx hop (route without share vocabulary), or as a cookie / header name on the probe, confirmed. | Redeemer side reads the whole raw request again. Issuer side stays value-only. Pin: `c53-k1-tenancy-grant-map-key-fp` (corpus) and `tests/kernel-tenancy-issued-handle.test.ts`. |
| C53-K1-OWN-FIRST-SIGHTING | `victimIssuedHandle` baseline subtraction  | A principal_a-own / anon response that carried a token earlier in the host fact log erased it from later victim issuers. principal_a's own inbox can list an invite the victim granted it, so the later redemption confirmed.                                            | Exemption deleted, the same class as the anon-visible exemption FP-08 removed. Pin: `tests/kernel-tenancy-issued-handle.test.ts`.                                                |
| C53-K1-JAR-SCOPE          | `victimIssuedHandle` Set-Cookie redemption | Jar scoping dropped a 2xx redemption in another cookie jar that echoed the code and set a cookie. Server-side grants are not jar-bound.                                                                                                                                  | Only a denied hop's Set-Cookie is jar-scoped. A non-denied 2xx / 3xx hop's Set-Cookie counts in any jar. Pin: `tests/kernel-tenancy-issued-handle.test.ts`.                      |

## Author change ID

- C53-K1-ISSUED-HANDLE-SCOPE: the author commit (C53 Move 2). `victimIssuedHandle` reads leaf values on the issuer side
  (Set-Cookie names and flags no longer count as victim-issued handles), orders hop vs issuer by host `factLogSeq`,
  scopes denied-hop Set-Cookie redemption to the probe's jar (`sessionId`), and admits a host-attested formatted
  `victim_seed` (`slug | uuid | email`). Pins: `c53-k1-tenancy-grants-fp` (corpus) and
  `tests/kernel-tenancy-issued-handle.test.ts`. Review fixes on top: the IDs above and C53-K1-PROBE-FACTLOG-ORDER.

## Review

Kept after review: issuer-side value-only response extraction (Set-Cookie names / flags), `factLogSeq` ordering of hop
vs issuer (extends the accepted same-timeline rule to host-attested cross-timeline order), and the host-attested
formatted `victim_seed` admission (later deleted as hollow wiring: `pmr-23f69465a817`).

Residuals:

- No producer sets `factLogSeq` / `sessionId` yet, so ordering and jar scoping are inert until the host stamps them.
- Handles that the victim issued before the window and that a victim read lists only after the redeeming hop are not
  vetoed by ordering. This matches the existing same-timeline rule.

## Seam audit: `factLogSeq` / `sessionId` (AGENTS.md #8, R3-05 coverage)

- The author commit put both stamps on the cross-oracle `OracleExchangeLike` (`tenancy-visibility.ts`). That edit is
  type-only (emitted JS token-identical), so `check-kernel-review.ts` lists it under `typeOnlyEquivalentFiles` and it
  can never be in `kernelFilesTouched`. `scripts/lib/merge-train-kernel-review.mts` counts only `kernelFilesTouched` +
  `formatEquivalentFiles` as covered, so the train stopped the branch (`BLOCKED_KERNEL_REVIEW`).
- Resolution: the stamps moved to `TenancyCanaryExchange` in `tenancy-canary.ts`, which is their only reader.
  `tenancy-visibility.ts` is no longer in the diff.
- They stay optional because non-host fixtures and other oracles omit them. Absence is fail-closed: without
  `factLogSeq` on both sides, ordering uses the legacy timeline rule (cross-timeline pairs always count). Without
  `sessionId` on the hop or probe, a hop's `Set-Cookie` counts in any jar. Both fallbacks only add vetoes. Pin:
  `clean_twin_negative_control` in `tests/kernel-tenancy-issued-handle.test.ts`. The stamped twin is admitted and
  the unstamped twin rejects. Each permissive fallback mutant makes it fail.
- Follow-up (outside this lease): the train should also count `typeOnlyEquivalentFiles` as covered, matching
  the checker, and a host wiring stream must stamp `factLogSeq` / `sessionId` in `toTenancyExchange` (R1).

## Independent R3-05 review (claude-opus-5-5, 2026-12-10)

- C53-K1-PROBE-FACTLOG-ORDER (fixed): `mayFollow` also ordered the probe itself by `factLogSeq`. Legacy gave the probe
  `seq: Infinity`, so it always counted. The host passes the whole run log (`prove-prior-run-grants.ts`) because a
  sibling grant recorded after the probe may have raced ahead of it on the target. Once a producer stamps `factLogSeq`,
  a victim-issued handle recorded after the probe would have stopped vetoing, and the clean twin would confirm. Fix: the
  probe carries no `fl`, so it always counts. Fact-log order only exempts earlier hops. Pin (corpus, real
  `factLogSeq` stamps through the parity harness): `c53-k1-review-probe-factlog-order-fp`.
- Residual (not fixed, inert until `sessionId` is stamped): a denied hop in another jar no longer counts its
  `Set-Cookie` as a redemption. If the agent copies that cookie into the probe by hand and the app grants on a
  denied-status response, the probe's cookie token is not a victim-issued token, so nothing vetoes it. The host
  stamping stream should pin this before it sets `sessionId`.
- Residual: hop-vs-sibling-issuer `factLogSeq` ordering shares the same recording-order-is-not-causal-order race that
  prior-vs-prior raw-seq ordering already accepted. Stamp `factLogSeq` at request dispatch, not at record time.

## Post-merge seam review fix-forward (pmr-719520888774, 2026-12-10)

| ID                      | Kernel surface                             | Defect (R1 hollow wiring)                                                                                                                                                                                                                                | Guard                                                                                                                                                                                            |
| ----------------------- | ------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| C53-K1-JAR-SCOPE-HOLLOW | `victimIssuedHandle` Set-Cookie redemption | `TenancyCanaryExchange.sessionId` had no producer (`toTenancyExchange`, `toKernelExchange`, `toOracleExchange`, `toPriorRunGrant`), so `jar()` always returned true. If wired, a denied hop in another jar would stop vetoing (the open residual above). | Field and `jar()` deleted: every hop's `Set-Cookie` counts in any jar again (tightening-only). Pin: `Set-Cookie redemption is never jar-scoped` in `tests/kernel-tenancy-issued-handle.test.ts`. |

Jar scoping can come back only with a live host stamp and a pin for the denied-hop cookie-copy residual.

## Fix-forward: post-merge seam review `pmr-23f69465a817` (R1 hollow wiring)

| ID               | Kernel surface                        | Defect                                                                                                                                                                                                                           | Guard                                                                                                                                                                                                |
| ---------------- | ------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| PMR-23F69465A817 | `canaryCore` entropy gate (`fmtSeed`) | `HostCanaryMintRecord.format` had no producer. `hostMintLedgerOf` drops formatted prove mints, which settle only as read-mode `victim_baseline_id`s, so the formatted `victim_seed` admission arm was reachable only from tests. | Field and `fmtSeed` deleted (tightening only). A stray `format` key never relaxes the 128-bit seed rule. Pin: `tests/kernel-tenancy-issued-handle.test.ts` (`formatted victim_seed never admitted`). |

## Reconcile: post-merge seam review P0 `pmr-85f73e46df78` (2026-12-10)

- **C53-K1-PMR-85F73E46** (`TenancyCanaryExchange.factLogSeq` / `mayFollow`). The review audited
  `c53-w0-k1-tenancy-grants` before the host wiring landed and flagged `factLogSeq` as an unproduced stamp (R1 hollow
  wiring). The superseded fix branch (`cdcc37b6b`) deleted it. `c53-w1-w1-tenancy-wiring` (`e6e8200c0`) now produces
  it. `HostFactStamps` in `prove-prior-run-grants.ts:41` stamps every prior-run candidate and every fact-matched round
  exchange with the host fact log's own `seq`.
- Resolution: `factLogSeq` / `flOf` are kept unchanged and the stamp deletion is dropped. The finding is closed because
  the stamp is live, not hollow.
- The superseded branch's R3-05 bypass pin is carried over with real fact-log stamps:
  `c53-k1-pmr-r305-run-wide-issuer-round-hop-fp`. A run-wide issuer (raw seq 9) is recorded before a round hop (raw
  seq 2) in the fact log. It rejects with `intervening_share_or_grant`, and it confirms if `mayFollow` orders a stamped
  pair by raw seq. Unit twin: `run-wide issuer vs round hop` in `tests/kernel-tenancy-issued-handle.test.ts` covers
  tie, unstamped, half-stamped, and hop-dropped (load-bearing).
- This supersedes the "No producer sets `factLogSeq`" residual above. `sessionId` jar scoping stays deleted
  (pmr-719520888774). The "handle issued before the window, listed only after the hop" residual still applies under
  fact-log order.
