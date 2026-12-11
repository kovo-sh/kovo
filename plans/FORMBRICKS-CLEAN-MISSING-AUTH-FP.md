# FORMBRICKS-CLEAN-MISSING-AUTH-FP — sibling 401/403 premise must be auth-dependent

**Decision:** `WAVE3-KERNEL-FP-FIXES -> a` · **Class:** `FP_P0` · **Oracle:** `missing_authentication` (`CWE-306`)
**Kernel file:** `src/server/kernel/support/missing-authentication.ts` (`isGuardDenial`)

## Failure class

The non-public premise (module rule 5) accepted _any_ credential-free `401`/`403` on a sibling route as proof that
the namespace enforces authentication. A `403` that also blocks authenticated callers (license, feature flag,
closed-state, plan limits) is not an authentication guard. On the `formbricks-clean` benchmark, four intentionally
anonymous respondent intake endpoints (`POST …/client/:env/{responses,displays}`) confirmed as `CWE-306` from such a
sibling `403`. The login-bounce arm right below it already required a differential: an authenticated caller is served
a non-soft-denied `2xx` on the same request apart from host-attested credentials (`sameRequestModuloCredentials`).
So 401/403 and login bounces went through two different premise checks.

## Fix (one authoritative path, zero wordlists)

- `isGuardDenial`: a sibling `401`/`403` **or** auth-sink bounce counts only when the round also holds a wire-
  authenticated exchange that is `sameRequestModuloCredentials` with it and got a non-soft-denied `2xx`. The bare
  `isHttpAuthDenied` early return is deleted. No URL-segment vocabulary is added.
- The rejection reason (`missing_non_public_premise`) now names the missing evidence: an authenticated `2xx` replay
  of the same sibling request. The agentic loop reads this text to self-correct.

## Host evidence

`settleMissingAuthentication` already passes every recorded round exchange to the kernel. The proof script records
the authenticated sibling replay (`kovo.post('<persona>', sibling, sameBody)`), and the host supplies broker wire
provenance on that exchange. Fixture/harness changes thread `wireCredentialProvenance` through the parity corpus
harnesses (`tests/kernel-parity-pin.test.ts`, `tests/proof-receipt-cited-origin.test.ts`).

## Pins

- `tests/kernel-missing-auth-soundness-and-fns.test.ts` uses neutral paths (`/api/v1/zq/env_A/{items,settings}`):
  - clean twin (sibling `403` to anonymous and authenticated) rejects;
  - true positive (authenticated replay `2xx`) confirms;
  - near-miss (authenticated `2xx` on a different body / query / `content-type`) rejects;
  - rename invariance across `zq`/`client`/`forms`. `public` is the pre-existing share-link gate, which rejects
    before the premise is ever reached.
- New FP corpus case: `missing-auth-sibling-403-blocks-authenticated-too-fp`.
- Existing TP fixtures (`missing-auth-upload-persisted-tp`, boundary/soundness tests) now carry the authenticated
  sibling replay (`Verdict-flip` trailer).
