# C49-CRED-HDR-KERNEL — broker-attested auth header names in the kernel fact graph

Council #49 Move 1 (kernel, R3-05 review lane). Audit ID: `C49-CRED-HDR-KERNEL`.

## Problem

- The fact graph classified request credentials with a private shadow list (`AUTH_HDR_KEYS` in `builder.ts`) that
  drifted from the canonical `core/http/credential-headers.ts` vocabulary and could not see custody headers the broker
  vault actually injected (e.g. `api_access_token`).
- An exchange authenticated only through such a header read as anonymous, and its credential value counted as a
  request-shaping header in `nonCredHeadersMatch` and the tenant-context swap check.

## Kernel change

- `RawFactExchangeInput.attestedAuthHeaders` (broker / vault-attested custody header names) normalizes to the
  required `FactExchange.attestedAuthHeaders` through `canonicalAttestedAuthHeaders` (`support/request-credentials.ts`):
  lowercase RFC 9110 tokens only, and fail-closed filtering against `NON_CREDENTIAL_SHAPING_HEADERS` (framing,
  content negotiation, routing, `next-action`, method override, anti-forgery, tenant / role / mode selectors) plus
  volatile transport headers.
- One principal-credential predicate per exchange (`exchangeAuthHeaderPredicate` = canonical `CREDENTIAL_HEADERS`
  - that exchange's attested names, shaping names re-rejected) drives `hasAuthHeaders` / `isAnonymous`, `credKey`,
    the tenancy-visibility `cred()` projection, `nonCredHeadersMatch`, the tenant-context `tenantHeaderSwaps` ignore
    set (tenant headers are never ignored), and rotated-artifact-replay auth atoms. `AUTH_HDR_KEYS` is deleted.
- Parity is per side: a header is dropped from a side's comparison only if that side attests it (or it is
  canonical), so a one-sided shaping header (`x-mode: admin`) or an unattested copy of an attested header mismatches.

## Producers

- `v11RawExchanges` passes the signed H-14 `wireCredentialProvenance.vaultHeaderNames`.
- `prove.artifactReplay` attests the spec headers the host substitutes its own minted artifact into, plus the
  unmasked live credential header.

## Pins

`tests/c49-cred-hdr-kernel.test.ts`: `c49_fp_shaping_header_smuggle`, `c49_fp_one_sided_header_drop`.

## Residual (follow-up streams)

- `credPair` (`intra-tenant-rbac-helpers.ts`) still compares `authorization` / `cookie` only; folding attested headers
  into its `auth` string would weaken the `field-scope-rls` "any shared credential" alias rejection, so it needs a
  per-header redesign with its callers.
- `wireGraphExchanges` (`prove-dual-binding-handlers.ts`), `sessionFactExchanges`, `v8-oracle-families`, and the
  non-AuthZ settlement producers do not yet thread vault attestation; `api-key` / `private-token` / `x-token` are
  credentials there only when attested.
