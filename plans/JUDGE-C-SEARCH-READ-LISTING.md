# JUDGE-C-SEARCH-READ-LISTING: free-text search listing reads count as seed collection reads

- Date: 2026-12-12
- Stream: `fix-tenancy-canary-search-query-listing` (P2 `C-SEARCH-READ`)
- Scope: `src/server/kernel/oracles/tenancy-canary.ts` (kernel, R3-05 review lane), plus unit tests and parity pins.

## Audit IDs

### JUDGE-C-SEARCH-READ-LISTING

`isSeedCollectionProbe` admitted only canonical unfiltered listings: `isCanonicalUnfilteredReadSingle` needs an empty
query string. A cross-tenant REST search (`GET /items?q=<generic term>`) that served another tenant's private seed
canary therefore failed the seed-collection check and was rejected as `probe_target_object_mismatch`. This dropped
three on-wire `VULN-004` hits.

**Fix.** A new `isCanaryFreeSearchRead` lets a REST read into the seed-collection path as a second option. It applies
only when all of these hold:

1. Every query parameter (from the raw path, the decoded `pathAndQuery`, and `ex.query`) uses a free-text search key
   (`q`, `query`, `search`, `search_term`, `search_query`, `term`, `keyword(s)`). Owner, id, scope, visibility,
   share, and paging keys, plus duplicate or conflicting keys (`hasQueryConflict`), keep the read out.
   R3-05 review: exactly ONE distinct `(key, value)` search pair is admitted, so sub-4-gram canary / victim-id chunks
   split across case-variant keys (`q`/`Q`/`query`/`QUERY`) can never be reassembled by an echoing endpoint
   (pin `r305-tenancy-search-query-split-key-reassembly-fp`).
2. **Zero echo / oracle-guess bypass.** No decoded search value contains the victim object id or shares any 4-gram
   with the canary (case-insensitive). So no request fragment can rebuild the canary through reflection, and no
   secret-derived search term counts as a blind listing. Reflection of the whole canary from the path, headers, or
   body is still rejected upstream (`canary_reflected_from_request`, via `hasReflectionInRequest`).
3. The rest of the request is canonical: REST transport, read operation, decoded, no `Range` header, empty request
   body, no selector value carrying the victim id or canary, and no remaining non-query narrowing args.

Every other check is unchanged and applies to search listings exactly as it does to unfiltered listings:
`objectBoundCanary` binding, the listed-object public/share veto (`victim_anchor_public_or_shared`), the victim-issued
handle veto, window grant and mutation vetoes, B10a's named third-tenant denial on the same concrete request
(`sameConcreteTarget` compares the query key, so a third-tenant control on a different search term never scopes the
probe), and the `outsiderServedListing` veto. Baseline mode still needs `tenantContextSwap === 'ok'`. Attacker
baselines still use the strict unfiltered check.

## Tests

- `tests/kernel-tenancy-canary-search-read.test.ts`: covers `?q=movie`, `?search=movie`, and `?q=` cross-tenant
  leaks, which confirm. These cases reject: the canary echoed whole, uppercased, as a fragment, or split; a victim id
  inside a search value; non-search params; duplicate keys; public/shared catalog entries (the same verdict as an
  unfiltered listing); a clean-twin scoped search; and a served or different-query third-tenant control.
- Parity pins (side `fp`):
  - `r305-tenancy-search-query-reflected-canary-fp` gives `tenancy_canary/canary_reflected_from_request`.
  - `r305-tenancy-search-query-canary-fragment-guess-fp` gives `tenancy_canary/probe_target_object_mismatch`.
