# BL-DEDUP-CSV-TENANT-MARKERS

## Problem

`extractCsvOrKvTenantMarkers` (`src/server/kernel/invariants/baseline-disclosure.ts`) duplicated the text
(CSV/KV) fallback of `extractTenantMarkers` (`src/server/v8-oracle-families.ts`) with its own `TENANT_TEXT_KEY_RE` /
`TENANT_HEADER_NOISE` tables, but accepted ANY string value in a tenant column. A text export of arbitrary strings
(`id,tenant\n1,org_zz`) therefore minted a non-reflected "foreign tenant" marker (fail-open FP), and the comma-only
split missed TSV exports (recall TODO in `tests/kernel-prop/kernel-soundness-fuzz.test.ts`).

## Change

- Delete `extractCsvOrKvTenantMarkers`, `TENANT_TEXT_KEY_RE`, `TENANT_HEADER_NOISE` (and the dead import in
  `causal-proof-compiler.ts`).
- `analyzeCrossTenantTerminalEvidence` calls `extractTenantMarkers(json, body, skipDenied, known)`; `known` is the
  host-known tenant set: attacker tenants, tenant aliases, and host-attested persona tenants (`actorTenant` /
  `step.actor.tenant`) of the terminal, upstream and custody-verified corroboration exchanges. Request tokens are never
  host-known. Static web assets pass no `known` (text fallback inert, as before).
- `composite-terminal.ts` `respTenants` uses the same primitive with the caller's host-known tenants
  (`extractEntryTenantMarkers(entry, knownTenants)`, `profile.allTenants`).
- Semantic-regex ratchet for `baseline-disclosure.ts` lowered 4 -> 2.

## Guards

- `tests/baseline-disclosure-host-known-text-markers.test.ts`: unknown-only CSV/TSV/KV export -> no foreign evidence
  (fails on the reverted kernel); TSV `id\ttenant\n1\torg_b` -> `org_b`; own+foreign host-known rows stay TPs.
- Soundness fuzz F4 now also asserts TSV foreign-path admission (`;` / `|` remain a documented recall gap).
- Parity corpus FP `bl-dedup-csv-unknown-tenant-text-export-fp`: own-tenant signed CSV export whose only tenant value
  is a non-host-known, non-reflected string; confirmed on the pre-change kernel, rejected
  `terminal_impact/terminal_impact_unproven` after.
