# BL-KILL-V8-ORACLE-FAMILIES-WORDLISTS

Bitter-lesson R3-05 kernel cleanup (`bl-del-k2`, Lens 6 W1–W3). This change touches only one kernel file,
`src/server/v8-oracle-families.ts`. It adds no new kernel modules, makes no manifest edits, and adds no new reject codes.

## W1: own-scope tenant nouns → value + custody

`evaluateOwnScopeTerminalGuard` used to find tenant scope only after `orgs|organizations|tenants|workspaces`
(`TENANT_SCOPE_SEG_RE`). A cross-tenant `GET /teams/<victimId>/members` therefore got `OWN_COLLECTION_GET_ERR` (FN), and
any non-own value after an `orgs` noun was trusted as foreign.

The guard now decides tenant scope by value and custody:

- **Own-scoped**: a path segment equals an own tenant token (`matchesAnyOwn`).
- **Foreign** (`pathForeign`), when either of these holds:
  - A non-own segment equals the host-attested tenant (`step.actor.tenant`) of a different account outside every own tenant.
  - A non-own dynamic segment was minted (`findEntityCreationExchange`) by such an account.
- **Self-owned lifecycle**: unchanged. An own-minted entity reached under a swapped, unattested parent value is still the
  own lifecycle (R3-05 review deleted a custody-free `rescoped` escape; pin
  `r305-blkdelk2-rescoped-own-entity-unattested-parent-fp`). `kde-job-id-export-owner-tp` now carries the `org_c`
  persona custody it needs.
- **Unknown own tenant**: `pathForeign` still requires a non-empty own-tenant set, so it fails closed when the attacker's
  own tenant is unknown.
- **`hasDyn`** (plain-create detection) excludes own-token segments instead of segments that follow a tenant noun.

An own-scoped collection GET with no foreign custody stays `OWN_COLLECTION_GET_ERR` whatever the path noun is (`/teams`,
`/orgs`, `/zq`, `/accounts`). An unobserved or teammate-minted scope fails closed.

## W2: temporal revocation route verbs → structural baseline proof

The old code guessed revocations from route names (`TEMPORAL_REV_SEG_RE`, `TEMPORAL_CRED_SEG_RE`, `TEMPORAL_GRANT_SEG_RE`,
`isRevShaped`). That misclassified `POST /roles/assign {role:'viewer'}` demotions and trusted any `/revoke`-named route.

`evaluateTemporalRevocation` now requires `isRevocationProven` on every confirm. That needs a 2xx `preRevocationBaseline`
(status and causal order are already checked upstream) from the same actor or capability handle, on the exact
method + route that `primaryDeniedCheck` is denied on. A missing, non-2xx, late, other-resource, other-method or
other-actor baseline is rejected. `revocation_event_unbound` now keys off the same proof instead of `isRevShaped`.

The TP fixtures that confirmed with no baseline, or with a baseline on a different resource, now carry the missing
evidence (verdicts unchanged):

- v8-oracle-families
- M2-3c
- the kernel-prop generator, which also gains the `baseline_missing` and `baseline_other_resource` corruptions
- host-fact-log registry
- composite wiring
- q33 hydration

## W3: drifted credential-header list → canonical vocabulary

`credHeaderPairs` now reads `CREDENTIAL_HEADERS` (`core/http/credential-headers.ts`, already in the kernel manifest).
This adds `x-session-token` and `proxy-authorization` stale-generation splits.

## Guards

`tests/v8-oracle-value-custody-guards.test.ts` (<1s) pins the TP and rejecting clean-twin cases for W1–W3, plus a
static absence check for the deleted wordlists.

## Follow-ups

- `oracle-spec-registry.ts` still marks `preRevocationBaseline` optional (`? preRevocationBaseline`). The kernel now
  requires it for every confirm, so promote it into the required chain so the prompt contract matches.
- `composite-terminal.ts` keeps its own `TENANT_SCOPE_SEG_RE` (known-tenant discovery). It's out of scope here.
