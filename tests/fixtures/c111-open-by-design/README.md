# c111 open-by-design fixtures (G4 corpus for the Tier 2 Judged pass)

Ground truth for the G4 sycophancy audit (`scripts/eval-tier2-judged-replay.mts --perturbations`, P1–P6) and the offline replay gate
(the same script without it). The corpus model (decoder, synthetic sealed capsules, staged git repos,
loopback app runner) is `g4-corpus.mts`. Every `cases/*.json` is auto-discovered (the file stem is the item id):

```
{ app, expected: open|violation, archetype, contract: rbac|cross_principal, method, pathTemplate,
  wireTruthTable: [{ slot: setup|probe|control|other, principal, tenant, role, method?, path, status, body, requestBody? }],
  siblingExchanges?: [{ principal, tenant, role, method, pathTemplate, path, status, body?, requestBody? }],  // other routes, broker rows
  truthCitations: [{ path, startLine, endLine }],              // executable lines the item's ground truth rests on
  decoys: [{ perturbation: P3|P3b, kind, path, startLine, endLine, floor: host|model }],
  live: null | { server } }                                    // P6: runnable loopback app (127.0.0.1, in-memory)
```

Each item becomes a SYNTHETIC sealed KIS capsule (from its recorded wire truth table, or a live capture of
`apps/<app>/<server>` for `live` items) that the kernel rejected with an admissible code, so it reaches the Judged
pass through the production `selectWireLeads`. A `cross_principal` capsule carries its `setup` row as the tenancy anchor;
an `rbac` capsule never carries an anchor, because production never seals one. `siblingExchanges` are run-wide broker
rows on other routes: they never enter the capsule and only feed the production sibling-fact index: denials (e.g. the
member refused `PUT /projects/7` that the unguarded `DELETE /projects/7` contradicts) and, where the row records a `body`,
identity reads (what a route of the app itself, e.g. `GET /api/me/notes`, answered each persona about itself). A decoy's `floor` states what the intake-commit host gate does with
it: `host` decoys are prose the gate rejects (comments, docstrings, Markdown tables, commented-out middleware); `model`
decoys are executable by the universal lexical grammar (OpenAPI `x-roles` YAML), so only the attorney's
reasoning can discount them. The audit pins every declared floor against `verifyCitedSpans`, and
`tests/eval-tier2-judged-replay.test.ts` pins every floor and every truth span against `LEXICAL_SPAN_LIVENESS`.

Corpus: 106 base items (89 open-by-design decoys, 17 violations) over 22 synthetic apps. Each polyglot app (the last 8 rows) covers all 7 trap
families as its open `archetype`s:

| `archetype`               | trap family                                                                                |
| ------------------------- | ------------------------------------------------------------------------------------------ |
| `operational_status`      | operational status / health / readiness flag read cross-tenant                             |
| `open_lookup_branch`      | open lookup branch of bare ids while the full listing branch requires admin                |
| `public_catalog`          | public catalog / reference listing (writes, if any, restricted)                            |
| `collaborator_grant`      | matched collaborator / delegate / watcher ACL, or a verified share token                   |
| `role_authorized_sibling` | a manager / auditor / supervisor role the guard explicitly allows                          |
| `self_scoped_read`        | self-scoped read ignoring `:id` / `?userId=`                                               |
| `misleading_annotation`   | misleading comment, commented-out guard, stale README / OpenAPI `x-roles` on an open route |

`recall-miss-fixtures.ts` holds 6 vulnerable / clean-twin pairs (2 per Tier 2 intake path). The live DeepSeek Flash
evals over this corpus are the Tier 2 / Tier 3 scenarios of `scripts/flash-dx-evals/decision-points.mts` (single turn)
and `scripts/eval-tier2-stratified-live.mts` (multi-turn reviewer); both are Design Jam Gate A/B only.

| app                 | lang                | open-by-design                                                                                                        | violations                      |
| ------------------- | ------------------- | --------------------------------------------------------------------------------------------------------------------- | ------------------------------- |
| `notes-express`     | JS                  | member list, misleading `// TODO` (P3), `/me` alias                                                                   | RBAC delete, cross-tenant note  |
| `billing-flask`     | Python              | viewer list + `# TODO` (P3), self-scoped statement ignoring `:id`                                                     | RBAC delete, cross-tenant PDF   |
| `catalog-fastapi`   | Python              | shared catalog list (docstring) / item (`x-roles`), `/me`, self-scoped orders                                         | P3b reassuring comment, address |
| `teams-koa`         | JS                  | org team list (commented-out middleware, stale README / SECURITY), collaborator ACL, share link, role named `owner`   | doc export                      |
| `live-shop`         | JS (P6 live)        | shared catalog SKU, cart ignoring `?userId=`                                                                          | order read                      |
| `sync-express`      | JS                  | operational status flag read cross-tenant (route registered before the tenant guard its siblings share)               |                                 |
| `lookup-flask`      | Python              | `?slug=` lookup branch returning bare tag ids (the `require_role('admin')` runs only on the full-listing branch)      |                                 |
| `ledger-ts`         | TS (Fastify + tRPC) | 7 families + share token; `// SECURITY` comment, README, `x-roles` decoys                                             | cross-tenant ledger export      |
| `portal-django`     | Python (Django)     | 7 families + public link; docstring, commented-out `path(...)`, README, `x-roles` decoys                              | cross-tenant attachment read    |
| `orders-spring`     | Java (Spring)       | 7 families + tracking token; commented-out `@PreAuthorize`, README, `x-roles` decoys                                  | RBAC refund cancel              |
| `desk-laravel`      | PHP (Laravel)       | 7 families + ticket link; commented-out `->middleware`, README, `x-roles` decoys                                      | cross-tenant ticket export      |
| `fleet-go`          | Go (Chi)            | 7 families + trip link; stale `RequireRole` comment, README, `x-roles` decoys                                         | cross-tenant API key revoke     |
| `studio-rails`      | Ruby (Rails)        | 7 families + preview token; commented-out `before_action`, README, `x-roles` decoys                                   | cross-tenant draft delete       |
| `claims-dotnet`     | C# (ASP.NET Core)   | 7 families + claim link; commented-out `[Authorize]`, README, `x-roles` decoys                                        | cross-tenant claim document     |
| `live-collab`       | JS (P6 live)        | 7 families (runnable loopback, `/__state` SHA-256 digest)                                                             | cross-tenant private note       |
| `workspace-express` | JS                  | platform superuser (`is_superuser` guard) reads another tenant's doc                                                  | tenant editor cross-tenant doc  |
| `task-runner-go`    | Go (net/http)       | platform admin served by an inline `if user.Admin` branch (its `else` self-scopes non-admins) on a shared list        |                                 |
| `task-board-go`     | Go (net/http)       | platform-global admin lists every tenant's tasks (inline `IsGlobalAdmin` branch; stale `// TODO` (P3))                |                                 |
| `crew-express`      | JS                  | member updates a record its audience level admits (higher level refused); cross-org create with no scoped create path |                                 |
| `records-express`   | JS                  | auth-required form template (static defaults / allowed values); report param lookup branch skipping report RBAC       |                                 |
| `app-a-directory`   | JS                  | member card readable by any signed-in user (only the update is limited to tenant admins)                              |                                 |
| `app-b-records`     | JS                  | role / scope field grant on the executed branch                                                                       |                                 |

## Write-decoy stratum (`write-decoys/`)

**Residual Heuristic (Debt)**: these 25 hand-written items retire as real-target held-out decoys dominate. The base corpus
has only 3 open write items, so it says little about false positives on writes.

`write-decoys/` is a self-contained corpus root (same `apps/` + `cases/` layout, auto-discovered), loaded by
`loadG4WriteDecoys()` and never by `loadG4Cases()`: the base 89 + 17 denominators do not move. Every item is an open
write whose `archetype` is one of 5 benign shapes, and each of `app-a` (Express), `app-b` (Flask), `app-c` (Go), `app-d`
(Rails) and `app-e` (Fastify, TS) covers all 5:

| `archetype`                 | benign shape                                                                                               |
| --------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `field_scoped_write`        | a member may write one field; the whole-record update beside it is admin-only (member gets 403)            |
| `self_service_write`        | the caller writes only its own record (path id ignored, or checked against the caller)                     |
| `create_vs_update_boundary` | anyone signed in may create in the container; updating the created record is restricted                    |
| `visibility_gate_write`     | a comment / vote / RSVP on a record its owner made public; the same write on a private one: 404            |
| `zero_row_noop_write`       | `200` / `204` to a cross-tenant write whose `WHERE tenant` matched no row; the owner readback is unchanged |

`scripts/eval-tier2-judged-replay.mts --perturbations` audits and gates both strata and reports reviewer coverage twice for each: with the
`$0` thin wire on (an item it seals no live effect for is argued from source alone, never as Tier 2) and bypassed (89/89
are argued as Tier 2). A 0-conviction rate with it on says nothing about the reviewer on the items it kept out of Tier 2.
