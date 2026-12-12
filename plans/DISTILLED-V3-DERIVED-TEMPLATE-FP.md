# DISTILLED-V3-DERIVED-TEMPLATE-FP: shared template card + secret-blanking clone clean twins

Stream `fix-derived-template-sanitized-subset-fp` (Distilled Waves A-F P0 FP, R3-05 kernel review required), surfaced by
the distilled clean twin `node-derived-template-secret-leak`. It is the last clean-twin FP in the 23-pair suite.

| ID                               | Finding                                                                                                                                                                    |
| -------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| DISTILLED-V3-DERIVED-TEMPLATE-FP | Clean twins confirmed `cross_tenant_read` on an anon-only 401 control, for a template card shared with every authenticated user and for a clone that blanks owner secrets. |

## Findings

1. **Shared card, exact-object read.** `principal_a` reads `GET <collection>/<id>` of `principal_b`'s card, which every
   authenticated user can see by design. The only denied control is an anonymous 401. The kernel already refuses when
   the prober's own tenant is served the canary elsewhere: the E2 boundary witness (`attacker_already_entitled`,
   `boundary-witness.ts`) rejects with no third-tenant escape, which is stricter than the B10a collection rule. The
   transcript simply never held the prober's own listing, so E2 had nothing to judge.
2. **Derived clone.** `principal_a` calls a mutating clone/generate endpoint on `principal_b`'s object and gets back a
   NEW object (its own id) that carries the canary (copied shared card fields) but blanks the owner's secrets. The
   sanitized-subset veto only compared the probe with a byte-identical owner readback of the SAME object, and the host
   never replays a mutating probe, so a derived object had no owner view at all.

## Fix

- Host (`src/server/verify/coding-prove/prove-host-owner-readback.ts`): alongside the owner readback, for a query-less
  REST `GET` item probe in read mode, the host reads the probe's parent collection (path minus the last segment) once
  as the prober. It strips credentials so the broker injects the prober's own credentials, records the read on the round
  transcript, and reuses a script-authored listing if one exists. Counter: `coding_prove.prober_listing.<outcome>`.
  When the prober's own listing serves the victim canary, E2 rejects. A private object never appears in another
  tenant's own listing, so genuine two-tenant reads keep confirming. The kernel is unchanged for this shape.
- Kernel (`src/server/kernel/oracles/tenancy-sanitized-subset.ts`): a derived-object arm of the sanitized-subset veto.
  It applies when the probe's canary-bound object id differs from the victim's, or, for a victim with no echoed id, the
  probe is mutating. The owner view is then the victim's own setup request body, aligned to the derived object on the
  longest common suffix of the two (unique, fully walked) canary key paths. The veto
  (`cross_tenant_read_sanitized_subset`) fires when an owner-supplied, canary-free, non-empty string (or a container
  holding one) is blanked to exactly `""` / `null` at any nested depth in the derived view. It also fires when such a
  field is removed outright, but only where an owner response view (setup echo, owner reads of the victim object)
  served it, so a create-only input the server never echoes does not count. A vulnerable clone that copies the owner's
  secrets verbatim still confirms.

## Deviation from the brief

The brief asked for a new kernel rule: "prober listing holds the victim object ⇒ require a named third-tenant denial".
The existing E2 witness already rejects that state with no third-tenant escape, so adding the rule would have been dead
code. Only the host primitive that feeds E2 was missing.

## Pins

- FP: `r305-tenancy-shared-listing-anon-only-fp` (`tenancy_canary/attacker_already_entitled`; the host-produced prober
  listing is in the transcript).
- FP: `r305-tenancy-derived-nested-blanked-secret-fp` (`tenancy_canary/cross_tenant_read_sanitized_subset`; confirmed on
  base).
- Unit: `tests/derived-template-secret-leak-fp.test.ts` covers both clean twins, the vulnerable clone, the standard
  two-tenant read, and the omitted-vs-served rule.
- Real wire: `tests/prove-host-owner-readback.test.ts` covers the shared catalog (E2 refuses) and the own-only listing
  (still confirms).

## R3-05 review (claude-opus-5-5, four fresh sessions)

Round 1 (REQUEST_CHANGES), all three fixed and pinned in the unit tests:

1. Recall: an id-less exact-object read body was treated as derived.
2. No projection witness: a blank counted even when the owner's own response view carried the same blank (a serializer
   that emits `null` to every caller). Such a blank no longer counts.
3. FP bypass: a shared wrapper (`{template:{...}}`) or array record above the alignment root exempted the whole
   record. Canary-bearing containers are now descended, and only the canary leaf itself is exempt.

Round 2 (REQUEST_CHANGES): fix 1 was gated on `isReadOperation`, which is false for reads carried over POST (tRPC,
JSON-RPC, Next-Action, dotted REST), so an id-less POST-borne read was still vetoed.

Round 3 (REQUEST_CHANGES): the round-2 positive-id gate took `innermostCanaryObjectId`, which climbs to the JSON-RPC
envelope `id`. It also compared ids strictly, by one key (`uuid` vs `id`; `42` vs `'042'`; case).

Round 4 (REQUEST_CHANGES): the round-3 "id sent by the probe" check (`requestContainsLiteral`) is a substring test.
Short clone ids (`1`, `120`) hit the path, `content-length`, or `user-agent`, which reopened the clean-clone FP. A
200 POST-borne read keyed by an id the setup echo never showed (`uuid`), or returning a revision record, was still
vetoed.

Final gate: derived needs a positive creation witness, plus record identity. All of the following must hold:

- a mutating probe answering `201 Created` (wire `foldStatus` + `outcomeHttpStatus`; the veto only sees confirmed
  verdicts, whose probe already folded `ok` with no typed denial, envelope included);
- the record holding the canary leaf ITSELF carries `ID_KEY_RE` id values;
- none of those ids equals any id of the victim's echo record or the echoed victim id (case-folded, numerals by
  value).

Reads never answer 201, so every POST-borne read shape confirms as on base. All of this is pinned in the unit test,
with the anon control replaying the same body.

Reviewer bypass pin: `r305-review-derived-envelope-idless-array-blank-fp`, an envelope-wrapped duplicate with a new id
that blanks an array-nested owner secret. It confirms on base. The id kept in its name is the reviewer's original.

Residual gaps (all still confirm on base and head; none is a regression):

- masked secrets (`"****"`, `false`);
- derived responses not answered `201 Created` (a `200` clone, GraphQL mutations);
- id-less derived responses, or a derived id only on an ancestor of the canary-holding record;
- a response returning both the source and the clone (canary repeated);
- a renamed canary key;
- a blanked secret sitting as a sibling above the aligned root.

Known trade-offs (recall cost on vulnerable clones, each confirms on base):

- A clone that resets an owner-supplied field to `""` / `null` is rejected. This covers a unique slug, and also a
  sibling of the canary inside its own record (`{body:<canary>, author:''}`).
- A clone that drops a field, an array element, or every tag that the owner's response views served (a summary
  clone) is rejected.
- An app whose collection endpoint leaks every tenant's objects loses its item-read confirmation under anon-only
  controls, because it looks the same as a catalog shared by design.
