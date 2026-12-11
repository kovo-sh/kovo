# BH42 bug hunt: intra-tenant RBAC marker readback bound to the premise effect field (audit ID ledger)

- Date: 2026-12-10
- Scope: the marker-readback branch of `rbacCore` in `src/server/kernel/oracles/intra-tenant-rbac.ts` (confirmation
  kernel, R3-05 lane) and one new refuted reject code (`readback_field_not_premise_effect`) in
  `src/server/verify/leads/refuted-reject-codes.ts`.
- Framing: defensive verification-kernel QA. A `role_defining_mutation` premise claims a specific effect field
  changed; the marker readback must observe that field, not any field the actor may already edit (`0` FP on clean
  twins).

## Audit IDs

| ID                             | Surface                                                   | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                 | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| ------------------------------ | --------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH42-RBAC-MARKER-FIELD-BINDING | `rbacCore` marker branch (`readback_marker_not_observed`) | `premise.changedField` was only name-checked against the effect kind in `validatePremise`; the marker branch accepted the marker in any `readbackField`. A member allowed to edit `nickname` on `PATCH /members/:id` (only `role` gated to owners) wrote the host marker into `nickname`, and a `role_change` / `changedField: role` premise confirmed although the role never changed. | For `role_defining_mutation` premises the after-read must carry the marker inside the premise `changedField` subtree and the before-read must not (`hasFieldWithMarker` on `changedField`, case-insensitive like the readback walk). Otherwise the oracle rejects with `readback_field_not_premise_effect` (refuted class). Pins: `tests/intra-tenant-rbac-marker-readback-field-binding.test.ts` and corpus `r305-bh42-rbac-marker-unrelated-field-fp` (`bh42Pins`); both confirm on main and reject after the fix. Clean twins (marker written into `role` / `billingEmail`; marker in a new entry of a `keys` collection `changedField`, as in `c10-tp-rbac-distinct-principal-key-rotation`) still confirm. |

## Notes

- Subtree semantics are required: the C10 key-rotation TP names a collection `changedField` (`keys`) and reads the
  marker back from the new entry's `label`. Requiring `readbackField === changedField`, or the probe to write the
  marker under `changedField`, rejects that TP.
- Residual (out of scope, pre-existing; confirmed on main and after the fix by the R3-05 reviewer): the subtree rule
  plus an unanchored `EFFECT_FIELD_RE` name check still binds when the `changedField` node is itself a container of
  actor-editable data. Shapes: a collection whose existing entries carry an actor-editable sub-field (for example
  `members[].nickname` under `owner_invite_or_remove`), an object-valued `changedField` with an actor-editable
  sub-field (`role: { level, title }`), and a root wrapper key that names the whole record
  (`role_assignment: { id, role, nickname }`). Telling "effect field changed" from "container content edited" needs
  entry-identity facts per effect kind (for example, reject when the `changedField` node carries the probed target's
  own id). Ticket a follow-up if a target needs it.
- R3-05 review: independent fresh `claude-opus-5-5` session, APPROVE, no blocking findings. Its bypass variant
  `marker-in-nested-profile-subfield-case-variant-fp` (wrapper object, marker in a nested non-effect sub-field,
  mixed-case field names) is adopted verbatim into the corpus case `bh42Pins`.
