# C59-W3-K4B-PREMISES-CLEANUP — M6 legacy deletion + zero-wordlist metamorphic firewall

Council `c59` Move M6 (`C59-HIGH-STAR-RBAC-EXEC: a`), Wave 3a, kernel lane (R3-05). Stream
`c59-w3-k4b-premises-cleanup`, target `agents/c59-cutover`.

| ID                            | Scope                                                                                     |
| ----------------------------- | ----------------------------------------------------------------------------------------- |
| `C59-W3-K4B-PREMISES-CLEANUP` | Delete retired `causal_escalation` premise; drop `isShareOrGrant` wordlist read; firewall |

## What landed

- `src/server/kernel/oracles/intra-tenant-rbac-premises.ts` (1139 -> 1126 LOC):
  - Deleted the dead `CausalEscalationPremise` type, its `isDynamicRolePremise` arm, the `validateCausalEscalation`
    stub and the readback guard. `DynamicRolePremise` is now `ServerPageGatePremise | DynamicSiblingDenialPremise`.
    A `causal_escalation` premise is now an unknown premise kind: it rejects fail-closed with `unknown_premise_kind`
    (`premise_gap`), the same lattice class as the deleted `invalid_causal_escalation_mode`.
  - `hasInterveningWindowMutation` no longer reads the fact-graph `isShareOrGrant` flag. That flag comes from a
    path / op-id / payload wordlist scanner. The window now uses structural custody only. Every committed mutation
    strictly inside the witness->probe window is contamination. That includes the actor's own mutations, because
    self-service elevation cannot be decided from the wire (the same reason Tier 3 was retired). One exchange is exempt:
    the host-custodied privileged control, and only when its request binds none of the actor's attested identities
    (`actorSubject` plus `actorCustody`). If no actor identity is attested, or the request cannot be decoded, the
    window fails closed.
- `src/server/kernel/oracles/intra-tenant-rbac.ts` (1048 -> 1047 LOC): stopped re-exporting `CausalEscalationPremise`.
- `src/server/verify/leads/reject-codes/rbac.ts`: removed `invalid_causal_escalation_mode`.
  `reject-lattice.ts` and `refuted-reject-codes.ts` never named it, so they are unchanged.
- `scripts/kernel-manifest.json`: running `gen-kernel-manifest --write` changed nothing, because kernel membership did
  not change.

## Verdict changes (all FP pins stay rejected; no TP pin changes)

All 182 intra-tenant RBAC corpus pins still match their verdict. Every TP pin still confirms. Some FP pins now reject
at an earlier gate, so their `expectedRejectedBy` changed (`Verdict-flip:` trailers):

- The 11 `r305-c32-causal-*` files and `r305-c32-w1-k2-reviewer-bypass-fp`: `invalid_causal_escalation_mode` ->
  `unknown_premise_kind`, because the premise kind was deleted.
- `r305-c32-review-c49-401-in-session-stepup-fp`: `sibling_401_denial_unguarded` -> `intervening_role_mutation`.
  The member's in-session step-up non-read is an actor mutation inside the window.
- `r305-c32-review-membership-role-only-forged-subject-fp` (2 pins): `sibling_not_collection_read_gate` ->
  `intervening_role_mutation`. The privileged control's request binds the premise's `actorSubject`.
- `r305-c32-review-scope-b-support-ticket-create-fp` and `r305-c32-review-ticket-create-self-userid-fp`:
  `sibling_not_collection_read_gate` -> `intervening_role_mutation`. No actor identity is attested, so the
  privileged-control exemption fails closed.

## Rejecting FP pin

`tests/parity/corpus/r305-c32-review-c59-k4b-opaque-window-mutation-fp.json` is registered in `INTRA_RBAC_PINS`.
Its pin signature is `intra_tenant_rbac_bfla/intervening_role_mutation`. Its `c32Pins` cover three cases plus a clean
twin:

- the actor's opaque, wordlist-invisible in-window mutation;
- a privileged control that binds the actor's subject under an opaque key;
- a privileged control with no attested actor identity.

The clean twin, with no in-window mutation, still confirms. The first two FP pins confirm on the pre-change kernel,
because the wordlist missed them. They are the bypass this change closes.

## Firewall + metamorphic guard

`tests/kernel-zero-wordlist-metamorphic.test.ts` (about 1s, $0, worker-gate) has three parts:

- **AST firewall.**
  - The pure c59 kernel files (`self-role-grant.ts`, `resource-scoped-rbac.ts`, `scoped-capability-lattice.ts`,
    `scoped-persona-rank.ts`) may not contain `RegExp` literals or constructors, `ROLE_RANK` / `CANONICAL_RANK`,
    role-vocabulary literals, role-keyed tables, or string-literal comparisons against a role-shaped read.
  - The c59 premise producers and settlements may not contain rank tables or role-set checks.
- **Ratchets (shrink-only).**
  - Rank-table readers across the transitive value-import closure are a frozen quarantine list.
  - So is the repo-wide set of files that import the legacy `ROLE_RANK` exports.
- **Metamorphic invariance.** 20 seeded opaque renamings are crossed with 4 structural self-grant permutations:
  path-segment role token `POST /roles/{id}/members`, integer bitmask `flags: 7`, role array, and a separate membership
  resource. `self_role_grant` keeps a 100% TP rate, and structurally ablated clean twins keep a 0.0% FP rate.

The stream brief named this file `tests/c59-zero-wordlist-metamorphic.test.ts`. It was renamed because the
`check-test-shape` ratchet rejects new test files with a sprint-ticket prefix such as `c59-`.
