# Council #59 Move 3 (K2a): self role grant kernel oracle (audit ID ledger)

- Date: 2026-12-11
- Scope: confirmation-kernel core `evaluateSelfRoleGrant` (`src/server/kernel/oracles/self-role-grant.ts`) and its
  `scripts/kernel-manifest.json` entry (`assessSelfGrantAuthorityPremise`, `reachableFrom: []`, unwired core track).
- Framing: defensive verification-kernel QA. A principal reaching a gate after its own write is a self grant only when
  the gate serves the superior control's object under a host-verified authority premise; `0` FP on clean twins.

## Audit IDs

| ID                      | Kernel surface                                     | Defect (false positive)                                                                | Guard                                                                                               |
| ----------------------- | -------------------------------------------------- | -------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| C59-HIGH-STAR-RBAC-EXEC | `evaluateSelfRoleGrant` / premise ADT (new oracle) | Sanctioned scope changes (multi-org switch, inherited JIT activation) read as a grant. | Pre-grant non-authority, causal order, refresh-chain custody, quiesce, prior-run veto, twin replay. |

Pins: `r305-c59-self-grant-multiorg-switch-fp` (CT-SG1), `r305-c59-self-grant-inherited-jit-fp` (CT-SG2),
`tests/kernel-self-role-grant.test.ts`.

## R3-05 review (claude-opus-5-5)

Bypass: under the twin-overbind premise a member creates its own workspace through a self-service create route (owner of
the new scope, session switched), then the session-scoped gate route serves the new workspace's own object; a fresh twin
replays the same creation, so the twin premise could not separate it. Closed: `grantedAfterG` must serve the superior
control's object (`granted_object_not_superior`). Pin: `r305-c59-self-grant-own-workspace-fp` (FP + clean overbind twin
TP). Residual: object equality is exact, so personalized gate payloads fail closed (FN, not FP). The oracle stays unwired
(`reachableFrom: []`); the wiring stream must hand the host's superior-control and grant exchanges in unmodified.

## R3-05 review 2 (claude-opus-5-5)

Bypass: under the schema read-only premise, a foreign write sent before the denial but queued (`202` / job stub /
unanswered) commits inside the window. The member's ignored read-only write then "reads back" the owner's grant, and the
in-window quiesce scan (`mayLieInWindow` over `[deniedBeforeG, grantedAfterG]`) never saw the pre-window pending write.
Closed: any unsettled foreign write that does not strictly follow `grantedAfterG` fails `origin_not_quiesced`. Pin:
`r305-c59-self-grant-pending-async-write-fp` (FP + clean twin TP with the same queued write sent after the grant).

## R3-05 review 3 (claude-opus-5-5)

Bypass: the `whitebox_dto_overbind_or_unguarded_role_write` premise carried only the fresh-twin replay, never binding the
premise to anything `M` wrote. A member denied a team's gate calls an open self-service join route (any fresh member may
join), then the gate serves the superior control's object; a fresh twin replays the same join and is granted too, so the
twin cannot separate a sanctioned membership change from an overbind. Closed: the overbind premise ADT now names the
`requestFieldPath` `M` wrote, and that value must read back after `M` (`premise_write_not_read_back`, same check as the
schema premise; run after the twin so the existing pins keep their reject codes). Pin:
`r305-c59-self-grant-open-join-unbound-overbind-fp` (bodyless join, readback-not-the-written-field FP + clean overbound
role read-back TP); the own-workspace and inherited-JIT TP twins now cite their written role and its readback.

## R3-05 review 4 (claude-opus-5-5)

Bypass: the readback that both write premises rely on (`premise_write_not_read_back`) was bound to principal_a's actor and
order only, never to principal_a's own record. A member joins an open team through the sanctioned self-service route
while sending a role field the server ignores (its own record still reads `member`), and then cites a read of ANOTHER
member's record (the superior's `admin` role, a sibling roster entry, or a nested owner record inside its own self
read). The written value "reads back" and the chain confirmed under both the overbind and the schema premise. Closed:
the readback must be a self-anchored alive read (`principalSelfIdentity` at its path), its path must lie strictly inside
the self identity's record (never the identity leaf itself), and it may not descend into a nested record whose identity
key names another principal (`readback_not_self_record`, flash-suppliable). Pin:
`r305-c59-self-grant-foreign-record-readback-fp` (four FP readback shapes + clean own-record readback TP).
