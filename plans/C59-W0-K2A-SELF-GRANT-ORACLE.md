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
