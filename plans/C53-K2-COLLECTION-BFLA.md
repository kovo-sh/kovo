# Council #53 Move 3 (K2): URL-segment function-surface wordlists (audit ID ledger)

- Date: 2026-12-10
- Scope: confirmation-kernel authorization impact (`assessAuthorizationImpact` in `oracle-invariants.ts`), the
  host-derived required role and credential-shape boundary credit in `evidence-provenance.ts` / `proof-receipt.ts`.
- Framing: defensive verification-kernel QA. Route wording is never authority evidence; `0` FP on clean twins.

## Audit IDs

| ID                      | Kernel surface                                                                                                   | Defect (false positive)                                                                                                                                                                                                                          | Guard                                                                                                                                                                                                                                                                                                                                                                                                                         |
| ----------------------- | ---------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C53-K2-COLLECTION-BFLA  | `FUNCTION_SURFACE_RE` (`oracle-invariants.ts`): read-only vertical BFLA gate and function-level write escalation | An English URL-segment wordlist marked any `/admin`, `/roles`, `/manage`, ... route as a role-exclusive function. A same-tenant bare collection read with an inverted sibling denial, or a lower-role create with no protected field, confirmed. | `ImpactInput.verifiedRolePremise`: only a `hostVerified: true` premise bound to the probe's exact method + route opens the function-surface gate. Unpremised bare collection GETs stay fail-closed unless cross-tenant / foreign-owner disclosure is proven. Pins: `c53-k2-collection-bfla-fp`, `tests/authz-role-premise-function-surface.test.ts` (wordlist routes, unbound / unverified premises, create-into-collection). |
| C53-K2-ADMIN-SURFACE-RE | `ADMIN_FUNCTION_SURFACE_RE` (`evidence-provenance.ts`)                                                           | The same wordlist granted credential-shape disclosure boundary credit (`isAdminDisclosureSurfaceForLowerRole`) and derived a required role for lower-role DELETEs on admin-worded routes.                                                        | Both consumers deleted. Credential-shape disclosure needs a cross-tenant or role differential; DELETE required role is no longer inferred from route wording.                                                                                                                                                                                                                                                                 |

## Follow-up

No producer sets `verifiedRolePremise` yet. Premised BFLA through `verifyReceipt` / `evaluateClaims` needs a host
role-premise hand-off (outside this lease); until then the gate stays closed.

R3-05 review (claude-opus-5-5): every behavioral change only removes an accept path; `verifiedRolePremise` is set by no
caller (`verifyReceipt` / `evaluateClaims` build `ImpactInput` literals), and `requiredRole` is now always `null` for mutating
receipts, so the function-surface gates are closed in production. Pin: `c53-k2-r305-admin-worded-delete-fp` (lower-role
DELETE on an admin-worded route confirmed on `main` via the derived required role + wordlist; rejects here). Residual for
the premise producer stream: `functionLevelEscalation` matches the premise on _any_ successful mutating probe, not the
assessed `mutatingProbe`; bind it to `mutatingProbe` before wiring a producer.
