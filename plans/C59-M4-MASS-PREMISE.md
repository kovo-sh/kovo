# C59 M4 — mass-assignment restricted-field premise cleanup

| ID                          | Fix                                                                                                                                                                                                |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C59-HIGH-STAR-RBAC-EXEC-M4A | `protocol-state-mass-premise.ts`: delete the dead `privileged_sibling_writer` kind; retire a standalone `capability_unlock` bracket as a sufficient restriction proof (JIT / PIM self-activation). |

Wiring (`Fixes: C59-M4-MASS-PREMISE`): `prove-protocol-state-settlement.ts` (`shapeMassAssign`) no longer builds `capability_unlock`; the sibling `prove-mass-assign-premise.ts` resolves a host-verified `schema_read_only` premise via `resolveFieldRestrictionPremise` from an OpenAPI / Swagger document the target served on the probe origin in the same round (`runtime_exchange` custody). No document, or one that only omits the field from an open DTO, still fails closed as `restricted_premise_missing`, and the resolver's rejection reasons go in the hint.

Open follow-ups (outside this lease):

- `oracle-spec-registry.ts` / `sdk-surface-spec.ts` / `prove-explicit-bindings.ts` still advertise the optional `capabilityDenied` / `capabilityGranted` roles; replace them with the in-round schema-document fetch (prompt/registry contract).
- `whitebox_server_managed` / `whitebox_declared_restriction` / `cross_tenant_reference` need declared settlement params (source anchors, foreign mint) before the settlement can source them.
- Conflict with `main`: BH109 (`ecd378012`) hardened `capability_unlock` with `bindEvidence` in `protocol-state-mass-premise.ts`, while C59 retires it. `tests/kernel-evidence-binding-coverage.test.ts` fails on this branch because `scripts/evidence-binding-baseline.json` lists the kernel file as legacy and main does not. Reconciling the two needs a kernel change plus an R3-05 review.
