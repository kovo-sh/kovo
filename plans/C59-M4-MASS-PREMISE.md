# C59 M4 — mass-assignment restricted-field premise cleanup

| ID                          | Fix                                                                                                                                                                                                |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C59-HIGH-STAR-RBAC-EXEC-M4A | `protocol-state-mass-premise.ts`: delete the dead `privileged_sibling_writer` kind; retire a standalone `capability_unlock` bracket as a sufficient restriction proof (JIT / PIM self-activation). |

Follow-up (wiring, outside the M4 kernel lease): `prove-protocol-state-settlement.ts` still builds only `capability_unlock` premises, so the settlement must source one of `schema_read_only`, `whitebox_server_managed`, `cross_tenant_reference`, or `whitebox_declared_restriction`. Until then every prove-path mass-assignment round fails closed as `restricted_premise_missing`; the `r3-05-mass-assign-*` custody-window pins carry a `schema_read_only` premise so the window veto stays covered at kernel level, and the prove/settlement tests pin the fail-closed outcome.
