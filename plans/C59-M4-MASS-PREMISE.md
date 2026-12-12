# C59 M4 — mass-assignment restricted-field premise cleanup

| ID                          | Fix                                                                                                                                                                                                |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C59-HIGH-STAR-RBAC-EXEC-M4A | `protocol-state-mass-premise.ts`: delete the dead `privileged_sibling_writer` kind; retire a standalone `capability_unlock` bracket as a sufficient restriction proof (JIT / PIM self-activation). |

Wiring (`Fixes: C59-M4-MASS-PREMISE`): `prove-protocol-state-settlement.ts` (`shapeMassAssign`) no longer builds `capability_unlock`; the sibling `prove-mass-assign-premise.ts` resolves a host-verified `schema_read_only` premise via `resolveFieldRestrictionPremise` from an OpenAPI / Swagger document the target served on the probe origin in the same round (`runtime_exchange` custody). No document, or one that only omits the field from an open DTO, still fails closed as `restricted_premise_missing`, and the resolver's rejection reasons go in the hint.

Open follow-ups (outside this lease):

- `oracle-spec-registry.ts` / `sdk-surface-spec.ts` / `prove-explicit-bindings.ts` still advertise the optional `capabilityDenied` / `capabilityGranted` roles; replace them with the in-round schema-document fetch (prompt/registry contract).
- `whitebox_server_managed` / `whitebox_declared_restriction` / `cross_tenant_reference` need declared settlement params (source anchors, foreign mint) before the settlement can source them.

## BH109 reconcile (`c59-w1-k2b-reconcile-bh109`, `Fixes: C59-M4-MASS-PREMISE`)

BH109 (`60df9ab08`..`d42d75c23`) hardened the `capability_unlock` bracket (`bindEvidence` operation + request-plane
replay, volatile and kernel-floor custody headers repeated verbatim), while C59 M4A retires that bracket as a
restriction proof. The reconcile keeps the retirement: `capabilityUnlockProven` and its header helpers are deleted,
because a retired kind never reaches them (`PREMISE_KINDS` gate, `restricted_premise_missing`).

- BH109 FP pins: every rejecting variant in `r3-05-mass-assign-{unlock-opaque-gql-sentinel,review-unlock-sentinel-carriers,review2-unlock-request-carriers,review3-unlock-replay-shape,review4-unlock-volatile-header,review5-unlock-floor-credential-header}-fp`
  stays at `confirmed: false` and now rejects as `restricted_premise_missing`. Each former confirming bracket twin
  becomes `unlock-bracket-retired-fp`, and each file gains a `schema_read_only` clean twin.
  `tests/mass-assign-capability-unlock-opaque-gql-bracket.test.ts` pins the opaque GraphQL brackets the same way.
- Evidence binding (down-only legacy list): the kernel file keeps its `evidence-binding` import. The raw
  benign-twin vs probe `operationKey` comparison now goes through `bindEvidence([operationRequirement(probe, twin)])`.
  Codec sentinel opIds such as `gql:truncated` are unobserved and never bind, and transport and origin must agree.
  `assessMassPremise` drops from 3 to 2 BH86 residual raw selections. Pin: corpus
  `r3-05-mass-assign-c59-opaque-twin-operation-fp`. Its variant pairs two different ambiguous GraphQL documents under
  a premise naming `gql:truncated`. It confirms under the raw comparison and rejects as `twin_operation_mismatch`
  after the fix; the named-mutation clean twin still confirms.
- Reject codes: the orphaned `capability_unlock_unproven` entry is deleted from
  `reject-codes/protocol-state.ts` (the registry split replaced the old `reject-lattice.ts` table).
- BH109's host-side `jwt_oauth_bypass` issued-credential custody (`presentsRoundIssuedCredential`) is unaffected.
