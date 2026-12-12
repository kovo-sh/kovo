# XTR-SANITIZED-SUBSET-BLANKED-FP: sanitized-subset veto for blanked private fields

Stream `fix-tenancy-sanitized-subset-blanked-fields` (Kernel Review Required, FP_P0). This extends
[XTR-SANITIZED-SUBSET-FP](XTR-SANITIZED-SUBSET-FP.md).

| ID                              | Finding                                                                                                                                           |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| XTR-SANITIZED-SUBSET-BLANKED-FP | An exact-object read of an intentionally shared object confirmed `cross_tenant_read`. The server blanked private fields instead of removing them. |

## Finding

`isSanitizedSubset` counted a field as redacted only when the prober's view removed the key. Some apps share an object
across authenticated tenants and blank private fields to `""` or `null` in the non-owner view. The owner's read returns
a non-empty value for those fields. The probe then had the same keyset as the owner, so the strict-superset check
failed and the veto missed. This was a clean-twin `FP_P0` on an exact-object template read in the Distilled v2 cells.

## Fix

In `src/server/kernel/oracles/tenancy-sanitized-subset.ts`, an owner key counts as redacted when either of these holds:

- The probe's view omits the key.
- The probe's view holds exactly `""` or `null`, and the owner's value is substantive.

Every other invariant is unchanged:

- The probe's keys are a subset of the owner's keys.
- At least one redacted key holds a substantive owner value.
- The canary sits only in retained keys and never in a redacted key.
- The retained projection carries at least 2 further substantive keys.
- Every victim-persona view agrees.

Other empty-looking probe values never count as a blank: whitespace, `0`, `false`, `[]`, and `{}`. A blank over an
owner value that is already blank is not a redaction. A full-view BOLA, where the prober gets the owner's object
verbatim, has no redacted key and still confirms.

## Pins

- FP: `r305-tenancy-exact-object-blanked-secret-fp` (rejects with `cross_tenant_read_sanitized_subset`)
- TP twin (full-view BOLA): `r305-tenancy-access-connection-mode-not-grant-tp`
- Unit: `tests/tenancy-sanitized-subset-blanked-fields.test.ts`. It covers `""`, `null`, and mixed blanked and removed
  keys, a full-view BOLA, a blank over an already-blank value, other empty-looking values, a canary in a blanked key, a
  bare reference projection, a disagreeing blanked owner view, and extra probe keys.

## Known residual

This is the same accepted false-negative surface as XTR-SANITIZED-SUBSET-FP, now reached through blanking instead of
key removal. Suppose a private object leaks cross-tenant with 2 or more substantive keys besides the canary carrier, and
the app nulls a viewer-relative key for non-owners. That leak is vetoed.
