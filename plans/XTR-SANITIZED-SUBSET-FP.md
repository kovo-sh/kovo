# XTR-SANITIZED-SUBSET-FP: cross_tenant_read sanitized-subset false positive

Stream `fix-cross-tenant-read-sanitized-subset-fp` (Kernel Soundness FP_P0).

## Finding

On a shared user directory (`GET /api/users/:id` and the matching collection), the owner's readback returns public
plus owner-only keys, while another principal's readback of the same request goes through a server-side sanitizer
that strips the owner-only keys. A victim canary planted in a retained public key confirmed `cross_tenant_read`, even
though the server visibly enforced an owner/non-owner projection on that exact object.

## Fix

`src/server/kernel/oracles/tenancy-sanitized-subset.ts` adds a post-verdict veto, `sanitizedSubsetVeto`, which is wired
in `evaluateTenancyCanary` next to `priorRunGrantVeto`. The veto applies only to seeded read verdicts that already
confirmed. All of the following must hold:

- A victim-persona readback sent the byte-identical request: method, origin, path and query, body, and
  non-credential headers.
- That readback returned the probe's matched object with a strict superset of the probe's top-level keys.
- At least one stripped key holds a substantive value. Booleans, nulls, and empty values never count.
- The canary sits only in keys that both views retained.
- The retained projection carries at least two more substantive keys.
- Every victim view of that request agrees.

When the veto fires, it returns the refuted reject code `cross_tenant_read_sanitized_subset`. It uses no field or route
vocabulary.

## Pins

- FP: `v10-tenancy-canary-sanitized-subset-read-fp`
- TP twins: `v10-tenancy-canary-sanitized-subset-full-object-read-tp`, `v10-tenancy-canary-sanitized-subset-boolean-only-read-tp`
- Unit: `tests/tenancy-canary-sanitized-subset.test.ts`

## Known residual (accepted false-negative surface)

Suppose a private object's serializer hides owner-only metadata from non-owners but still returns two or more
substantive keys besides the canary carrier. Then a real cross-tenant leak of the retained keys is vetoed. A bare
`{id, plantedKey}` projection is not vetoed, which is why the existing issued-handle clean twins still confirm.
