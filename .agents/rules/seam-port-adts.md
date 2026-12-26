---
trigger: glob
globs:
  - 'src/server/**'
description: 'Make illegal seam states unrepresentable: no optional port methods or control fields; use tagged unions and assertNever.'
---

# Seam Ports & Discriminated-Union ADTs

1. **No optional port methods or control fields:** never mark port interface methods (`foo?: () => ...`) or required runtime/control fields (`deadlineMs`, `signal`, `openWorkspace`, policy flags) optional `?` with silent `if (!port.x) return skipped` fallbacks.
2. **Use required members or explicit ADTs:** model genuine mode differences as discriminated-union ADTs — e.g. `{ kind: 'bounded'; deadlineMs: number; signal: AbortSignal } | { kind: 'unbounded_test'; reason: string }` — handled by exhaustive switches using `assertNever`.
3. **One canonical test factory per port:** construct port fakes through a single typed test factory rather than ad-hoc partial object literals.
4. **Static guard:** enforced by `scripts/check-port-optionality.mts` in `worker-gate`, along with `scripts/check-adt-primitive-debt.mts` (shrink-only ratchet for primitive-obsession shapes: truncated-body pairs, raw header records, optional flag/data pairs, and raw string security sinks) and `scripts/check-adt-boundary-bans.mts` (shrink-only ratchet for raw boundary workarounds: bracket stripping, case-sensitive header indexing, ad-hoc form `URLSearchParams`, and raw body-truncation workarounds).
5. **2nd-hit representation bugs get an ADT:** on the second instance of a representation bug class (truncation, case-folding, duplicate keys, unbound reader, raw host string), the fix names the exact branded type or tagged union that makes a third instance a `tsc` compile error, landed alongside a `<2s` `scripts/static-invariants/<rule>.mts` plugin for the class.
6. **Four closed shapes for representation bugs that drop real findings:**
   - **Review question:** a closed tagged union with an explicit `unspecified` arm, switched with `assertNever`; an unknown class never falls through to a default scope.
   - **Kernel reject codes:** each oracle exports a type-only `XxxRejectCode` union (e.g. `DbRowDiffRejectCode`), and its `src/server/verify/leads/reject-codes/` registry uses `satisfies Record<XxxRejectCode, ...>`, so no code goes unmapped.
   - **State universe and origin:** always required, never `?` or a raw `string`: a tagged `canonical | fork | unattested` universe (`SightingUniverse`; `EgressUniverse` has only the first two arms) and the branded `CanonicalOrigin`.
   - **Request reading and proof slots:** a closed `empty | decoded | opaque_binary | unobserved` reading, never `string[] | null`; separate `{ single, controls }` slots, so a control never overwrites the probe.
