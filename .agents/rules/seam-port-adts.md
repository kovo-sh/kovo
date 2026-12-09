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
4. **Static guard:** enforced by `scripts/check-port-optionality.mts` in `worker-gate`.
