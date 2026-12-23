/**
 * `economic_conservation` universal candidate (kernel v8 family; auto-discovered, `oracle-module-contract.ts`
 * `UniversalRoleSlots`): a bare `kovo-run --prove` round settles it through its declared terminal path when its ONE
 * `kovo.prove` call either
 *   - ran `twins: 'race'`: a host-attested `kovo.sync` burst twin beside its serial twin, its arms carrying no
 *     `mutationCanary` effect witness (that canary race is `protocol_state`'s `mixed_op_race`); the terminal settlement
 *     hands it to the live conservation producer (`prove-conservation-producer.ts`), which reads the twin custody, or
 *   - marked a readback window: `setup` and `probe` the same replay-safe read (origin, method, URL) by ONE principal,
 *     beside a replay-safe `control` read; `roleSlots` then retags the three arms to the kernel readback role fields
 *     (exactly what `kovo.bind` writes) and the untouched kernel judges the transcript between them.
 */
import type { RouteCanSettle, UniversalRoleSlots } from '../oracle-module-contract.ts'
import type { ECON_CONTROL_READBACK_ROLES, ECON_READBACK_ROLES } from '../prove-econ-slot-roles.ts'
import { isReplaySafeReadMethod } from '../../../core/http/method-semantics.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { minted, unwitnessed, type SealedRoundFacts } from '../prove-sealed-round-facts.ts'

type ReadbackRole = (typeof ECON_READBACK_ROLES)[number]
type ControlRole = (typeof ECON_CONTROL_READBACK_ROLES)[number]

/**
 * Marked arm -> the family's kernel readback role fields (the bound-readback window of `ECON_ROLES`), type-checked
 * against the kernel-derived slot roles with no runtime import (a candidate's closure stays the route-row closure).
 */
export const roleSlots: UniversalRoleSlots = {
  setup: 'baselineReadback',
  control: 'controlBaselineReadback',
  probe: 'finalReadback',
} satisfies { setup: ReadbackRole; control: ControlRole; probe: ReadbackRole }

const raceTwins = (f: SealedRoundFacts): boolean =>
  f.twinKind === 'race' && f.burstReleases > 0 && !minted(f, 'mutationCanary')

const sameRead = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.origin === b.origin && a.method === b.method && a.rawRequestUrl === b.rawRequestUrl

/** One marked call reading the same resource as one principal on both sides of a replay-safe control read. */
function readbackWindow(f: SealedRoundFacts): boolean {
  if (f.arms.kind === 'none') return false
  const { setup, control, probe } = f.arms
  if (setup === null || control === null) return false
  return (
    [setup, control, probe].every(ex => isReplaySafeReadMethod(ex.method)) &&
    sameRead(setup, probe) &&
    setup.actorPersona === probe.actorPersona
  )
}

export const canSettle: RouteCanSettle = f =>
  unwitnessed(f) && (raceTwins(f) || (f.twinKind === 'none' && readbackWindow(f)))
