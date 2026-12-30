/**
 * The `economic_conservation` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`): the
 * kernel v8 family's one row, so every race / double-spend / conservation label settles here. It settles through the
 * terminal arm, which either
 *   - reads `twins: 'race'`: a host-attested `kovo.sync` burst twin beside its serial twin, its arms carrying no
 *     `mutationCanary` effect witness (that canary race is `protocol_state`'s `mixed_op_race`), through the live
 *     conservation producer (`prove-conservation-producer.ts`), or
 *   - judges a bound readback window. A universal round marks one with `setup` and `probe` the same replay-safe read
 *     (origin, method, URL) by ONE principal, beside a replay-safe `control` read; `roleSlots` then retags the three arms
 *     to the kernel readback role fields (exactly what a named `kovo.control` writes).
 */
import type { RouteCanSettle, UniversalRoleSlots } from '../oracle-module-contract.ts'
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import { ECON_CONSERVATION_ROWS } from '../oracle-spec-v8-rows.ts'
import type { ECON_CONTROL_READBACK_ROLES, ECON_READBACK_ROLES } from '../prove-econ-slot-roles.ts'
import { isReplaySafeReadMethod } from '../../../core/http/method-semantics.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { minted, unwitnessed, type SealedRoundFacts } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  isolation: { kind: 'origin_bound' },
  nonAuthz: true,
  effectPlane: 'state',
  proofFamily: 'protocol_state',
  // An object anonymous was served belongs to no principal whose balance could be broken.
  publicServe: { economic_conservation: 'refutes' },
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  menuRank: 270,
  personas: 'any',
  route: ['economic_conservation', 'terminal', 'race_condition'],
  aliases: [
    'race',
    'race_condition',
    'race_double_spend',
    'race_burst',
    'double_spend',
    'oversell',
    'inventory_oversell',
    'conserved_balance',
    'toctou',
  ],
  summary:
    'A conserved balance breaks: a concurrent burst beats its serial twin, or a readback window does not add up.',
  note:
    'Race: kovo.setup creates the balance, kovo.probe fires ONE kovo.sync barrier with observe reading that balance; ' +
    'omit kovo.control. ' +
    'Window: bind the readbacks around the mutations.',
  modes: [
    {
      // The host runs both twins and records every arm itself, so the script tags no role.
      spec: 'economic_conservation_race_twins race_twins | +witness |',
      ex: `const wallets = '/fixture-a/wallets/'
await kovo.setup(async () => (await a.fetch('/fixture-a/wallets', { method: 'POST', json: {} })).json())
// No kovo.control: the host replays the arms one by one on a fresh setup as the control.
await kovo.probe(
  w => kovo.sync([1, 2, 3].map(() => () => a.fetch(wallets + w.id + '/withdraw', { method: 'POST', json: { amount: 10 } }))),
  { observe: w => a.fetch(wallets + w.id) },
)`,
    },
    ...ECON_CONSERVATION_ROWS,
  ],
}

type ReadbackRole = (typeof ECON_READBACK_ROLES)[number]
type ControlRole = (typeof ECON_CONTROL_READBACK_ROLES)[number]

/**
 * Marked arm -> the family's kernel readback role fields (the bound-readback window of `ECON_ROLES`), type-checked
 * against the kernel-derived slot roles.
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
