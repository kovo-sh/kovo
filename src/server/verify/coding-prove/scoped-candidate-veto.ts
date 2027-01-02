/**
 * Which policy claims of a universal round its own wire already answers (`layer: verify`, pure).
 *
 * Several candidates judge one round. One may leave its claim to policy review (`effect_policy_open`) although a sibling's
 * kernel verdict, or the database sensor, shows that claim cannot hold: the page is a channel both sides write, the
 * object is the prober's own, anyone may read it, or the write changed nothing. Each such fact speaks for one effect plane
 * only, so it drops the claims of that plane and no other: a write that changed no row says nothing about what the same
 * response disclosed.
 *
 * A veto needs one exact probe exchange. A fact the round cannot tie to it drops nothing.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { EFFECT_POLICY_OPEN } from '../../core/ports/reject-reason-codes.ts'
import { siblingVetoKindOf } from '../leads/sibling-vetoes.ts'
import {
  type PrincipalPremise,
  principalPremiseOf,
} from './choreography/multi-oracle-resolution.ts'
import type { HopSettlementIntent } from './choreography/control-arm-builders.ts'
import type { MadeUpTwinOutcome } from './choreography/round-choreography-state.ts'
import { confirmedPairingOf } from './oracle-spec-compile.ts'
import {
  publicServeBearingOf,
  resolveOracleRoute,
  type ProveOracleRoute,
} from './prove-oracle-routing.ts'
import type { RoundExecutionResult } from './prove-round-state.ts'
import type { SealedRoundFacts, UniversalCandidateReject } from './prove-sealed-round-facts.ts'

/** One wire fact against the policy claims of its own effect plane. */
export type ScopedCrossCandidateVeto =
  /** The probe changed no row of any table of the lab's databases: it refutes write claims. */
  | { readonly kind: 'db_noop'; readonly vetoingOracle: string; readonly targetKey: string }
  /** The probed object is the prober's own: it refutes cross-tenant claims. */
  | { readonly kind: 'own_object'; readonly vetoingOracle: string; readonly targetKey: string }
  /** Anyone may do what the probe did: it refutes every claim an anonymous answer bears on. */
  | {
      readonly kind: 'public_access'
      readonly vetoingOracle: string
      readonly probeExchangeId: string
    }
  /**
   * Both tenants write the probed channel: it refutes a cross-tenant claim on that canary, and a same-tenant role claim on it
   * too (the two sides are no one tenant's).
   */
  | {
      readonly kind: 'bidirectional_shared_channel'
      readonly vetoingOracle: string
      readonly probeExchangeId: string
      readonly canaryHandle: string
    }

/** The `vetoingOracle` of what the host's read with made-up credentials was served: no candidate's verdict need state it. */
const MADE_UP_TWIN = 'host_made_up_twin'

/** The `vetoingOracle` of a fact the host's database sensor saw: no candidate's verdict states it. */
const DB_SENSOR = 'host_db_sensor'

type VetoFacts = Pick<SealedRoundFacts, 'arms' | 'mints' | 'ownerCanaryServedIn' | 'sensors'>

/** The one owner canary the probe was served (`null`: none, or several and the wire does not say which one is meant). */
function servedOwnerCanaryOf(f: VetoFacts, probeExchangeId: string): string | null {
  if (!f.ownerCanaryServedIn.has(probeExchangeId)) return null
  const owned = [...f.mints].flatMap(([handle, m]) => (m.kind === 'victimCanary' ? [handle] : []))
  return owned.length === 1 ? owned[0]! : null
}

/** Every veto the round's facts and its candidates' own rejections state, in candidate order (the sensor's first). */
export function scopedVetoesOf(
  f: VetoFacts,
  rejects: readonly Pick<UniversalCandidateReject, 'oracle' | 'reasonCode'>[],
): readonly ScopedCrossCandidateVeto[] {
  if (f.arms.kind === 'none') return []
  const { probe } = f.arms
  const probeExchangeId = probe.exchangeId
  const targetKey = `${probe.method} ${probe.origin}${probe.pathAndQuery}`
  const vetoes: ScopedCrossCandidateVeto[] = []
  // Only the whole-scope reading: an unchanged bracket never saw a write to a table nothing links to the probed row.
  if (f.sensors.dbDiff.kind === 'no_mutation')
    vetoes.push({ kind: 'db_noop', vetoingOracle: DB_SENSOR, targetKey })
  for (const { oracle: vetoingOracle, reasonCode } of rejects) {
    const kind = siblingVetoKindOf(reasonCode)
    switch (kind) {
      case null:
        break
      case 'own_object':
        vetoes.push({ kind, vetoingOracle, targetKey })
        break
      case 'public_access':
        vetoes.push({ kind, vetoingOracle, probeExchangeId })
        break
      case 'bidirectional_shared_channel': {
        const canaryHandle = servedOwnerCanaryOf(f, probeExchangeId)
        if (canaryHandle !== null)
          vetoes.push({ kind, vetoingOracle, probeExchangeId, canaryHandle })
        break
      }
      default:
        return assertNever(kind, 'SiblingVetoKind')
    }
  }
  return vetoes
}

/**
 * `out` with the veto the round's made-up read states: a page any cookie opens is public whoever signed the probe in. The
 * tenancy verdict says so itself only for a reader with a tenant, and an account the script signed in has none. Read after
 * the candidates settled, since their preparations send that read.
 */
export function withMadeUpTwinVeto(
  out: RoundExecutionResult,
  arms: VetoFacts['arms'],
  twins: ReadonlyMap<string, MadeUpTwinOutcome>,
): RoundExecutionResult {
  const { witness } = out
  if (witness?.kind !== 'unconfirmed' || arms.kind === 'none') return out
  const probeExchangeId = arms.probe.exchangeId
  const twin = twins.get(probeExchangeId)
  if (twin?.kind !== 'settled' || twin.asked !== 'page_twin' || !twin.isPublic) return out
  const veto = { kind: 'public_access', vetoingOracle: MADE_UP_TWIN, probeExchangeId } as const
  return { ...out, witness: { ...witness, scopedVetoes: [...witness.scopedVetoes, veto] } }
}

/** Whether every mode of the route that names an operation names a write. */
const claimsWriteOnly = ({ spec }: ProveOracleRoute): boolean =>
  spec.modes.some(m => m.mode === 'write') && !spec.modes.some(m => m.mode === 'read')

const premiseOf = ({ spec }: ProveOracleRoute): PrincipalPremise =>
  principalPremiseOf(confirmedPairingOf(spec))

/** Whether `veto` speaks for the effect `oracle` claims. An oracle no route names is on no plane, so nothing drops it. */
export function vetoReaches(veto: ScopedCrossCandidateVeto, oracle: string): boolean {
  const route = resolveOracleRoute(oracle)
  // A cross-site claim is its own recording, never the round's marked probe.
  if (route === null || route.spec.effectPlane !== 'state') return false
  switch (veto.kind) {
    case 'db_noop':
      return claimsWriteOnly(route)
    case 'own_object':
      return premiseOf(route) === 'cross_tenant'
    case 'bidirectional_shared_channel':
      return premiseOf(route) !== 'unstated'
    case 'public_access':
      return publicServeBearingOf(route.spec.sealedAs ?? route.canonical) === 'refutes'
    default:
      return assertNever(veto, 'ScopedCrossCandidateVeto')
  }
}

/** The policy claims of a rejected set, split by whether the round's own wire already answers them. */
export interface OpenPolicyClaims {
  /** The oracles left to policy review, each once, in reject order. */
  readonly open: readonly string[]
  readonly vetoed: readonly { readonly oracle: string; readonly by: ScopedCrossCandidateVeto }[]
}

export function openPolicyClaimsOf(
  rejects: readonly Pick<UniversalCandidateReject, 'oracle' | 'reasonCode'>[],
  vetoes: readonly ScopedCrossCandidateVeto[],
): OpenPolicyClaims {
  const claimed = new Set(
    rejects.flatMap(r => (r.reasonCode === EFFECT_POLICY_OPEN ? [r.oracle] : [])),
  )
  const open: string[] = []
  const vetoed: { oracle: string; by: ScopedCrossCandidateVeto }[] = []
  for (const oracle of claimed) {
    const by = vetoes.find(v => vetoReaches(v, oracle))
    if (by === undefined) open.push(oracle)
    else vetoed.push({ oracle, by })
  }
  return { open, vetoed }
}

/**
 * `open` without the claims that contradict the boundary the probe crossed. One access is either a tenancy claim or a
 * same-tenant role claim, so where routes of both kinds (`preProbeIntent`) left one open, only the kind the host resolved
 * for the probe (`crossed`) is reviewed. A route of neither kind stays, and so does every claim when none of the resolved
 * kind is open.
 */
export function withoutContradictedClaim(
  open: readonly string[],
  crossed: HopSettlementIntent['kind'],
): readonly string[] {
  const kindOf = (oracle: string) => resolveOracleRoute(oracle)?.preProbeIntent ?? 'none'
  if (crossed === 'none' || !open.some(oracle => kindOf(oracle) === crossed)) return open
  return open.filter(oracle => ['none', crossed].includes(kindOf(oracle)))
}
