/**
 * Deterministic 1-to-1 auto-settlement of an explore round's differential (`layer: verify`). Read AFTER the round from
 * raw host facts only: each diff call's bound exchange ids (`DiffCallRecord`), the recorded statuses, the persona the
 * host attributed each arm to, the round's mint ledger and the operator-attested persona tenants. It never settles:
 *
 *   - `bail_denied`: every diff's probe that answered was refused (`401` / `403` / `404`). The explore round was the one
 *     round; no proof round runs, so no quiesce lease is ever taken.
 *   - `promote`: the round's ONE diff is a cross-principal `2xx` match (owner control `2xx`, another persona's probe
 *     `2xx`) that exactly one registry `(oracle, mode)` fits. The worker replays the round's script through its
 *     untouched `kovo-run --prove` path (two rounds, kernel verdict); this module never confirms.
 *   - `held_destructive`: a `promote` whose explore round already left state a replay would mutate again (explore +
 *     two proof rounds = the script's writes 3x): its `afterEach` restores reported failures, or it committed a `2xx`
 *     state-changing request while no diff bound a committed `victimSetup` create. Fail closed: nothing replays; the
 *     one fit is rendered for an explicit `--prove`.
 *   - `ambiguous`: a match with several diff calls in the round, or with zero / several fitting registry modes. Fail
 *     closed: the candidate list is rendered for an explicit `--prove <oracle> --mode <mode>`.
 *   - `none`: anything else (no diff, a failed round, a same-persona diff, a non-`2xx` control, any other status).
 *
 * A registry mode fits a match iff (all read from `ORACLE_SPEC_REGISTRY`, never a name or wordlist): its persona
 * pairing is relational (not `any`) and witnessed by the two arms' attested personas; its `probe` may be an attested
 * persona (a `+anonprobe` mode judges only an anonymous probe); it needs no worker-supplied host witness or settlement
 * param; every required role is bound and every bound slot is a declared role (registry
 * synonyms included); every required mint was carried by a bound arm and every carried premise mint is required.
 */
import type {
  AutoSettleCandidate,
  CrossPrincipalMatch,
  DeniedProbeStatus,
  DestructiveHoldCause,
  ExploreAutoSettle,
} from '../../core/ports/explore-auto-settle.ts'
import { NO_AUTO_SETTLE } from '../../core/ports/explore-auto-settle.ts'
import { canonicalMethod, isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { kernelRoute } from '../../core/url/route-shape.ts'
import {
  witnessedPersonaPairings,
  type CapabilityPersonaFact,
} from '../../kernel/support/oracle-availability.ts'
import type { OracleModeSpec } from './oracle-spec-registry.ts'
import type { DiffCallRecord } from './prove-diff.ts'
import { describeOracles, roleTagsWithSynonyms } from './prove-oracle-routing.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { capabilityPersonaFactsOf } from './prove-host-helpers.ts'
import type { RoundState } from './prove-round-state.ts'

/** Post-round facts the reading needs (host-owned; the script supplies none of them). */
interface AutoSettleRoundFacts {
  /** The round finished without a script error (a failing script is never replayed as a proof). */
  readonly ok: boolean
  readonly calls: readonly DiffCallRecord[]
  readonly exchanges: readonly RecordedProveExchange[]
  /** The round's mint kind of a request-side handle (`undefined`: not a round mint). */
  readonly mintKindOf: (handle: string) => string | undefined
  /** The run's attested persona facts (`capabilityPersonaFactsOf`). */
  readonly personas: readonly CapabilityPersonaFact[]
  /** How many of the round's `afterEach` restores reported a failure (`cleanup_warnings`). */
  readonly cleanupWarnings: number
}

type CallReading =
  | { readonly kind: 'other' }
  | {
      readonly kind: 'denied'
      readonly op: string
      readonly probe: string
      readonly status: DeniedProbeStatus
    }
  | {
      readonly kind: 'match'
      readonly match: CrossPrincipalMatch
      readonly candidates: readonly AutoSettleCandidate[]
    }

const OTHER: CallReading = Object.freeze({ kind: 'other' })

const isDeniedStatus = (s: number): s is DeniedProbeStatus => s === 401 || s === 403 || s === 404
const is2xx = (s: number): boolean => s >= 200 && s < 300

/** Every mint kind some registry mode requires (a carried one of these must be consumed by the fitting mode). */
const PREMISE_MINT_KINDS: ReadonlySet<string> = new Set(
  describeOracles().flatMap(r => r.spec.modes.flatMap(m => m.requiredMints)),
)

/** `METHOD /path/template` of a recorded exchange (the `--op` a verdict's disposition keys). */
const opOf = (ex: RecordedProveExchange): string =>
  `${canonicalMethod(ex.method)} ${kernelRoute(ex.path)}`

/** True iff `slot` is `role` or one of its registry synonyms in `mode`. */
const slotFits = (mode: OracleModeSpec, role: string, slot: string): boolean =>
  roleTagsWithSynonyms([mode], role).includes(slot)

function modeFits(
  mode: OracleModeSpec,
  slots: readonly string[],
  carried: ReadonlySet<string>,
  pairings: ReadonlySet<string>,
): boolean {
  if (mode.personas === 'any' || !pairings.has(mode.personas)) return false
  // A match's probe is always an attested persona: a mode judging only an anonymous probe never fits it.
  if (mode.probePrincipal === 'anonymous') return false
  if (mode.requiresHostWitness || mode.requiredParams.length > 0) return false
  const declared = [...mode.requiredRoles, ...mode.optionalRoles]
  if (!mode.requiredRoles.every(role => slots.some(s => slotFits(mode, role, s)))) return false
  if (!slots.every(s => declared.some(role => slotFits(mode, role, s)))) return false
  const required: ReadonlySet<string> = new Set(mode.requiredMints)
  if (!mode.requiredMints.every(k => carried.has(k))) return false
  return [...carried].every(k => !PREMISE_MINT_KINDS.has(k) || required.has(k))
}

function readCall(call: DiffCallRecord, f: AutoSettleRoundFacts): CallReading {
  const byId = (id: string | null) =>
    id === null ? null : (f.exchanges.find(e => e.exchangeId === id) ?? null)
  const [control, probe] = [byId(call.control), byId(call.probe)]
  if (control === null || probe === null) return OTHER // an unrecorded arm never settles (fail closed)
  if (isDeniedStatus(probe.status))
    return { kind: 'denied', op: opOf(probe), probe: probe.actorPersona, status: probe.status }
  if (!is2xx(control.status) || !is2xx(probe.status)) return OTHER
  if (control.actorPersona === probe.actorPersona) return OTHER
  const match = { op: opOf(probe), control: control.actorPersona, probe: probe.actorPersona }
  const bound = (['victimSetup', 'control', 'beforeRead', 'probe', 'afterRead'] as const).flatMap(
    slot => {
      const ex = byId(call[slot])
      return ex === null ? [] : [{ slot, ex }]
    },
  )
  const carried = new Set(bound.flatMap(b => b.ex.usedHandles.flatMap(h => f.mintKindOf(h) ?? [])))
  const pair = f.personas.filter(p => p.id === match.control || p.id === match.probe)
  const pairings: ReadonlySet<string> = new Set(witnessedPersonaPairings(pair))
  const slots = bound.map(b => b.slot)
  const candidates = describeOracles().flatMap(route =>
    route.spec.modes
      .filter(mode => modeFits(mode, slots, carried, pairings))
      .map(mode => ({ oracle: route.canonical, mode: mode.mode, op: match.op })),
  )
  return { kind: 'match', match, candidates }
}

/** A recorded request the target committed: a state-changing method answered `2xx`. */
const committedWrite = (ex: RecordedProveExchange): boolean =>
  isStateChangingMethod(ex.method) && is2xx(ex.status)

/**
 * Why replaying the round would repeat a state mutation it did not own (`null`: safe to promote). Read from host facts
 * only: the cleanup failure count, the recorded methods / statuses, and the diff calls' bound `victimSetup` arms.
 */
function destructiveHoldOf(f: AutoSettleRoundFacts): DestructiveHoldCause | null {
  if (f.cleanupWarnings > 0) return 'cleanup_warnings'
  if (!f.exchanges.some(committedWrite)) return null
  const setupIds = new Set(f.calls.flatMap(c => (c.victimSetup === null ? [] : [c.victimSetup])))
  const createdOwnState = f.exchanges.some(e => setupIds.has(e.exchangeId) && committedWrite(e))
  return createdOwnState ? null : 'preexisting_state_mutation'
}

/** The round's auto-settlement reading (see the module doc). */
function autoSettleOfRound(f: AutoSettleRoundFacts): ExploreAutoSettle {
  if (!f.ok || f.calls.length === 0) return NO_AUTO_SETTLE
  const readings = f.calls.map(call => readCall(call, f))
  const matches = readings.flatMap(r => (r.kind === 'match' ? [r] : []))
  if (matches.length === 0) {
    const denied = readings.find(r => r.kind === 'denied')
    return denied?.kind === 'denied'
      ? { kind: 'bail_denied', op: denied.op, probe: denied.probe, status: denied.status }
      : NO_AUTO_SETTLE
  }
  const only = matches.length === 1 && f.calls.length === 1 ? matches[0]! : null
  if (only !== null && only.candidates.length === 1) {
    const [c] = only.candidates as [AutoSettleCandidate]
    const fit = { oracle: c.oracle, mode: c.mode, op: c.op, match: only.match }
    const cause = destructiveHoldOf(f)
    return cause === null
      ? { kind: 'promote', ...fit }
      : { kind: 'held_destructive', cause, ...fit }
  }
  const seen = new Set<string>()
  const candidates = matches
    .flatMap(m => m.candidates)
    .filter(c => {
      const key = `${c.oracle}\u0000${c.mode}\u0000${c.op}`
      return !seen.has(key) && (seen.add(key), true)
    })
  return {
    kind: 'ambiguous',
    diffCalls: f.calls.length,
    matches: matches.map(m => m.match),
    candidates,
  }
}

/**
 * The reading of an explore round the host opened: its exchanges, mint ledger, `afterEach` cleanup failures and the
 * run's attested personas.
 */
export function autoSettleOfExploreRound(
  core: Pick<ProveHostCore, 'personaMap'>,
  state: Pick<RoundState, 'exchanges' | 'mints'>,
  round: { readonly ok: boolean; readonly cleanupWarnings: number },
  calls: readonly DiffCallRecord[],
): ExploreAutoSettle {
  return autoSettleOfRound({
    ok: round.ok,
    cleanupWarnings: round.cleanupWarnings,
    calls,
    exchanges: state.exchanges,
    mintKindOf: handle => state.mints.get(handle)?.kind,
    personas: capabilityPersonaFactsOf(core.personaMap.values()),
  })
}
