/**
 * Live `economic_conservation` host producer (`layer: verify`): a raced `kovo.probe` round's two host-run
 * twins (`prove-twin-race.ts`) as the untouched kernel's `LiveEconomicConservationInput`, settled by
 * `kernel.evaluateUniversalImpact` and tapped into the run's KIS store. The v8 family's `terminal` settlement hands it
 * every `economic_conservation` round whose `kovo.probe` call the host ran as race twins ({@link settlesLiveConservation}).
 *
 *   - `concurrentBurst`: the burst twin's `before` readback, its ONE `kovo.sync` barrier's arms (`concurrency` = the
 *     barrier width), its `after` readback and its settled tail re-read (`afterConfirm`, Trap A1: a lagging replica or
 *     an unsettled write never reads as a lost update);
 *   - `serialTwin`: the serial twin's readbacks around the same arms awaited one by one, in the burst's own arm order
 *     (a mutual-exclusion race also ran the reversed order: its exchanges stay in the transcript, after both windows);
 *   - `binding`: each twin's own fresh object when its setup's server minted a distinct id ({@link twinBindingsOf}),
 *     witnessed by the fork's rows between its checkout or setup and the twin's `before` readback;
 *   - `transcript`: every exchange of the round, sealed (Trap A2: an uncited write inside a twin window refuses);
 *   - `leafPath`: the ONE numeric body leaf the serial arms moved between the serial twin's `before` readback and its
 *     settled tail re-read, read through the kernel's own wire-leaf extraction; none or several fail closed as
 *     `ambiguous_conservation_leaf` (the host never picks among candidates, and a stale `after` never hides the leaf), and
 *     so does a read-back the host did not read whole, whose text names that read-back;
 *   - `zeroInterveningMutations`: the twins' fork custody. Each twin dialed its own host-checked-out fork of `S_0`, so no other client's write
 *     reached either window (live fresh-state twins share the target with every other client: never attested, and the
 *     rejection names the recorded reason the twins had no forks, {@link forkLossOf}).
 * Every field is host custody; only the kernel decides the verdict.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { attestedTwinForkIds } from '../../core/ids/state-plane.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type { LiveEconomicConservationInput } from '../../kernel/oracles/conservation.ts'
import {
  mintFreshStatePairs,
  type RaceIsolationCustody,
  type TwinStateBinding,
} from '../../kernel/support/twin-state-binding.ts'
import {
  responseWireLeaves,
  wireLeafNumberAt,
  type WitnessedWireExchange,
} from '../../kernel/wire-leaves.ts'
import { ECON_CONTROL_READBACK_ROLES, ECON_READBACK_ROLES } from './prove-econ-slot-roles.ts'
import { mintEvaluationId, tapsOfEvaluation } from './prove-evaluation-identity.ts'
import { assertNever } from '../../run-status.ts'
import { reachedSecondOrigin } from './prove-auto-fork.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import { requestTargetsOf } from './prove-request-targets.ts'
import { type ConservationGapFacts, withRejectFacts } from './prove-reject-facts-types.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { roundTwinsOf, type ProveCallTwins, type ProveTwinRun } from './prove-sealed-round-facts.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'
import { sealRoundExchange } from './support/seal-round-exchange.ts'

const TWINS_FIX =
  'await kovo.setup(async () => (await (await owner.fetch(createUrl, init)).json()).id); ' +
  'await kovo.probe(id => kovo.sync([() => owner.fetch(spendUrl, init), () => owner.fetch(spendUrl, init)]), ' +
  '{ observe: id => owner.fetch(balanceUrl) })'

/** Why the host could not build the conservation input (each a typed reject before the kernel). */
export type ConservationGap =
  | {
      readonly kind: 'conservation_twins_missing'
      readonly detail: string
      readonly facts: ConservationGapFacts
    }
  | {
      readonly kind: 'ambiguous_conservation_leaf'
      readonly detail: string
      readonly facts: ConservationGapFacts
    }

export type ConservationShape =
  | {
      readonly kind: 'shaped'
      readonly input: LiveEconomicConservationInput
      readonly cited: readonly RecordedProveExchange[]
      /** The burst twin's first arm (the settlement's path template). */
      readonly probe: RecordedProveExchange
      readonly forkLoss: ForkLoss
    }
  | ConservationGap

/** Why the twins could not attest `zeroInterveningMutations` (`none`: the twins shared no live state). */
type ForkLoss = { readonly kind: 'none' } | { readonly kind: 'live_twins'; readonly detail: string }

type SettledTwin = LiveEconomicConservationInput['serialTwin']

type RoundTwins = Extract<ProveCallTwins, { kind: 'twins' }>

/** The burst twin and the serial twin awaiting the same arms in the same order (`null`: not the twins of one race). */
function raceTwinPairOf({ of, runs }: RoundTwins): {
  readonly burst: ProveTwinRun
  readonly serial: ProveTwinRun
} | null {
  if (of === 'prerequisite') return null
  const [burst, ...bursts] = runs.filter(r => r.role === 'parallel')
  const serials = runs.filter(r => r.role === 'serial')
  const wanted = of === 'race' ? 1 : 2
  // The forward order always runs before the reversed one.
  if (burst === undefined || bursts.length > 0 || serials.length !== wanted) return null
  return { burst, serial: serials[0]! }
}

/** The round's twins as the kernel's live conservation input (see the module doc). */
export function liveConservationInputOf(core: ProveHostCore, state: RoundState): ConservationShape {
  const twins = roundTwinsOf(state.proveCalls)
  const missing = (
    detail: string,
    lacks: Pick<ConservationGapFacts, 'missingSync' | 'missingObserve'>,
  ): ConservationGap => ({
    kind: 'conservation_twins_missing',
    detail: `${detail}: ${TWINS_FIX}`,
    facts: { kind: 'conservation_gap', ...lacks, detail },
  })
  const noTwins = { missingSync: true, missingObserve: !bracketed(state) }
  if (twins === null || twins.of === 'prerequisite')
    return missing(
      'economic_conservation reads the twins of ONE kovo.probe that calls kovo.sync',
      noTwins,
    )
  const pair = raceTwinPairOf(twins)
  if (pair === null) return missing('the round ran no burst + serial twin pair', noTwins)
  const { burst, serial } = pair
  const byId = new Map(state.exchanges.map(e => [e.exchangeId, e] as const))
  const exOf = (id: string): RecordedProveExchange => byId.get(id)!
  const seal = (id: string) => sealRoundExchange(core, state, exOf(id))
  const bindings = twinBindingsOf(serial, burst, exOf, seal)
  const twinOf = (run: ProveTwinRun, binding: TwinStateBinding): SettledTwin | null =>
    run.afterConfirm === null
      ? null
      : {
          before: seal(run.before),
          mutations: run.arms.map(seal),
          after: seal(run.after),
          afterConfirm: seal(run.afterConfirm),
          binding,
        }
  const [b, s] = [twinOf(burst, bindings.burst), twinOf(serial, bindings.serial)]
  if (b === null || s === null)
    return missing('a twin has no settled tail re-read of its after readback', {
      missingSync: false,
      missingObserve: true,
    })
  const moved = conservedLeafOf(movedNumericLeavesOf(s.before, s.afterConfirm))
  if (moved.kind === 'none') {
    const { detail } = moved
    return {
      kind: 'ambiguous_conservation_leaf',
      detail,
      facts: {
        kind: 'conservation_gap',
        missingSync: false,
        missingObserve: serial.readbacks === 'host',
        detail,
      },
    }
  }
  const input: LiveEconomicConservationInput = {
    leafPath: moved.path,
    zeroInterveningMutations: isolationOf(core, state, burst, serial),
    serialTwin: s,
    concurrentBurst: { ...b, concurrency: burst.arms.length },
    transcript: state.exchanges.map(e => sealRoundExchange(core, state, e)),
  }
  const ids = [burst, serial].flatMap(r => [r.fresh, r.before, ...r.arms, r.after, r.afterConfirm!])
  return {
    kind: 'shaped',
    input,
    cited: ids.map(exOf),
    probe: exOf(burst.arms[0]!),
    forkLoss: forkLossOf(core, state, twins),
  }
}

/** The kernel readback role fields a readback-window round binds. */
const ECON_ROLE_TAGS: ReadonlySet<string> = new Set([
  ...ECON_READBACK_ROLES,
  ...ECON_CONTROL_READBACK_ROLES,
])

/** Whether the round bound owner readbacks on both sides of its probe. */
const bracketed = (state: Pick<RoundState, 'exchanges'>): boolean =>
  ['beforeRead', 'afterRead'].every(tag => state.exchanges.some(e => e.roleTag === tag))

const SHARED_SECOND_ORIGIN = 'the twins shared a live second origin, which no fork copies'

/**
 * The twins' fork custody (a live fresh-state twin attests no isolation from other clients, nor do twins whose passes
 * reached a live second origin: what it served one twin may be worth more than what it served the other).
 */
function isolationOf(
  core: ProveHostCore,
  state: RoundState,
  burst: ProveTwinRun,
  serial: ProveTwinRun,
): RaceIsolationCustody {
  const [b, s] = [burst.universe, serial.universe]
  if (b.kind === 'fork' && s.kind === 'fork' && reachedSecondOrigin(core, state))
    return { kind: 'unisolated', reason: SHARED_SECOND_ORIGIN }
  if (b.kind === 'fork' && s.kind === 'fork')
    return { kind: 'own_forks', ...attestedTwinForkIds(b, s) }
  const live = [b, s].flatMap(u => (u.kind === 'live_fresh_state' ? [u.forkUnavailable] : []))
  return { kind: 'unisolated', reason: [...new Set(live)].join(', ') }
}

/**
 * The state each twin's requests address: its own object when the setups' servers served exactly one id pair that every
 * arm of its own twin sends (the kernel judges from `created` whether each setup made that object), else one shared
 * surface (the same id on every fork of `S_0`; the kernel compares bytes).
 */
function twinBindingsOf(
  serial: ProveTwinRun,
  burst: ProveTwinRun,
  exOf: (id: string) => RecordedProveExchange,
  seal: (id: string) => WitnessedWireExchange,
): { readonly serial: TwinStateBinding; readonly burst: TwinStateBinding } {
  const [setupS, setupB] = [seal(serial.fresh), seal(burst.fresh)]
  const sends = (run: ProveTwinRun, token: string): boolean =>
    run.arms.every(id => requestTargetsOf(exOf(id)).includes(token))
  const [pair, ...others] = mintFreshStatePairs(setupS, setupB).filter(
    p => sends(serial, p.serial) && sends(burst, p.burst),
  )
  if (pair === undefined || others.length > 0)
    return { serial: { kind: 'shared_surface' }, burst: { kind: 'shared_surface' } }
  return {
    serial: { kind: 'own_object', setup: setupS, token: pair.serial, created: serial.setupChange },
    burst: { kind: 'own_object', setup: setupB, token: pair.burst, created: burst.setupChange },
  }
}

/**
 * The host-recorded reason the twins ran on the live target instead of their own forks; on a target attested as never
 * forkable no script change helps.
 */
function forkLossOf(core: ProveHostCore, state: RoundState, twins: RoundTwins): ForkLoss {
  const live = twins.runs.flatMap(r => (r.universe.kind === 'live_fresh_state' ? [r.universe] : []))
  if (live.length === 0)
    return reachedSecondOrigin(core, state)
      ? { kind: 'live_twins', detail: SHARED_SECOND_ORIGIN }
      : { kind: 'none' }
  const reasons = [...new Set(live.map(u => u.forkUnavailable))].join(', ')
  const standing = live.every(u => u.attestation === 'permanently_unforkable')
    ? '; this target cannot be forked, so no script change gives the twins their own forks'
    : ''
  return {
    kind: 'live_twins',
    detail: `the twins ran on the live target, not on their own forks (${reasons})${standing}`,
  }
}

/** The serial twin's two read-backs, as the reject text names them. */
const READBACK_NAMES = { before: 'before', after: 'settled after' } as const
type ReadbackSide = keyof typeof READBACK_NAMES

/** The numbers that moved between two read-backs, or the first read-back the host did not read whole, and why. */
type MovedLeaves =
  | { readonly kind: 'read'; readonly paths: readonly string[] }
  /** The body goes on past what the host read. */
  | { readonly kind: 'cut_off'; readonly side: ReadbackSide }
  /** The host has the body, but not every value of it is a leaf (for example a repeated key, or more values than it lists). */
  | { readonly kind: 'read_in_part'; readonly side: ReadbackSide }

/** The one leaf that moved, or why there is none to judge. */
function conservedLeafOf(
  moved: MovedLeaves,
):
  | { readonly kind: 'one'; readonly path: string }
  | { readonly kind: 'none'; readonly detail: string } {
  switch (moved.kind) {
    case 'read': {
      const [path, ...others] = moved.paths
      if (path !== undefined && others.length === 0) return { kind: 'one', path }
      const detail =
        `the serial twin's before / settled after readbacks moved ${moved.paths.length} numeric body leaves ` +
        `(${moved.paths.join(', ') || 'none'}); read ONE surface whose only moving number is the conserved balance`
      return { kind: 'none', detail }
    }
    case 'cut_off': {
      const detail =
        `the serial twin's ${READBACK_NAMES[moved.side]} readback was cut off, so the balance may stand past the cut; ` +
        'read ONE smaller surface whose only moving number is the conserved balance'
      return { kind: 'none', detail }
    }
    case 'read_in_part': {
      const detail =
        `the serial twin's ${READBACK_NAMES[moved.side]} readback could be read only in part (for example, it repeats a ` +
        'key or holds more values than the host lists), so the balance may be among the unread values; read ONE smaller ' +
        'surface whose only moving number is the conserved balance'
      return { kind: 'none', detail }
    }
    default:
      return assertNever(moved, 'MovedLeaves')
  }
}

/** Canonical paths of the body leaves numeric on both readbacks whose value moved (kernel wire-leaf extraction). */
function movedNumericLeavesOf(
  before: WitnessedWireExchange,
  after: WitnessedWireExchange,
): MovedLeaves {
  const [pre, post] = [responseWireLeaves(before), responseWireLeaves(after)]
  for (const [side, ex, { kind, truncated }] of [
    ['before', before, pre],
    ['after', after, post],
  ] as const) {
    if (!truncated) continue
    const isCut = kind === 'opaque_cut' || carriesBrokerCutMark(ex.responseHeaders)
    return { kind: isCut ? 'cut_off' : 'read_in_part', side }
  }
  const paths = new Set(
    pre.leaves.filter(l => l.format !== 'hdr' && l.format !== 'cookie').map(l => l.path),
  )
  const moved = [...paths].filter(path => {
    const [x, y] = [wireLeafNumberAt(pre.leaves, path), wireLeafNumberAt(post.leaves, path)]
    return x !== null && y !== null && x !== y
  })
  return { kind: 'read', paths: moved }
}

/** Whether `input` settles a round of race twins through the live conservation kernel (else the family's v8 path). */
export function settlesLiveConservation(
  input: Pick<ProofScriptInput, 'oracle'>,
  state: Pick<RoundState, 'proveCalls'>,
): boolean {
  if (!resolveOracleRoute(input.oracle)?.dialects.some(d => d.mode === 'race_twins')) return false
  const twins = roundTwinsOf(state.proveCalls)
  return twins !== null && twins.of !== 'prerequisite'
}

/**
 * A declared race-twins oracle whose marked probe ran no `kovo.sync` twins, as its fallback settlement reports it
 * (`null`: another oracle, no `kovo.probe` call, or a readback-window round, whose bound window role is its own claim).
 */
export function raceTwinsGapOf(
  input: Pick<ProofScriptInput, 'oracle'>,
  state: Pick<RoundState, 'proveCalls' | 'exchanges'>,
): ConservationGapFacts | null {
  const races =
    resolveOracleRoute(input.oracle)?.dialects.some(d => d.mode === 'race_twins') === true
  const window = state.exchanges.some(e => e.roleTag !== undefined && ECON_ROLE_TAGS.has(e.roleTag))
  if (!races || window || state.proveCalls.length === 0 || roundTwinsOf(state.proveCalls) !== null)
    return null
  return {
    kind: 'conservation_gap',
    missingSync: true,
    missingObserve: !bracketed(state),
    detail:
      'the probe fired no kovo.sync([...]) barrier, so the host ran no burst + serial twin pair',
  }
}

/** `economic_conservation` race-twin settlement: the twins' live input -> the untouched kernel verdict, relayed. */
export function settleEconomicConservation(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, state)
  const shaped = liveConservationInputOf(core, state)
  if (shaped.kind !== 'shaped')
    return withRejectFacts(
      rejectedSettlement(pathTemplate, shaped.kind, shaped.detail, 'economic_conservation'),
      shaped.facts,
    )
  const verdict = core.kernel.evaluateUniversalImpact({
    oracle: 'economic_conservation',
    input: shaped.input,
  })
  if (shaped.input.concurrentBurst.binding.kind === 'own_object')
    core.onCounter?.('coding_prove.conservation.own_object_twins')
  const kis = core.kernelSnapshots
  if (kis.kind === 'bound')
    tapsOfEvaluation(kis, mintEvaluationId()).onScenarioOracleEvaluated({
      family: 'economic_conservation',
      input: shaped.input,
      verdict,
    })
  else core.onCounter?.(`coding_prove.kis_unavailable.${kis.reason}`)
  const resolvedPath = normalizePathTemplate(shaped.probe.path)
  if (!verdict.confirmed)
    return rejectedSettlement(
      resolvedPath,
      machineCode('economic_conservation_rejected', verdict.rejectedBy),
      shaped.forkLoss.kind === 'none'
        ? verdict.reason
        : `${verdict.reason}: ${shaped.forkLoss.detail}`,
      'economic_conservation',
    )
  return confirmedSettlement(verdict, resolvedPath, 'confirmed', {
    oracle: verdict.oracleId,
    mode: verdict.subRule,
    vulnClass: 'race_condition',
    evidence: verdict.evidence,
    exchangeIds: [...new Set(shaped.cited.map(e => e.exchangeId))],
  })
}
