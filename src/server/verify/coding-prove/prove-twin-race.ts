/**
 * Race twins of a `kovo.probe` that calls `kovo.sync([...])` (`layer: verify`): host twin custody on fresh lab forks of
 * the frozen `S_0`. The script names each phase ONCE; the host runs the whole phase list once per twin, each twin on its
 * own fork ({@link runTwinForks}, never interleaved), and stamps every recorded exchange's settlement role itself, so no
 * script slot bookkeeping, `twin` branch or serial loop exists:
 *
 *   - `race`: the burst twin first (`probe` fires its race as ONE `kovo.sync([...])` barrier: `parallel` arms), then
 *     one serial twin where the same `kovo.sync` awaits its arms one by one (`serial` arms). Running the burst BEFORE
 *     its serial control keeps the serial twin from riding a rolling window the burst would otherwise have consumed.
 *   - `race_mutual`: the burst twin, then two serial twins awaiting the arms A->B and B->A.
 *
 * The host picks the kind off the recorded burst ({@link raceTwinPlanOf}), never the script. Every twin is bracketed by
 * the owner readbacks the script marked, else by the host's own ({@link hostRaceBracket}), and re-reads `after` once more:
 * the settled tail read a lagging replica must agree with. On its fork, what ran before its `before` readback is
 * bracketed by whole reads of the fork's databases, so the conservation kernel sees whether the twin created its own
 * object ({@link twinSetupChangeOf}).
 *
 * The host learns that a probe races only while running it ({@link runMetRace}), so the race never runs on the fork its
 * earlier requests wrote: the round is replayed whole, its script once per twin, each pass on that twin's own fresh fork
 * ({@link runRaceTwinPasses}), so the twins start from equal state whatever the script sent before the race. The setup
 * runs once per pass, as the script wrote it. The burst pass goes first and its recorded arms name the serial twins that
 * follow ({@link raceTwinPlanOf}), so a script never says which kind of race it is. A round that also needs a second
 * approved origin (a single-use ticket the target redeems) replays the same way with those hops live, up to its race; the
 * twins then share that origin's state, so the serial ones run first ({@link replayPlanOf}).
 *
 * A run without a fork universe runs the same twins in order on the live target: the host admits them only when each
 * twin's setup minted its own fresh state ({@link liveFreshStateRefusalOf}); twins sharing state fail closed as
 * `fork_unavailable` before any kernel runs.
 *
 * Every twin: `setup` (its LAST request is the twin's `freshState`), `before` (`beforeRead`), the twin's arms, `after`
 * (`afterRead`); every thunk but `setup` receives what `setup` returned. A phase sending a wrong request count, a burst
 * twin whose probe sent outside its one barrier, or a setup that sent nothing fails closed before any
 * kernel runs (`sandbox_api_misuse` / the fork refusals). Selection and custody only: the untouched kernels judge the
 * round.
 */
import type { ProveSandboxMisuseCode } from '../leads/reject-lattice.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { type RaceFirstArm, withSyncTwinMode, type SyncTwinMode } from './prove-actor-surface.ts'
import type { DbOmittedTable, DbRowObservation } from '../../host-db-snapshot-log.ts'
import * as H from '../../kernel/oracles/protocol-state-helpers.ts'
import { foldRequestKey } from '../../kernel/support/protocol-state-fresh-state.ts'
import type { SetupRowChange, SetupStateChange } from '../../kernel/support/twin-state-binding.ts'
import { heldForDbSnapshot } from './prove-db-snapshot-hold.ts'
import type { ProveDbSnapshotPort } from './prove-host-ports.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import { burstReleasesOf } from './prove-burst.ts'
import type { ChoreographyDeps, ScriptCallback } from './prove-exchange-scope.ts'
import { KOVO_FORK_USAGE, forkMisuse } from './prove-auto-fork.ts'
import { FORK_COUNTER, targetProvenForkable } from './prove-fork-checkout.ts'
import {
  roundUniverseUseOf,
  type ForkRows,
  type RaceTwinReplay,
  type RaceTwinPlan,
  type TwinSetupRun,
} from './prove-fork-round-ledger.ts'
import {
  liveTwinUniverse,
  NO_TWIN_DB,
  runTwinForks,
  type TwinForkRole,
} from './prove-fork-universe.ts'
import { effectiveProveArgs, type SlotArm } from './prove-explicit-bindings.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import {
  armWitnessOf,
  freshStateOf,
  mutationCanariesOf,
  raceArmOf,
} from './prove-protocol-race-settlement.ts'
import { timedArmOf } from './prove-protocol-state-contracts.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { servedFreshStateValue } from './prove-race-fresh-state.ts'
import {
  dropRunCleanups,
  rewindScriptRun,
  scriptRunMarkOf,
  type ScriptRunMark,
} from './prove-race-pass-sign-ins.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import type {
  ProveCallTwins,
  ProveTwinKind,
  ProveTwinRun,
  ProveTwinUniverse,
} from './prove-sealed-round-facts.ts'

const RACE_USAGE =
  'await kovo.setup(async () => (await (await owner.fetch(createUrl, init)).json()).id); ' +
  'await kovo.probe(id => kovo.sync([() => owner.fetch(opUrl, init), () => owner.fetch(opUrl, init)]), ' +
  '{ observe?: id => owner.fetch(readUrl) })'

export const raceMisuse = (
  problem: string,
  code: ProveSandboxMisuseCode = 'sandbox_api_misuse',
): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.probe race: ${problem}`, RACE_USAGE, code)

/** The twin kinds of a race. */
type RaceTwinKind = Exclude<ProveTwinKind, 'prerequisite'>

/** The phases of a race, each a script thunk every twin re-runs. */
export interface RaceProveOptions {
  readonly setup: ScriptCallback
  readonly readbacks: TwinReadbacks
  readonly probe: ScriptCallback
}

/** Each twin's owner readbacks: the script's thunks, or the host's own `GET` of the raced target. */
export type TwinReadbacks =
  | { readonly kind: 'script'; readonly before: ScriptCallback; readonly after: ScriptCallback }
  | { readonly kind: 'host' }

/** Sends one host readback: a `GET` of `url` as `persona`, recorded in the round. */
type RaceReadPort = (persona: string, url: string) => Promise<RecordedProveExchange>

/** One twin's host readbacks around its race: a `GET` of the race arm's own target as its own sender. */
interface HostRaceBracket {
  /** The `before` readback hook `kovo.sync` awaits once its first arm is known and still unsent. */
  readonly firstArm: RaceFirstArm
  /** The `before` readback the hook sent (`null`: no arm of this twin ever reached `kovo.sync`). */
  readonly before: () => RecordedProveExchange | null
  /** One readback of the raced target after every arm completed. */
  readonly readAfter: (arm: RecordedProveExchange) => Promise<RecordedProveExchange>
}

function hostRaceBracket(read: RaceReadPort): HostRaceBracket {
  let before: RecordedProveExchange | null = null
  return {
    firstArm: {
      kind: 'host_read',
      read: async arm => {
        before = await read(arm.persona, arm.req.url)
        return before.exchangeId
      },
    },
    before: () => before,
    readAfter: arm => read(arm.actorPersona, arm.rawRequestUrl),
  }
}

/** One twin of a plan: what it is, the fork role its hops ride and how its `kovo.sync` releases. */
interface TwinStep {
  readonly role: 'parallel' | 'serial'
  readonly fork: TwinForkRole
  readonly sync: SyncTwinMode
}

const BARRIER: SyncTwinMode = Object.freeze({ kind: 'barrier' })
const BURST: TwinStep = { role: 'parallel', fork: 'race_parallel', sync: BARRIER }
const serialStep = (order: 'forward' | 'reverse'): TwinStep => ({
  role: 'serial',
  fork: 'race_serial',
  sync: { kind: 'serial', order },
})

/** The twins of one kind, in host order (the burst twin before its serial controls). */
function twinPlanOf(kind: RaceTwinKind): readonly TwinStep[] {
  switch (kind) {
    case 'race':
      return [BURST, serialStep('forward')]
    case 'race_mutual':
      return [BURST, serialStep('forward'), serialStep('reverse')]
    default:
      return assertNever(kind, 'RaceTwinKind')
  }
}

/** The twin kind a derived race plan is recorded and settled as. */
function kindOfPlan(plan: RaceTwinPlan): RaceTwinKind {
  switch (plan) {
    case 'race_2':
      return 'race'
    case 'race_mutual_3':
      return 'race_mutual'
    default:
      return assertNever(plan, 'RaceTwinPlan')
  }
}

/**
 * The serial twins a met race needs, read off its first run by the kernel's own request identity: both orders
 * (`race_mutual_3`) when its two arms are different requests, each carries its own effect witness (a `mutationCanary` its
 * setup never sent) and the round states no `allowedLimit`; else one serial twin (`race_2`). Only the recorded requests
 * count, so REST, GraphQL and JSON-RPC operations read alike.
 */
export function raceTwinPlanOf(
  core: ProveHostCore,
  state: RoundState,
  run: Pick<ProveTwinRun, 'fresh' | 'arms'>,
): RaceTwinPlan {
  if (effectiveProveArgs(state.bindings)['allowedLimit'] !== undefined) return 'race_2'
  const exOf = (id: string) => state.exchanges.find(e => e.exchangeId === id)!
  const [fresh, arms, canaries] = [exOf(run.fresh), run.arms.map(exOf), mutationCanariesOf(state)]
  const token = freshStateOf(fresh, arms, canaries, state.fork.scopes)?.token
  if (arms.length !== 2 || token === undefined) return 'race_2'
  const setupHandles = new Set(fresh.usedHandles)
  const keys = arms.flatMap(ex => {
    const witness = armWitnessOf(ex, canaries, setupHandles)
    const arm = raceArmOf(timedArmOf(core, state, ex))
    return witness === null ? [] : [foldRequestKey(arm, witness, token, H)]
  })
  return keys.length === 2 && keys[0] !== keys[1] ? 'race_mutual_3' : 'race_2'
}

export interface TwinProveDeps extends Pick<ChoreographyDeps, 'gate' | 'callScript'> {
  readonly core: ProveHostCore
  readonly state: RoundState
  /** The round's slot binder (the host stamps each twin's settlement roles through it). */
  readonly bindArms: (arms: readonly SlotArm[]) => void
  /** Writes one `params` object into the round's param store (`bindRoundParams`). */
  readonly bindParams: (params: unknown) => void
  /** Sends one host readback of a raced target (`readbacks: { kind: 'host' }`). */
  readonly read: RaceReadPort
}

/** The live target of a race whose target never proved able to fork, without an attestation that it never can. */
const UNPROVEN_LIVE: ProveTwinUniverse = Object.freeze({
  kind: 'live_fresh_state',
  forkUnavailable: 'no fork of this target was ever proven',
  attestation: 'unproven',
})

/** The live twins of a race on another approved origin: no fork of the target holds a copy of it. */
const OFF_TARGET_LIVE: ProveTwinUniverse = Object.freeze({
  kind: 'live_fresh_state',
  forkUnavailable: 'the race runs on a second origin, which no fork of the target serves',
  attestation: 'unproven',
})

/** What a race ran: its host twin custody, and the first twin's marked exchanges. */
export interface TwinProveOutcome {
  /** `pending`: a pass of a whole-round replay with serial twins still to run in later passes. */
  readonly twins: Extract<ProveCallTwins, { kind: 'twins' }> | { readonly kind: 'pending' }
  readonly setup: RecordedProveExchange
  readonly probe: RecordedProveExchange
  readonly before: RecordedProveExchange
  readonly after: RecordedProveExchange
}

type RunTwin = (
  step: TwinStep,
  universe: ProveTwinUniverse,
  db: ProveDbSnapshotPort,
) => Promise<ProveTwinRun>

/**
 * Where a re-run of script code in `universe` starts from. A forked twin's cleanups died with its fork; a live twin's
 * still owe the shared target their restore, so every one registered so far is kept.
 */
const passMarkOf = (
  state: RoundState,
  universe: ProveTwinUniverse,
  mark: ScriptRunMark,
): ScriptRunMark =>
  universe.kind === 'fork' ? mark : { ...mark, cleanups: new Set(state.deferred) }

/** Run one twin's script code from `mark`; the cleanups it registered on a fork end with it. */
async function fromMark<T>(
  { core, state }: Pick<TwinProveDeps, 'core' | 'state'>,
  universe: ProveTwinUniverse,
  mark: ScriptRunMark,
  run: () => Promise<T>,
): Promise<T> {
  rewindScriptRun(core, state, passMarkOf(state, universe, mark))
  try {
    return await run()
  } finally {
    dropRunCleanups(state, passMarkOf(state, universe, mark))
  }
}

/** What a twin's race starts from: a setup the host runs now, or the one its replay pass already ran. */
type TwinStart =
  | { readonly kind: 'run_setup' }
  | { readonly kind: 'ran'; readonly setup: TwinSetupRun; readonly checkout: ForkRows }

function runTwinStep(
  deps: TwinProveDeps,
  opts: RaceProveOptions,
  step: TwinStep,
  universe: ProveTwinUniverse,
  db: ProveDbSnapshotPort,
  start: TwinStart,
): Promise<ProveTwinRun> {
  const bracket = opts.readbacks.kind === 'host' ? hostRaceBracket(deps.read) : null
  return withSyncTwinMode(deps.state, step.sync, bracket?.firstArm ?? { kind: 'none' }, () =>
    runOneTwin(deps, opts, step, universe, db, bracket, start),
  )
}

/** `mark`: the round before any run of the call's thunks; each twin starts from it, so its setup re-runs whole. */
const twinRunnerOf =
  (deps: TwinProveDeps, opts: RaceProveOptions, mark: ScriptRunMark): RunTwin =>
  (step, universe, db) =>
    fromMark(deps, universe, mark, () =>
      runTwinStep(deps, opts, step, universe, db, { kind: 'run_setup' }),
    )

/** The outcome over the twins run so far (`runs`, never empty; `complete`: no twin follows); live ones sharing state refuse. */
function outcomeOf(
  { state }: Pick<TwinProveDeps, 'state'>,
  kind: RaceTwinKind,
  runs: readonly ProveTwinRun[],
  complete: boolean,
): TwinProveOutcome {
  const exOf = (id: string) => state.exchanges.find(e => e.exchangeId === id)!
  const refusal = liveFreshStateRefusalOf(runs, exOf)
  if (refusal !== null) throw raceMisuse(refusal, 'fork_unavailable')
  const first = runs[0]!
  const probeTwin = runs.find(r => r.role === 'parallel') ?? first
  return {
    twins: complete ? { kind: 'twins', of: kind, runs } : { kind: 'pending' },
    setup: exOf(first.fresh),
    probe: exOf(probeTwin.arms[0]!),
    before: exOf(first.before),
    after: exOf(first.after),
  }
}

const RACE_NEEDS_REPLAY =
  'fork_scope_unsupported — the race was met after the round sent requests: the host replays the whole script once ' +
  'per twin, each on its own fresh fork'
const RACE_LEFT_FORK =
  'fork_unavailable — the setup ended on a second origin, which no fork of the target serves: make its last request ' +
  'create the raced record on the target'

type RaceReplay = Extract<RaceTwinReplay, { readonly kind: 'replaying' }>

/**
 * A kind's twins, serial ones first: what twins sharing live state (the target's, or a second origin's) run as. A budget
 * they share can then only starve the burst, never make a lawful serial twin look refused.
 */
function serialFirstPlanOf(kind: RaceTwinKind): readonly TwinStep[] {
  const [burst, ...serials] = twinPlanOf(kind)
  return [...serials, burst!]
}

/** The twins of a race replay the host knows so far: its first one alone until that pass named the others. */
function replayPlanOf({ plan, secondOrigin }: RaceReplay): readonly TwinStep[] {
  switch (secondOrigin) {
    case 'refused':
      return plan === null ? [BURST] : twinPlanOf(kindOfPlan(plan))
    case 'live':
      return plan === null ? [serialStep('forward')] : serialFirstPlanOf(kindOfPlan(plan))
    default:
      return assertNever(secondOrigin, 'SecondOriginHops')
  }
}

/**
 * A race the host met only while running a plain probe thunk. In a replay pass ({@link runRaceTwinPasses}) it runs that
 * pass's one twin on the setup the pass already ran. Otherwise a forked round asks its runner for the replay. A live
 * round of a target proven forkable races only on another approved origin, which no fork serves: a twin's hop to the
 * target itself refuses unsent (`off_target`), and the runner replays such a round on forks with the second origin live. There, and on a target never proven forkable, the twins run in order on
 * live: unisolated, each on its own fresh state, the serial twins first (twins sharing one target also share any
 * account-wide budget, which a burst would drain and so make a lawful serial twin look refused by the raced object's own
 * limit).
 */
export function runMetRace(
  deps: TwinProveDeps,
  opts: RaceProveOptions,
  mark: ScriptRunMark,
): Promise<TwinProveOutcome> {
  const { core, state } = deps
  return deps.gate(async () => {
    const replay = state.fork.raceTwins
    if (replay.kind === 'replaying') {
      const { pass, runs } = replay
      if (pass === null || runs.length !== pass.index)
        throw raceMisuse('a round proves ONE race: fire one kovo.sync probe per script')
      const { index, universe, db, setup, checkout } = pass
      if (setup === null)
        throw raceMisuse('setup did not finish: it creates the state the race needs')
      const fresh = setup.recorded.at(-1)
      if (fresh !== undefined && fresh.origin !== new URL(core.targetOrigin).origin)
        throw raceMisuse(RACE_LEFT_FORK, 'fork_unavailable')
      pass.racing = true
      const step = replayPlanOf(replay)[index]!
      runs.push(await runTwinStep(deps, opts, step, universe, db, { kind: 'ran', setup, checkout }))
      const kind = replay.plan === null ? 'race' : kindOfPlan(replay.plan)
      const complete = replay.plan !== null && runs.length === replayPlanOf(replay).length
      return outcomeOf(deps, kind, [...runs], complete)
    }
    const use = roundUniverseUseOf(state.fork)
    switch (use) {
      case 'none':
        throw raceMisuse('setup sent no request: it creates the fresh state each twin starts from')
      case 'fork':
        if (state.fork.universe.kind !== 'prove_auto_fork')
          throw raceMisuse(
            'a race runs only in the main flow of a proof round, never inside a twin',
          )
        state.fork.raceTwins = { kind: 'demanded', secondOrigin: 'refused' }
        throw forkMisuse('kovo.probe', RACE_NEEDS_REPLAY, KOVO_FORK_USAGE, 'fork_scope_unsupported')
      case 'live': {
        const forkable = await targetProvenForkable(core, state)
        const { explore } = state.fork
        const witness = explore.kind === 'shared_recon_readonly' ? explore.unforkable : null
        const unforked = witness === null ? UNPROVEN_LIVE : liveTwinUniverse(witness)
        const live = forkable ? OFF_TARGET_LIVE : unforked
        const runTwin = twinRunnerOf(deps, opts, mark)
        const offTarget = { kind: 'off_target', replayable: false } satisfies RaceTwinReplay
        if (forkable) state.fork.raceTwins = offTarget
        try {
          const forward = await runTwin(serialStep('forward'), live, NO_TWIN_DB)
          const kind = kindOfPlan(raceTwinPlanOf(core, state, forward))
          core.onCounter?.(`coding_prove.prove.twins.${kind}`)
          const runs = [forward]
          for (const step of serialFirstPlanOf(kind).slice(1))
            runs.push(await runTwin(step, live, NO_TWIN_DB))
          return outcomeOf(deps, kind, runs, true)
        } finally {
          state.fork.raceTwins = offTarget.replayable
            ? { kind: 'demanded', secondOrigin: 'live' }
            : { kind: 'none' }
        }
      }
      default:
        return assertNever(use, 'RoundUniverseUse')
    }
  })
}

/**
 * Run a script's setup. In a race replay the pass notes it (its value, its requests, the fork's rows before it), so the
 * pass's twin starts from this one run instead of a second one.
 */
export async function runPassSetup(
  deps: Pick<TwinProveDeps, 'core' | 'state'>,
  run: () => Promise<unknown>,
): Promise<unknown> {
  const { exchanges, fork } = deps.state
  const pass = fork.raceTwins.kind === 'replaying' ? fork.raceTwins.pass : null
  if (pass === null) return run()
  const before = await forkRowsOf(deps, pass.db)
  const from = exchanges.length
  const value = await run()
  pass.setup = { value, recorded: exchanges.slice(from), before }
  return value
}

/**
 * The script phase of a whole-round race replay: `runScript` once per race twin ({@link replayPlanOf}), each pass on its own
 * fresh fork of `S_0` (disposed before the next one is checked out), without the sign-ins, params and cleanups of the pass
 * before (`prove-race-pass-sign-ins.ts`). The first pass's recorded arms name the passes that follow. A pass that
 * reached no race fails closed.
 */
export async function runRaceTwinPasses(
  core: ProveHostCore,
  state: RoundState,
  replay: RaceReplay,
  runScript: () => Promise<void>,
): Promise<void> {
  const deps = { core, state }
  const mark = scriptRunMarkOf(core, state)
  const roleAt = (i: number): TwinForkRole | null => replayPlanOf(replay)[i]?.fork ?? null
  await runTwinForks(core, state, RACE_USAGE, roleAt, (index, universe, db) =>
    fromMark(deps, universe, mark, async () => {
      const checkout = await forkRowsOf(deps, db)
      replay.pass = { index, universe, db, checkout, racing: false, setup: null }
      try {
        await runScript()
      } finally {
        replay.pass = null
      }
      const run = replay.runs[index]
      if (run === undefined)
        throw raceMisuse(
          'the replayed script never reached its kovo.sync race: race unconditionally',
        )
      if (replay.plan !== null) return
      replay.plan = raceTwinPlanOf(core, state, run)
      core.onCounter?.(`coding_prove.prove.twins.${kindOfPlan(replay.plan)}`)
    }),
  )
}

const unread = (reason: string): Extract<ForkRows, { readonly kind: 'unread' }> => ({
  kind: 'unread',
  reason,
})

/**
 * The rows of a fork's keyless tables, each under a key two reads of the twins' forks compare by: its cell tuple with
 * every instant read alike (`NULL` stays apart: no clock explains it), numbered among the rows of that tuple, so a
 * second copy is a row of its own. The NUL prefix keeps the key from ever spelling an id a setup served.
 */
function keyedKeylessRows(rows: readonly DbRowObservation[]): DbRowObservation[] {
  const seen = new Map<string, number>()
  const cellsText = (r: DbRowObservation): string => JSON.stringify([r.table, r.cells])
  const sorted = rows
    .map(r => [cellsText(r), r] as const)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return sorted.map(([, row]) => {
    const tuple = JSON.stringify(
      row.cells.map(c => {
        if (c.value.kind === 'null') return [c.column, null]
        return [c.column, c.valueClass === 'temporal' ? 'instant' : c.value.spelling]
      }),
    )
    const group = JSON.stringify([row.table, tuple])
    const occurrence = seen.get(group) ?? 0
    seen.set(group, occurrence + 1)
    return { ...row, pk: `\u0000keyless:${occurrence}:${tuple}` }
  })
}

async function forkRowsOf(
  deps: Pick<TwinProveDeps, 'core' | 'state'>,
  db: ProveDbSnapshotPort,
): Promise<ForkRows> {
  if (db.kind === 'unavailable') return unread(db.reason)
  const signal = effectiveRoundSignal(deps.state.signal)
  const scope = await heldForDbSnapshot(deps.core, deps.state.clock, () => db.captureScope(signal))
  if (scope.kind !== 'complete') return unread(`fork_db_${scope.kind}`)
  const rows = new Map<string, readonly [number, DbRowObservation]>()
  for (const [database, { capture }] of scope.byPlant) {
    if (capture.kind !== 'complete') return unread(`fork_db_${capture.kind}`)
    // A table the read left out may hold what tells the twins' objects apart.
    const keyless = scope.keylessByPlant.get(database)
    const readKeyless = (t: DbOmittedTable) =>
      t.reason === 'no_primary_key' && keyless !== undefined
    if (!capture.omittedTables.every(readKeyless)) return unread('fork_db_table_unread')
    for (const row of [...capture.rows, ...keyedKeylessRows(keyless ?? [])])
      rows.set(JSON.stringify([database, row.table, row.pk]), [database, row])
  }
  return { kind: 'read', rows, uniqueColumns: scope.uniqueColumnsByPlant }
}

/** One key spelling whatever its letter case or dashes (a UUID also reads as its raw bytes' hex). */
const foldedKey = (v: string): string => v.toLowerCase().replaceAll('-', '')

/** The rows that moved between two whole reads of one twin's fork. */
function rowChangeOf(universe: ProveTwinUniverse, pre: ForkRows, post: ForkRows): SetupStateChange {
  if (universe.kind !== 'fork') return unread(universe.forkUnavailable)
  if (pre.kind === 'unread') return pre
  if (post.kind === 'unread') return post
  const held = [...pre.rows.values()].flatMap(([, r]) =>
    r.cells.flatMap(c => (c.value.kind === 'text' ? [foldedKey(c.value.spelling)] : [])),
  )
  const rows = [...new Set([...pre.rows.keys(), ...post.rows.keys()])].flatMap(key => {
    const [was, now] = [pre.rows.get(key), post.rows.get(key)]
    const [before, after] = [was?.[1].cells ?? null, now?.[1].cells ?? null]
    if (JSON.stringify(before) === JSON.stringify(after)) return []
    const [database, { table, pk }] = (now ?? was)!
    const heldBefore = (v: string): boolean => {
      const folded = foldedKey(v)
      return held.some(h => h.includes(folded))
    }
    const unique = post.uniqueColumns.get(database)?.get(table) ?? []
    const newUniqueColumns = (before === null ? (after ?? []) : []).flatMap(c =>
      unique.includes(c.column) && c.value.kind === 'text' && !heldBefore(c.value.spelling)
        ? [c.column]
        : [],
    )
    const change = { database, table, pk, before, after, keyHeldBefore: heldBefore(pk) }
    return [{ ...change, newUniqueColumns }]
  })
  return { kind: 'observed', forkId: universe.forkId, rows }
}

/** The values of an inserted row's new unique columns: the public names it may be served by. */
const newCodesOf = (r: SetupRowChange): readonly string[] =>
  (r.after ?? []).flatMap(c =>
    c.value.kind === 'text' && r.newUniqueColumns?.includes(c.column) === true
      ? [c.value.spelling]
      : [],
  )

/**
 * What created the state a twin races, up to its `before` readback. The setup's own change when it inserted the object
 * its last response names: a sign-in or side object the script made earlier has a random id on every fork, which would
 * make equal twins read as different. Else everything since the fork's checkout, so an object made before the setup still
 * reads as created. A served row key decides before a served public code does: a side row's own unique value never hides
 * an object made earlier. The kernel re-proves the object from either one.
 */
function twinSetupChangeOf(
  universe: ProveTwinUniverse,
  fresh: RecordedProveExchange,
  reads: { readonly checkout: ForkRows; readonly setup: ForkRows; readonly now: ForkRows },
): SetupStateChange {
  const bySetup = rowChangeOf(universe, reads.setup, reads.now)
  const inserts = (change: SetupStateChange, namesOf: (r: SetupRowChange) => readonly string[]) =>
    change.kind === 'observed' &&
    change.rows.some(
      r =>
        r.before === null &&
        namesOf(r).some(name => fresh.responseBody.includes(JSON.stringify(name))),
    )
  const keyOf = (r: SetupRowChange) => [r.pk]
  if (inserts(bySetup, keyOf)) return bySetup
  const sinceCheckout = rowChangeOf(universe, reads.checkout, reads.now)
  return !inserts(sinceCheckout, keyOf) && inserts(bySetup, newCodesOf) ? bySetup : sinceCheckout
}

async function runOneTwin(
  deps: TwinProveDeps,
  opts: RaceProveOptions,
  step: TwinStep,
  universe: ProveTwinUniverse,
  db: ProveDbSnapshotPort,
  bracket: HostRaceBracket | null,
  start: TwinStart,
): Promise<ProveTwinRun> {
  const xs = deps.state.exchanges
  let setupValue: unknown = undefined
  const phase = async (fn: ScriptCallback) => {
    const from = xs.length
    const value = await deps.callScript(fn, [setupValue])
    return { value, recorded: xs.slice(from) }
  }
  const one = async (label: string, fn: ScriptCallback): Promise<RecordedProveExchange> => {
    const { recorded } = await phase(fn)
    if (recorded.length !== 1)
      throw raceMisuse(
        `${label} must send exactly one request in each twin (the ${step.role} twin sent ${recorded.length})`,
      )
    return recorded[0]!
  }
  const readScope = () => forkRowsOf(deps, db)
  const runSetup = async (): Promise<TwinSetupRun> => {
    const before = await readScope()
    return { ...(await phase(opts.setup)), before }
  }
  const setup = start.kind === 'ran' ? start.setup : await runSetup()
  const checkout = start.kind === 'ran' ? start.checkout : setup.before
  const fresh = setup.recorded.at(-1)
  if (fresh === undefined)
    throw raceMisuse(`setup sent no request in the ${step.role} twin: it creates the fresh state`)
  const reads = { checkout, setup: setup.before, now: await readScope() }
  const setupChange = twinSetupChangeOf(universe, fresh, reads)
  setupValue = setup.value
  const { readbacks } = opts
  const marked = readbacks.kind === 'script' ? await one('before', readbacks.before) : null
  // The host's `before` readback goes out inside the probe phase, ahead of its first arm: never one of its arms.
  const probePhase = async (fn: ScriptCallback) => {
    const { recorded } = await phase(fn)
    const hostRead = bracket?.before()?.exchangeId
    return { recorded: recorded.filter(e => e.exchangeId !== hostRead) }
  }
  const arms = await twinArmsOf(deps, opts, step, probePhase)
  const before = marked ?? bracket?.before() ?? null
  if (before === null)
    throw raceMisuse(
      `the ${step.role} twin has no before readback: fire the race with kovo.sync([...])`,
    )
  // The host reads the race's first thunk back in every twin: the reversed serial twin sent that one last.
  const reversed = step.sync.kind === 'serial' && step.sync.order === 'reverse'
  const target = arms.arms.at(reversed ? -1 : 0)!
  const readAfter = (): Promise<RecordedProveExchange> =>
    readbacks.kind === 'script' ? one('after', readbacks.after) : bracket!.readAfter(target)
  const after = await readAfter()
  // Each twin re-reads its after surface once more: the settled tail a lagging replica or async commit must match.
  const afterConfirm = await readAfter()
  deps.bindArms([
    ['freshState', fresh.exchangeId],
    ['beforeRead', before.exchangeId],
    ['afterRead', after.exchangeId],
    ...arms.arms.map((e): SlotArm => [step.role, e.exchangeId]),
  ])
  return Object.freeze({
    role: step.role,
    universe,
    setupFrom: setup.recorded[0]!.exchangeId,
    fresh: fresh.exchangeId,
    setupChange,
    readbacks: readbacks.kind,
    before: before.exchangeId,
    prerequisite: null,
    arms: arms.arms.map(e => e.exchangeId),
    after: after.exchangeId,
    afterConfirm: afterConfirm.exchangeId,
    releaseTick: arms.releaseTick,
  })
}

interface TwinArms {
  readonly arms: readonly RecordedProveExchange[]
  readonly releaseTick: number | null
}

/** The twin's arms: its probe's one barrier, or the same arms awaited one by one. */
async function twinArmsOf(
  deps: TwinProveDeps,
  opts: RaceProveOptions,
  step: TwinStep,
  phase: (fn: ScriptCallback) => Promise<{ readonly recorded: readonly RecordedProveExchange[] }>,
): Promise<TwinArms> {
  const releasedFrom = burstReleasesOf(deps.state).length
  const { recorded } = await phase(opts.probe)
  const released = burstReleasesOf(deps.state).slice(releasedFrom)
  const ids = recorded.map(e => e.exchangeId)
  switch (step.role) {
    case 'parallel': {
      const barrier = released[0]
      const exact =
        released.length === 1 &&
        barrier!.exchangeIds.length === ids.length &&
        barrier!.exchangeIds.every(id => ids.includes(id))
      if (!exact)
        throw raceMisuse(
          'the probe must fire its race as ONE kovo.sync([...]) barrier and send nothing else ' +
            `(the burst twin sent ${ids.length} request(s) over ${released.length} barrier(s))`,
        )
      return { arms: recorded, releaseTick: barrier!.releaseTick }
    }
    case 'serial':
      if (recorded.length < 2)
        throw raceMisuse(
          `the serial twin's probe sent ${recorded.length} request(s): fire the race with kovo.sync([...])`,
        )
      return { arms: recorded, releaseTick: null }
    default:
      return assertNever(step.role, 'TwinStep role')
  }
}

/**
 * Why live fresh-state twins (no fork universe: they share the live target) cannot be admitted, or `null` (forked
 * twins, or every live twin minted its own state). A twin's state is its own when its setup carried a host mint handle
 * every one of its arms carries, else the ONE value its setup response served that
 * every arm sends ({@link servedFreshStateValue}); none, or one another twin also minted, is shared state
 * a sibling twin may already have spent, so the round fails closed.
 */
function liveFreshStateRefusalOf(
  runs: readonly ProveTwinRun[],
  exOf: (id: string) => RecordedProveExchange,
): string | null {
  const live = runs.flatMap(r => (r.universe.kind === 'live_fresh_state' ? [r.universe] : []))
  if (live.length === 0) return null
  const prefix = `fork_unavailable — ${live[0]!.forkUnavailable}; the twins ran in order on the live target, but`
  const seen = new Map<string, string>()
  for (const run of runs) {
    const fresh = exOf(run.fresh)
    const acting = run.arms.map(exOf)
    const handle = fresh.usedHandles.find(h => acting.every(a => a.usedHandles.includes(h)))
    const served = handle === undefined ? servedFreshStateValue(fresh, acting) : null
    const id =
      handle !== undefined ? `minted:${handle}` : served === null ? null : `served:${served}`
    if (id === null)
      return (
        `${prefix} the ${run.role} twin's setup minted no fresh state its requests address (a fresh ` +
        "kovo.mint('mutationCanary') handle, or one id its response served that every arm sends)"
      )
    const twin = seen.get(id)
    if (twin !== undefined)
      return `${prefix} the ${twin} and ${run.role} twins share one setup state: each setup must create its own`
    seen.set(id, run.role)
  }
  return null
}
