/**
 * `kovo.prove({ twins, setup, before, probe, after, control?, prerequisite? })` (`layer: verify`): host twin custody
 * on fresh lab forks of the frozen `S_0`. The script names each phase ONCE as a thunk; the host runs the whole phase
 * list once per twin, each twin on its own fork ({@link runTwinForks}, never interleaved), and stamps every recorded
 * exchange's settlement role itself (the round's `kovo.bind`), so no script slot bookkeeping, `twin` branch or serial
 * loop exists:
 *
 *   - `race`: the burst twin first (`probe` fires its race as ONE `kovo.sync([...])` barrier: `parallel` arms), then
 *     one serial twin where the same `kovo.sync` awaits its arms one by one (`serial` arms). Running the burst BEFORE
 *     its serial control keeps the serial twin from riding a rolling window the burst would otherwise have consumed.
 *   - `race_mutual`: the burst twin, then two serial twins awaiting the arms A->B and B->A.
 *   - `prerequisite`: refusal (`control` alone: the terminal request without its prerequisite), omission (`probe`, a
 *     different terminal request) and control (`prerequisite`, then `control`) twins, in that order.
 *
 * Every race twin re-reads `after` once more: the settled tail read a lagging replica must agree with. On its fork, what
 * ran before its `before` readback is bracketed by whole reads of the fork's databases, so the conservation kernel sees
 * whether the twin created its own object ({@link twinSetupChangeOf}).
 *
 * A race the host met only while running a plain probe ({@link runMetRace}) never runs on the fork its earlier requests
 * wrote: the round is replayed whole, its script once per twin, each pass on that twin's own fresh fork
 * ({@link runRaceTwinPasses}), so the twins start from equal state whatever the script sent before the race. The setup
 * runs once per pass, as the script wrote it. The burst pass goes first and its recorded arms name the serial twins that
 * follow ({@link raceTwinPlanOf}), so a script never says which kind of race it is.
 *
 * A run without a fork universe runs the same twins in order on the live target: the host admits them only when each
 * twin's setup minted its own fresh state ({@link liveFreshStateRefusalOf}); twins sharing state fail closed as
 * `fork_unavailable` before any kernel runs.
 *
 * Every twin: `setup` (its LAST request is the twin's `freshState`), `before` (`beforeRead`), the twin's arms, `after`
 * (`afterRead`); every thunk but `setup` receives what `setup` returned. A phase sending a wrong request count, a burst
 * twin whose probe sent outside its one barrier, or a round that already sent a request fails closed before any
 * kernel runs (`sandbox_api_misuse` / the fork refusals). Selection and custody only: the untouched kernels judge the
 * round.
 */
import type { ProveSandboxMisuseCode } from '../leads/reject-lattice.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { withSyncTwinMode, type SyncTwinMode } from './prove-actor-surface.ts'
import type { DbRowObservation } from '../../host-db-snapshot-log.ts'
import * as H from '../../kernel/oracles/protocol-state-helpers.ts'
import { foldRequestKey } from '../../kernel/support/protocol-state-fresh-state.ts'
import type { SetupStateChange } from '../../kernel/support/twin-state-binding.ts'
import { heldForDbSnapshot } from './prove-db-snapshot-hold.ts'
import type { ProveDbSnapshotPort } from './prove-host-ports.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import { hostRaceBracket, type HostRaceBracket, type RaceReadPort } from './prove-race-probe.ts'
import { burstReleasesOf } from './prove-burst.ts'
import type { ChoreographyDeps, ScriptCallback } from './prove-exchange-scope.ts'
import { KOVO_FORK_USAGE, forkMisuse } from './prove-auto-fork.ts'
import { FORK_COUNTER, targetProvenForkable } from './prove-fork-checkout.ts'
import {
  roundUniverseUseOf,
  type ForkRows,
  type RaceTwinPlan,
  type TwinSetupRun,
} from './prove-fork-round-ledger.ts'
import {
  liveTwinUniverse,
  NO_TWIN_DB,
  runTwinForks,
  type TwinForkRole,
} from './prove-fork-universe.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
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
import {
  isProveTwinKind,
  PROVE_TWIN_KINDS,
  type ProveCallTwins,
  type ProveTwinKind,
  type ProveTwinRole,
  type ProveTwinRun,
  type ProveTwinUniverse,
} from './prove-sealed-round-facts.ts'

export const KOVO_PROVE_TWINS_USAGE =
  "await kovo.prove({ twins: 'race' | 'race_mutual', setup: () => owner.fetch(createUrl, init), before: s => " +
  'owner.fetch(readUrl), probe: s => kovo.sync([() => owner.fetch(opUrl, init), ...]), after: s => owner.fetch(readUrl) })' +
  " | kovo.prove({ twins: 'prerequisite', setup, before, control: s => terminal(s), probe: s => omission(s), " +
  'prerequisite: s => approve(s), after })'

const misuse = (
  problem: string,
  code: ProveSandboxMisuseCode = 'sandbox_api_misuse',
): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.prove twins: ${problem}`, KOVO_PROVE_TWINS_USAGE, code)

/** The phases of a twins call, each a script thunk (validated by {@link twinProveOptionsOf}). */
export interface TwinProveOptions {
  readonly kind: ProveTwinKind
  readonly setup: ScriptCallback
  readonly readbacks: TwinReadbacks
  readonly probe: ScriptCallback
  /** `prerequisite` twins only: the terminal request (and its prerequisite step). */
  readonly terminal: { readonly kind: 'none' } | TerminalPhases
}

/** Each twin's owner readbacks: the script's thunks, or the host's own `GET` of the raced target. */
export type TwinReadbacks =
  | { readonly kind: 'script'; readonly before: ScriptCallback; readonly after: ScriptCallback }
  | { readonly kind: 'host' }

interface TerminalPhases {
  readonly kind: 'terminal'
  readonly control: ScriptCallback
  readonly prerequisite: ScriptCallback
}

const thunkOf = (opts: Readonly<Record<string, unknown>>, key: string): ScriptCallback | null => {
  const v = opts[key]
  if (v === undefined) return null
  if (typeof v !== 'function')
    throw misuse(
      `${key} must be a thunk: every twin re-runs it on its own fresh fork (a recorded response cannot)`,
    )
  return v as ScriptCallback
}

/** The validated phases of a `kovo.prove` options object carrying `twins` (every refusal before any request). */
export function twinProveOptionsOf(opts: Readonly<Record<string, unknown>>): TwinProveOptions {
  const kind = opts['twins']
  if (!isProveTwinKind(kind)) throw misuse(`twins must be one of ${PROVE_TWIN_KINDS.join(', ')}`)
  const observe = thunkOf(opts, 'observe')
  const setup = thunkOf(opts, 'setup')
  const probe = thunkOf(opts, 'probe')
  const control = thunkOf(opts, 'control')
  const prerequisite = thunkOf(opts, 'prerequisite')
  if (observe !== null && (opts['before'] !== undefined || opts['after'] !== undefined))
    throw misuse('observe and before / after both mark the owner readbacks: pass one of them')
  const before = observe ?? thunkOf(opts, 'before')
  const after = observe ?? thunkOf(opts, 'after')
  if (setup === null)
    throw misuse('setup is required: it creates the fresh state each twin starts from')
  if (before === null || after === null)
    throw misuse(
      'before and after (or observe) are required: each twin reads the state it races on both sides',
    )
  if (probe === null) throw misuse('probe is required')
  const terminal: TwinProveOptions['terminal'] =
    kind === 'prerequisite'
      ? terminalOf(control, prerequisite)
      : noTerminal(kind, control, prerequisite)
  return { kind, setup, readbacks: { kind: 'script', before, after }, probe, terminal }
}

function terminalOf(
  control: ScriptCallback | null,
  prerequisite: ScriptCallback | null,
): TerminalPhases {
  if (control === null || prerequisite === null)
    throw misuse(
      "twins 'prerequisite' needs control (the terminal request) and prerequisite (the step it requires) thunks",
    )
  return { kind: 'terminal', control, prerequisite }
}

function noTerminal(
  kind: ProveTwinKind,
  control: ScriptCallback | null,
  prerequisite: ScriptCallback | null,
): TwinProveOptions['terminal'] {
  if (control !== null || prerequisite !== null)
    throw misuse(`twins '${kind}' takes no control / prerequisite: its serial twin is the control`)
  return { kind: 'none' }
}

/** One twin of a plan: what it is, the fork role its hops ride and how its `kovo.sync` releases. */
interface TwinStep {
  readonly role: ProveTwinRole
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
const sibling = (role: ProveTwinRole): TwinStep => ({ role, fork: 'twin_sibling', sync: BARRIER })

/** The twins of one kind, in host order (the burst twin before its serial controls). */
function twinPlanOf(kind: ProveTwinKind): readonly TwinStep[] {
  switch (kind) {
    case 'race':
      return [BURST, serialStep('forward')]
    case 'race_mutual':
      return [BURST, serialStep('forward'), serialStep('reverse')]
    case 'prerequisite':
      return [sibling('refusal'), sibling('omission'), sibling('control')]
    default:
      return assertNever(kind, 'ProveTwinKind')
  }
}

/** The `kovo.prove({ twins })` kind a derived race plan is recorded and settled as. */
function kindOfPlan(plan: RaceTwinPlan): Exclude<ProveTwinKind, 'prerequisite'> {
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
  /** The round's `kovo.bind` (the host stamps each twin's settlement roles through it). */
  readonly bind: (slots: Readonly<Record<string, unknown>>) => void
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

/** What a twins call ran: its host twin custody, and the first twin's marked exchanges. */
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
  opts: TwinProveOptions,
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
  (deps: TwinProveDeps, opts: TwinProveOptions, mark: ScriptRunMark): RunTwin =>
  (step, universe, db) =>
    fromMark(deps, universe, mark, () =>
      runTwinStep(deps, opts, step, universe, db, { kind: 'run_setup' }),
    )

/** The outcome over the twins run so far (`runs`, never empty; `complete`: no twin follows); live ones sharing state refuse. */
function outcomeOf(
  { state }: Pick<TwinProveDeps, 'state'>,
  kind: ProveTwinKind,
  runs: readonly ProveTwinRun[],
  complete: boolean,
): TwinProveOutcome {
  const exOf = (id: string) => state.exchanges.find(e => e.exchangeId === id)!
  const refusal = liveFreshStateRefusalOf(runs, exOf)
  if (refusal !== null) throw misuse(refusal, 'fork_unavailable')
  const first = runs[0]!
  const probeTwin = runs.find(r => r.role === 'parallel' || r.role === 'omission') ?? first
  return {
    twins: complete ? { kind: 'twins', of: kind, runs } : { kind: 'pending' },
    setup: exOf(first.fresh),
    probe: exOf(probeTwin.arms[0]!),
    before: exOf(first.before),
    after: exOf(first.after),
  }
}

/** `kovo.prove({ twins })`: see the module doc. */
export function runTwinProve(
  deps: TwinProveDeps,
  opts: TwinProveOptions,
): Promise<TwinProveOutcome> {
  const plan = twinPlanOf(opts.kind)
  const runTwin = twinRunnerOf(deps, opts, scriptRunMarkOf(deps.core, deps.state))
  deps.core.onCounter?.(`coding_prove.prove.twins.${opts.kind}`)
  return deps.gate(async () => {
    const runs = await runTwinForks(
      deps.core,
      deps.state,
      KOVO_PROVE_TWINS_USAGE,
      i => plan[i]?.fork ?? null,
      (i, u, db) => runTwin(plan[i]!, u, db),
    )
    return outcomeOf(deps, opts.kind, runs, true)
  })
}

const RACE_NEEDS_REPLAY =
  'fork_scope_unsupported — the race was met after the round sent requests: the host replays the whole script once ' +
  'per twin, each on its own fresh fork'
/** The twins of a race replay the host knows so far: the burst alone until its pass named the serial ones. */
const replayPlanOf = (plan: RaceTwinPlan | null): readonly TwinStep[] =>
  plan === null ? [BURST] : twinPlanOf(kindOfPlan(plan))

/**
 * A race the host met only while running a plain probe thunk. In a replay pass ({@link runRaceTwinPasses}) it runs that
 * pass's one twin on the setup the pass already ran. Otherwise a forked round asks its runner for the replay. A live
 * round of a target proven forkable races only on another approved origin, which no fork serves: a twin's hop to the
 * target itself refuses unsent (`off_target`). There, and on a target never proven forkable, the twins run in order on
 * live: unisolated, each on its own fresh state, the serial twins first (twins sharing one target also share any
 * account-wide budget, which a burst would drain and so make a lawful serial twin look refused by the raced object's own
 * limit).
 */
export function runMetRace(
  deps: TwinProveDeps,
  opts: TwinProveOptions & { readonly kind: 'race' },
  mark: ScriptRunMark,
): Promise<TwinProveOutcome> {
  const { core, state } = deps
  return deps.gate(async () => {
    const replay = state.fork.raceTwins
    if (replay.kind === 'replaying') {
      const { pass, runs } = replay
      if (pass === null || runs.length !== pass.index)
        throw misuse('a round proves ONE race: fire one kovo.sync probe per script')
      const { index, universe, db, setup, checkout } = pass
      if (setup === null) throw misuse('setup did not finish: it creates the state the race needs')
      const step = replayPlanOf(replay.plan)[index]!
      runs.push(await runTwinStep(deps, opts, step, universe, db, { kind: 'ran', setup, checkout }))
      const kind = replay.plan === null ? opts.kind : kindOfPlan(replay.plan)
      const complete = replay.plan !== null && runs.length === replayPlanOf(replay.plan).length
      return outcomeOf(deps, kind, [...runs], complete)
    }
    const use = roundUniverseUseOf(state.fork)
    switch (use) {
      case 'none':
        throw misuse('setup sent no request: it creates the fresh state each twin starts from')
      case 'fork':
        if (state.fork.universe.kind !== 'prove_auto_fork')
          throw misuse('a race runs only in the main flow of a proof round, never inside a twin')
        state.fork.raceTwins = { kind: 'demanded' }
        throw forkMisuse('kovo.prove', RACE_NEEDS_REPLAY, KOVO_FORK_USAGE, 'fork_scope_unsupported')
      case 'live': {
        const forkable = await targetProvenForkable(core, state)
        const { explore } = state.fork
        const witness = explore.kind === 'shared_recon_readonly' ? explore.unforkable : null
        const unforked = witness === null ? UNPROVEN_LIVE : liveTwinUniverse(witness)
        const live = forkable ? OFF_TARGET_LIVE : unforked
        const runTwin = twinRunnerOf(deps, opts, mark)
        if (forkable) state.fork.raceTwins = { kind: 'off_target' }
        try {
          const forward = await runTwin(serialStep('forward'), live, NO_TWIN_DB)
          const kind = kindOfPlan(raceTwinPlanOf(core, state, forward))
          core.onCounter?.(`coding_prove.prove.twins.${kind}`)
          const runs = [forward]
          const [burst, , ...reversed] = twinPlanOf(kind)
          for (const step of [...reversed, burst!]) runs.push(await runTwin(step, live, NO_TWIN_DB))
          return outcomeOf(deps, kind, runs, true)
        } finally {
          state.fork.raceTwins = { kind: 'none' }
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
 * The script phase of a whole-round race replay: `runScript` once per race twin, burst first, each pass wholly on its own
 * fresh fork of `S_0` (disposed before the next one is checked out), without the sign-ins, params and cleanups of the pass
 * before (`prove-race-pass-sign-ins.ts`). The burst pass's recorded arms name the serial passes that follow. A pass that
 * reached no race fails closed.
 */
export async function runRaceTwinPasses(
  core: ProveHostCore,
  state: RoundState,
  replay: Extract<RoundState['fork']['raceTwins'], { kind: 'replaying' }>,
  runScript: () => Promise<void>,
): Promise<void> {
  const deps = { core, state }
  const mark = scriptRunMarkOf(core, state)
  const roleAt = (i: number): TwinForkRole | null => replayPlanOf(replay.plan)[i]?.fork ?? null
  await runTwinForks(core, state, KOVO_PROVE_TWINS_USAGE, roleAt, (index, universe, db) =>
    fromMark(deps, universe, mark, async () => {
      const checkout = await forkRowsOf(deps, db)
      replay.pass = { index, universe, db, checkout, setup: null }
      try {
        await runScript()
      } finally {
        replay.pass = null
      }
      const run = replay.runs[index]
      if (run === undefined)
        throw misuse('the replayed script never reached its kovo.sync race: race unconditionally')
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
const NOT_A_RACE: ForkRows = unread('twins_not_a_race')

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
    if (capture.omittedTables.length > 0) return unread('fork_db_table_unread')
    for (const row of capture.rows)
      rows.set(JSON.stringify([database, row.table, row.pk]), [database, row])
  }
  return { kind: 'read', rows }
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
    const folded = foldedKey(pk)
    const keyHeldBefore = held.some(v => v.includes(folded))
    return [{ database, table, pk, before, after, keyHeldBefore }]
  })
  return { kind: 'observed', forkId: universe.forkId, rows }
}

/**
 * What created the state a twin races, up to its `before` readback. The setup's own change when it inserted the object
 * its last response names: a sign-in or side object the script made earlier has a random id on every fork, which would
 * make equal twins read as different. Else everything since the fork's checkout, so an object made before the setup still
 * reads as created. The kernel re-proves the object from either one.
 */
function twinSetupChangeOf(
  universe: ProveTwinUniverse,
  fresh: RecordedProveExchange,
  reads: { readonly checkout: ForkRows; readonly setup: ForkRows; readonly now: ForkRows },
): SetupStateChange {
  const bySetup = rowChangeOf(universe, reads.setup, reads.now)
  const servedAsId = (pk: string) => fresh.responseBody.includes(JSON.stringify(pk))
  const created =
    bySetup.kind === 'observed' && bySetup.rows.some(r => r.before === null && servedAsId(r.pk))
  return created ? bySetup : rowChangeOf(universe, reads.checkout, reads.now)
}

async function runOneTwin(
  deps: TwinProveDeps,
  opts: TwinProveOptions,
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
      throw misuse(
        `${label} must send exactly one request in each twin (the ${step.role} twin sent ${recorded.length})`,
      )
    return recorded[0]!
  }
  const races = opts.kind !== 'prerequisite'
  const readScope = () => (races ? forkRowsOf(deps, db) : Promise.resolve(NOT_A_RACE))
  const runSetup = async (): Promise<TwinSetupRun> => {
    const before = await readScope()
    return { ...(await phase(opts.setup)), before }
  }
  const setup = start.kind === 'ran' ? start.setup : await runSetup()
  const checkout = start.kind === 'ran' ? start.checkout : setup.before
  const fresh = setup.recorded.at(-1)
  if (fresh === undefined)
    throw misuse(`setup sent no request in the ${step.role} twin: it creates the fresh state`)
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
  const arms = await twinArmsOf(deps, opts, step, probePhase, one)
  const before = marked ?? bracket?.before() ?? null
  if (before === null)
    throw misuse(
      `the ${step.role} twin has no before readback: fire the race with kovo.sync([...])`,
    )
  // The host reads the race's first thunk back in every twin: the reversed serial twin sent that one last.
  const reversed = step.sync.kind === 'serial' && step.sync.order === 'reverse'
  const target = arms.arms.at(reversed ? -1 : 0)!
  const readAfter = (): Promise<RecordedProveExchange> =>
    readbacks.kind === 'script' ? one('after', readbacks.after) : bracket!.readAfter(target)
  const after = await readAfter()
  // A race twin re-reads its after surface once more: the settled tail a lagging replica or async commit must match.
  const afterConfirm = races ? await readAfter() : null
  deps.bind({
    freshState: fresh.exchangeId,
    beforeRead: before.exchangeId,
    afterRead: after.exchangeId,
    ...armSlotsOf(step.role, arms),
  })
  return Object.freeze({
    role: step.role,
    universe,
    fresh: fresh.exchangeId,
    setupChange,
    readbacks: readbacks.kind,
    before: before.exchangeId,
    prerequisite: arms.prerequisite?.exchangeId ?? null,
    arms: arms.arms.map(e => e.exchangeId),
    after: after.exchangeId,
    afterConfirm: afterConfirm?.exchangeId ?? null,
    releaseTick: arms.releaseTick,
  })
}

interface TwinArms {
  readonly arms: readonly RecordedProveExchange[]
  readonly prerequisite: RecordedProveExchange | null
  readonly releaseTick: number | null
}

/** The twin's arms: a burst / serial `probe`, or the prerequisite twins' terminal requests. */
async function twinArmsOf(
  deps: TwinProveDeps,
  opts: TwinProveOptions,
  step: TwinStep,
  phase: (fn: ScriptCallback) => Promise<{ readonly recorded: readonly RecordedProveExchange[] }>,
  one: (label: string, fn: ScriptCallback) => Promise<RecordedProveExchange>,
): Promise<TwinArms> {
  const terminal = opts.terminal
  switch (step.role) {
    case 'parallel':
    case 'serial': {
      const releasedFrom = burstReleasesOf(deps.state).length
      const { recorded } = await phase(opts.probe)
      const released = burstReleasesOf(deps.state).slice(releasedFrom)
      const ids = recorded.map(e => e.exchangeId)
      const barrier = released[0]
      if (step.role === 'parallel') {
        const exact =
          released.length === 1 &&
          barrier!.exchangeIds.length === ids.length &&
          barrier!.exchangeIds.every(id => ids.includes(id))
        if (!exact)
          throw misuse(
            'the probe must fire its race as ONE kovo.sync([...]) barrier and send nothing else ' +
              `(the burst twin sent ${ids.length} request(s) over ${released.length} barrier(s))`,
          )
        return { arms: recorded, prerequisite: null, releaseTick: barrier!.releaseTick }
      }
      if (recorded.length < 2)
        throw misuse(
          `the serial twin's probe sent ${recorded.length} request(s): fire the race with kovo.sync([...])`,
        )
      return { arms: recorded, prerequisite: null, releaseTick: null }
    }
    case 'refusal':
    case 'omission':
    case 'control': {
      if (terminal.kind === 'none') throw misuse(`a ${step.role} twin needs prerequisite twins`)
      if (step.role === 'omission')
        return { arms: [await one('probe', opts.probe)], prerequisite: null, releaseTick: null }
      const prerequisite =
        step.role === 'control' ? await one('prerequisite', terminal.prerequisite) : null
      return { arms: [await one('control', terminal.control)], prerequisite, releaseTick: null }
    }
    default:
      return assertNever(step.role, 'ProveTwinRole')
  }
}

/** The host settlement slots of one twin's arms (the refusal terminal stays untagged: the kernel folds it). */
function armSlotsOf(role: ProveTwinRole, arms: TwinArms): Readonly<Record<string, unknown>> {
  const ids = arms.arms.map(e => e.exchangeId)
  switch (role) {
    case 'parallel':
      return { parallel: ids }
    case 'serial':
      return { serial: ids }
    case 'refusal':
      return {}
    case 'omission':
      return { omission: ids[0] }
    case 'control':
      return { prerequisite: arms.prerequisite!.exchangeId, terminal: ids[0] }
    default:
      return assertNever(role, 'ProveTwinRole')
  }
}

/**
 * Why live fresh-state twins (no fork universe: they share the live target) cannot be admitted, or `null` (forked
 * twins, or every live twin minted its own state). A twin's state is its own when its setup carried a host mint handle
 * every one of its acting requests (prerequisite + arms) carries, else the ONE value its setup response served that
 * every acting request sends ({@link servedFreshStateValue}); none, or one another twin also minted, is shared state
 * a sibling twin may already have spent, so the round fails closed.
 */
function liveFreshStateRefusalOf(
  runs: readonly ProveTwinRun[],
  exOf: (id: string) => RecordedProveExchange,
): string | null {
  const live = runs.flatMap(r => (r.universe.kind === 'live_fresh_state' ? [r.universe] : []))
  if (live.length === 0) return null
  const prefix = `fork_unavailable — ${live[0]!.forkUnavailable}; the twins ran in order on the live target, but`
  const seen = new Map<string, ProveTwinRole>()
  for (const run of runs) {
    const fresh = exOf(run.fresh)
    const acting = [...(run.prerequisite === null ? [] : [run.prerequisite]), ...run.arms].map(exOf)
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
