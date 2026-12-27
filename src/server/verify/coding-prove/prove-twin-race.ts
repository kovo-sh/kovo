/**
 * `kovo.prove({ twins, setup, before, probe, after, control?, prerequisite? })` (`layer: verify`): host twin custody
 * on fresh lab forks of the frozen `S_0`. The script names each phase ONCE as a thunk; the host runs the whole phase
 * list once per twin, each twin on its own fork ({@link runTwinForks}, never interleaved), and stamps every recorded
 * exchange's settlement role itself (the round's `kovo.bind`), so no script slot bookkeeping, `twin` branch or serial
 * loop exists:
 *
 *   - `race`: the burst twin first (`probe` fires its race as ONE `kovo.sync([...])` barrier: `parallel` arms), then
 *     one serial twin where the same `kovo.sync` awaits its arms one by one (`serial` arms). Running the burst BEFORE
 *     its serial control keeps the serial twin from riding a rolling window the burst would otherwise have consumed;
 *     each twin also re-reads `after` once more (the settled tail read a lagging replica must agree with).
 *   - `race_mutual`: the burst twin, then two serial twins awaiting the arms A->B and B->A.
 *   - `prerequisite`: refusal (`control` alone: the terminal request without its prerequisite), omission (`probe`, a
 *     different terminal request) and control (`prerequisite`, then `control`) twins, in that order.
 *
 * On its fork, a `race` twin's whole setup is bracketed by two reads of every row of the fork's databases, so the
 * conservation kernel sees whether the setup created the twin's object ({@link setupChangeOf}).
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
import type { SetupStateChange } from '../../kernel/support/twin-state-binding.ts'
import { heldForDbSnapshot } from './prove-db-snapshot-hold.ts'
import type { ProveDbSnapshotPort } from './prove-host-ports.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import { hostRaceBracket, type HostRaceBracket, type RaceReadPort } from './prove-race-probe.ts'
import { burstReleasesOf } from './prove-burst.ts'
import type { ChoreographyDeps, ScriptCallback } from './prove-exchange-scope.ts'
import { NO_TWIN_DB, runTwinForks, type TwinForkRole } from './prove-fork-universe.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { servedFreshStateValue } from './prove-race-fresh-state.ts'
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

/**
 * Where the twins run: the round's one fork scope (`fork_scope`, entered before its first request), or the universe the
 * round already dials (`in_place`: a race the host met only while running the probe). In place, every twin must mint its
 * own fresh state ({@link liveFreshStateRefusalOf}) and the serial twin runs before the burst.
 */
export type TwinEntry = 'fork_scope' | 'in_place'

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

export interface TwinProveDeps extends Pick<ChoreographyDeps, 'gate' | 'callScript'> {
  readonly core: Pick<ProveHostCore, 'forkUniverse' | 'onCounter' | 'targetOrigin'>
  readonly state: RoundState
  /** The round's `kovo.bind` (the host stamps each twin's settlement roles through it). */
  readonly bind: (slots: Readonly<Record<string, unknown>>) => void
  /** Sends one host readback of a raced target (`readbacks: { kind: 'host' }`). */
  readonly read: RaceReadPort
}

const IN_PLACE: ProveTwinUniverse = Object.freeze({
  kind: 'live_fresh_state',
  forkUnavailable: 'the round already sent requests before its race',
})

/** What a twins call ran: its host twin custody, and the first twin's marked exchanges. */
export interface TwinProveOutcome {
  readonly twins: Extract<ProveCallTwins, { kind: 'twins' }>
  readonly setup: RecordedProveExchange
  readonly probe: RecordedProveExchange
  readonly before: RecordedProveExchange
  readonly after: RecordedProveExchange
}

/** `kovo.prove({ twins })`: see the module doc. */
export function runTwinProve(
  deps: TwinProveDeps,
  opts: TwinProveOptions,
  entry: TwinEntry,
): Promise<TwinProveOutcome> {
  const plan = twinPlanOf(opts.kind)
  deps.core.onCounter?.(`coding_prove.prove.twins.${opts.kind}`)
  const runTwin = (
    step: TwinStep,
    universe: ProveTwinUniverse,
    db: ProveDbSnapshotPort,
  ): Promise<ProveTwinRun> => {
    const bracket = opts.readbacks.kind === 'host' ? hostRaceBracket(deps.read) : null
    return withSyncTwinMode(deps.state, step.sync, bracket?.firstArm ?? { kind: 'none' }, () =>
      runOneTwin(deps, opts, step, universe, db, bracket),
    )
  }
  return deps.gate(async () => {
    const runs: ProveTwinRun[] = []
    switch (entry) {
      case 'fork_scope':
        runs.push(
          ...(await runTwinForks(
            deps.core,
            deps.state,
            KOVO_PROVE_TWINS_USAGE,
            plan.map(s => s.fork),
            (i, universe, db) => runTwin(plan[i]!, universe, db),
          )),
        )
        break
      case 'in_place':
        // Serial first: twins sharing one live target also share any account-wide budget, which a burst would drain and
        // so make a lawful serial twin look refused by the raced object's own limit.
        for (const step of plan.toReversed()) runs.push(await runTwin(step, IN_PLACE, NO_TWIN_DB))
        break
      default:
        assertNever(entry, 'TwinEntry')
    }
    const exOf = (id: string) => deps.state.exchanges.find(e => e.exchangeId === id)!
    const refusal = liveFreshStateRefusalOf(runs, exOf)
    if (refusal !== null) throw misuse(refusal, 'fork_unavailable')
    const [first] = runs
    const probeTwin = runs.find(r => r.role === 'parallel' || r.role === 'omission') ?? first!
    return {
      twins: { kind: 'twins', of: opts.kind, runs },
      setup: exOf(first!.fresh),
      probe: exOf(probeTwin.arms[0]!),
      before: exOf(first!.before),
      after: exOf(first!.after),
    }
  })
}

/** Every row of every database of one fork (by database, then row key), or why the host could not read them all. */
type ForkRows =
  | {
      readonly kind: 'read'
      readonly rows: ReadonlyMap<string, readonly [number, DbRowObservation]>
    }
  | Extract<SetupStateChange, { readonly kind: 'unread' }>

const unread = (reason: string): Extract<SetupStateChange, { readonly kind: 'unread' }> => ({
  kind: 'unread',
  reason,
})
const NOT_A_RACE: ForkRows = unread('twins_not_a_race')

async function forkRowsOf(deps: TwinProveDeps, db: ProveDbSnapshotPort): Promise<ForkRows> {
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

/** The rows a twin's setup moved between the fork's two whole reads around it. */
function setupChangeOf(
  universe: ProveTwinUniverse,
  pre: ForkRows,
  post: ForkRows,
): SetupStateChange {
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

async function runOneTwin(
  deps: TwinProveDeps,
  opts: TwinProveOptions,
  step: TwinStep,
  universe: ProveTwinUniverse,
  db: ProveDbSnapshotPort,
  bracket: HostRaceBracket | null,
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
  const readScope = () =>
    opts.kind === 'race' ? forkRowsOf(deps, db) : Promise.resolve(NOT_A_RACE)
  const untouched = await readScope()
  const setup = await phase(opts.setup)
  const fresh = setup.recorded.at(-1)
  if (fresh === undefined)
    throw misuse(`setup sent no request in the ${step.role} twin: it creates the fresh state`)
  const setupChange = setupChangeOf(universe, untouched, await readScope())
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
  const readAfter = (): Promise<RecordedProveExchange> =>
    readbacks.kind === 'script' ? one('after', readbacks.after) : bracket!.readAfter(arms.arms[0]!)
  const after = await readAfter()
  // A race twin re-reads its after surface once more: the settled tail a lagging replica or async commit must match.
  const afterConfirm = opts.kind === 'race' ? await readAfter() : null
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
