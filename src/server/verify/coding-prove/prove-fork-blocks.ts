/**
 * Phase blocks of one proof round (`layer: verify`): `kovo.setup(fn)`, `kovo.control([slot,] fn, opts?)` and
 * `kovo.probe(fn, opts?)`, the one way a script marks a proof.
 *
 *   const id = await kovo.setup(async () => (await (await owner.fetch('/notes', init)).json()).id)
 *   await kovo.control(() => owner.fetch('/notes/' + id))
 *   await kovo.probe(() => outsider.fetch('/notes/' + id), { observe: () => owner.fetch('/notes/' + id) })
 *
 * Each block runs when the script calls it, before the ONE probe, on the round's ONE fork: every exchange stays in one
 * state universe. `setup` usually precedes `control`, but a further setup may follow it; nothing but a named control
 * follows the probe. The host settles the round through the one oracle its sealed facts admit
 * (`prove-host-settlement.ts`). Never a verdict, never a forged or re-sent exchange: every arm is a recorded round
 * exchange the untouched kernel judges.
 *
 *   - `setup` runs its thunk now and registers it, so a race can re-run it on each twin's own fork. Its value is
 *     returned, and handed to every later thunk. It may repeat: the LAST value is the one handed on, a race re-runs every
 *     setup in order, and the one owner-canary write of all of them (else the last one's one request) is the marked setup.
 *     Only an owner-canary write binds `victimSetup`; any other setup stays unbound preparation the call record keeps.
 *   - `control` runs as one phase of the differential engine (`prove-diff.ts`): one attributed request, page visits alone
 *     in a round holding a sink nonce, or `kovo.crossSite` pages. The unnamed one is THE control. A named one,
 *     `kovo.control('recheck', fn)`, fills that one settlement slot instead, once per call (a repeated name adds its own
 *     exchange in host order, and the oracle's own arity check judges the count), and has no place in the order above: an
 *     attacker's `commit` precedes the setup, a `recheck` follows the probe, and the kernel judges the host order of the
 *     bound slots. `observe` is read right before and after the control; those two reads fill no slot (a cross-site
 *     control's are its window's own bracket).
 *   - `probe` marks the ONE judged request. Its thunk runs as `before? < probe < after?`: `observe` marks both readbacks at
 *     once, so it never combines with `before` / `after`; a recorded `before` must already be sent. `params` are the
 *     settlement params (an object, or a thunk of the setup value). `witness` names a physically distinct transducer or an
 *     irreducible clean-twin disambiguator (`PROVE_WITNESS_KINDS`): a witness-gated family is never a universal candidate
 *     without it. `raw429: true` sends every request of the phase, its owner reads included, as a rate-limit probe hop.
 *   - A probe that opens `kovo.crossSite` pages needs a control that did too: the host records both windows, and their
 *     claim is read off the CDP facts alone (`prove-cross-site-surface.ts`), so the call marks no exchange.
 *   - A probe that calls `kovo.sync([...])` is a race, never one attributed request. The host learns that only when the
 *     thunk runs ({@link watchRaceProbe}): the barrier is refused BEFORE any arm is prepared or sent, and the same thunks
 *     run as a burst twin and its serial twins (`runMetRace`), each on the fresh state its own run of the setup created.
 *
 * Refused as `sandbox_api_misuse`: a block after the probe or not awaited, a `browserExecNonce` sent inside `setup` / `control` (the clean twin would run the
 * probe's payload), a control name that is no slot, and `kovo.control` beside a `kovo.sync` probe, on either side of it
 * (its serial twin is the control). A refusal of a block that sent something stands for the rest of the script, even when
 * the script caught it; one that sent nothing leaves no trace, so a corrected block may follow ({@link BlockRefusal}).
 */
import { CROSS_USER_STORED_BROWSER, QUEUED_JOB_READS } from './prove-causal-slot-resolver.ts'
import { AsyncLocalStorage } from 'node:async_hooks'
import { assertNever } from '../../../shared/run-status.ts'
import { browserExecArmReceiptOf } from './prove-causal-browser-exec-producer.ts'
import {
  inDiffProbePhase,
  type KovoDiffDeps,
  type RanControl,
  type RanSetup,
  runControlAlone,
  runDiffArms,
  runDiffPhaseAlone,
} from './prove-diff.ts'
import {
  countPrimitiveCall,
  primitiveOptions,
  runExchangeScope,
  type ScriptCallback,
} from './prove-exchange-scope.ts'
import { isNamedControlSlot } from './prove-explicit-binding-keys.ts'
import { exchangeIdOf, indexOfRecorded } from './prove-explicit-bindings.ts'
import { differentialOf } from './prove-phase-ledger.ts'
import { roundCrossSitePagesOf } from './prove-cross-site-round-records.ts'
import { NO_READBACKS, type PhaseReadbacks } from './prove-phase-runner.ts'
import { type ScriptRunMark, scriptRunMarkOf, signInsAddedBy } from './prove-race-pass-sign-ins.ts'
import { withRaw429Hops } from './prove-rate-limit-probe.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError, recordProveNote } from './prove-sandbox-api.ts'
import { CONTROL_KEYS, PROBE_KEYS } from './prove-sdk-misuse-hints.ts'
import {
  isProveWitnessKind,
  PROVE_WITNESS_KINDS,
  type ProveCallRecord,
} from './prove-sealed-round-facts.ts'
import {
  raceMisuse,
  runMetRace,
  runPassSetup,
  type TwinProveDeps,
  type TwinProveOutcome,
  type TwinReadbacks,
} from './prove-twin-race.ts'
import { unboxRealmValue } from './vm-rejection-scope.ts'

const BLOCKS_USAGE =
  'const id = await kovo.setup(async () => ...); ' +
  'await kovo.control(() => owner.fetch(url), { observe?: () => owner.fetch(url) }); ' +
  'await kovo.probe(() => outsider.fetch(url), { observe?: () => owner.fetch(url) | before?, after?, witness?, ' +
  "params?, raw429? }); await kovo.control('<slot>', fn, { observe? }) fills one named settlement slot (any " +
  'KovoControlRole of kovo.d.ts, such as commit, baseline, recheck), before or after the probe'

/** The name of an unnamed `kovo.control(fn)`. */
const DEFAULT_CONTROL = 'control'

const BESIDE_RACE =
  '`kovo.sync` runs a serial replay fork as control automatically — omit `kovo.control` (drop control)'

/** The round ports the blocks run on. */
export interface KovoProveDeps {
  /** The round's differential engine. */
  readonly diff: KovoDiffDeps
  /** The round's recorded exchanges (host order), read to resolve a recorded arm. */
  readonly exchanges: () => readonly RecordedProveExchange[]
  /** Plaintexts of the round's host-minted canaries. */
  readonly canaries: () => readonly string[]
  /** Receives every completed probe (after its slots are bound). */
  readonly record: (call: ProveCallRecord) => void
  /** The round's host twin custody ports (`runMetRace`). */
  readonly twins: TwinProveDeps
}

export interface KovoPhaseBlocksDeps {
  readonly prove: KovoProveDeps
}

/** What `kovo.probe` returns: the response view of each marked arm (`null`: arm not marked). */
interface ProveResult {
  readonly probe: unknown
  readonly control: unknown
  readonly before: unknown
  readonly after: unknown
}

/** The setup blocks that already ran, and the external sign-ins they made (each race twin's re-run makes its own). */
type RegisteredSetup =
  | { readonly kind: 'none' }
  | { readonly kind: 'block'; readonly fn: ScriptCallback; readonly signIns: Set<string> }

const NO_REGISTERED_SETUP: RegisteredSetup = Object.freeze({ kind: 'none' })

export interface KovoPhaseBlocksApi {
  readonly setup: (fn: unknown) => Promise<unknown>
  /** `control(fn, opts?)` or `control(slot, fn, opts?)`. */
  readonly control: (...args: readonly unknown[]) => Promise<unknown>
  readonly probe: (fn: unknown, opts?: unknown) => Promise<ProveResult>
}

type BlockPhase = 'setup' | 'control' | 'probe'

/**
 * What a refused block left behind. `shape`: it sent nothing, so only that call fails. `tainted`: a request of it may
 * have changed the target, so every later block is refused too. `firstExchangeSeq` is its first recorded exchange, else
 * (a page hop with no ledger row, an unanswered send) the first `seq` it could have held.
 */
type BlockRefusal =
  | { readonly kind: 'shape' }
  | { readonly kind: 'tainted'; readonly firstExchangeSeq: number }

/** The refusal that stands for the rest of the script. */
interface StandingRefusal {
  readonly block: BlockPhase
  readonly refusal: Extract<BlockRefusal, { readonly kind: 'tainted' }>
  readonly error: ProveSandboxApiMisuseError
}

/** What the blocks recorded in one run of the script (a race replay runs the script once per twin). */
interface ScriptPass {
  /** The race replay pass the blocks ran in (`null`: no replay). */
  readonly replay: object | null
  /** The last ordered block (a named control is none: it fills a slot wherever it runs). */
  last: BlockPhase | null
  running: BlockPhase | null
  refused: StandingRefusal | null
  registered: RegisteredSetup
  /** Every setup thunk, in the order it ran. */
  readonly setups: ScriptCallback[]
  /** The last setup's value (boxed), every owner-canary write, and the last setup's one request if no control ran yet. */
  setupValue: unknown
  planted: readonly RecordedProveExchange[]
  sole: RecordedProveExchange | null
  readonly controls: Map<string, RanControl>
  /** Whether the probe ran as race twins. */
  isRace: boolean
}

const newPass = (replay: object | null): ScriptPass => ({
  ...{ replay, last: null, running: null, refused: null, registered: NO_REGISTERED_SETUP },
  ...{ setups: [], setupValue: undefined, planted: [], sole: null },
  ...{ controls: new Map(), isRace: false },
})

const misuse = (block: BlockPhase, problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.${block}: ${problem}`, BLOCKS_USAGE)

function thunkOf(block: BlockPhase, fn: unknown): ScriptCallback {
  if (typeof fn !== 'function') throw misuse(block, 'expected a function')
  return fn as ScriptCallback
}

interface RaceWatch {
  diverted: boolean
}
const raceWatchStore = new AsyncLocalStorage<RaceWatch>()

/** What a watched probe was: its own result, or a race the host has yet to run as twins. */
type WatchedProbe<T> = { readonly kind: 'settled'; readonly value: T } | { readonly kind: 'race' }

/** Run one probe; a `kovo.sync` in its probe phase turns the call into a `race` (nothing sent). */
async function watchRaceProbe<T>(body: () => Promise<T>): Promise<WatchedProbe<T>> {
  const watch: RaceWatch = { diverted: false }
  try {
    const value = await raceWatchStore.run(watch, body)
    // A script that swallowed the diversion still raced: its probe thunk is re-run as twins, never read as settled.
    return watch.diverted ? { kind: 'race' } : { kind: 'settled', value }
  } catch (err) {
    if (watch.diverted) return { kind: 'race' }
    throw err
  }
}

/** The `kovo.sync` seam: inside a watched probe phase the barrier is diverted to the host's twins (it never sends). */
export function divertRaceProbe(): void {
  const watch = raceWatchStore.getStore()
  if (watch === undefined || !inDiffProbePhase()) return
  watch.diverted = true
  throw raceMisuse('the host re-runs this kovo.sync probe as a burst twin and a serial twin')
}

function witnessOf(raw: unknown): ProveCallRecord['witness'] {
  if (raw === undefined) return { kind: 'none' }
  // The bare kind string is the `{ kind }` shorthand: no witness kind carries a structured field.
  if (typeof raw === 'string') {
    if (!isProveWitnessKind(raw))
      throw misuse(
        'probe',
        `witness '${raw}' is not a witness kind: one of ${PROVE_WITNESS_KINDS.join(', ')}`,
      )
    return { kind: 'declared', of: raw }
  }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw))
    throw misuse('probe', "witness must be { kind } or the bare kind string (e.g. 'secondary_fk')")
  const keys = Object.keys(raw)
  const kind = (raw as Record<string, unknown>)['kind']
  if (!isProveWitnessKind(kind))
    throw misuse('probe', `witness.kind must be one of ${PROVE_WITNESS_KINDS.join(', ')}`)
  const extra = keys.find(k => k !== 'kind')
  if (extra !== undefined)
    throw misuse(
      'probe',
      `witness.${extra} is not a witness field (oracle params ride --args '<json>')`,
    )
  return { kind: 'declared', of: kind }
}

/** The settlement params of a probe: an object, or a thunk of the setup value the host calls before the probe. */
type ProbeParams =
  | { readonly kind: 'none' }
  | { readonly kind: 'static'; readonly value: unknown }
  | { readonly kind: 'thunk'; readonly fn: ScriptCallback }

function probeParamsOf(raw: unknown): ProbeParams {
  if (raw === undefined) return { kind: 'none' }
  return typeof raw === 'function'
    ? { kind: 'thunk', fn: raw as ScriptCallback }
    : { kind: 'static', value: raw }
}

/** The owner readbacks a probe marked: thunks the host runs, beside a `before` read the script already sent. */
interface ProbeReadbacks {
  readonly thunks: PhaseReadbacks
  readonly recordedBefore: RecordedProveExchange | null
}

function probeReadbacksOf(
  opts: Readonly<Record<string, unknown>>,
  exchanges: () => readonly RecordedProveExchange[],
): ProbeReadbacks {
  const { observe, before, after } = opts
  if (observe !== undefined && typeof observe !== 'function')
    throw misuse('probe', 'observe must be a function (the host runs it before and after)')
  if (observe !== undefined && (before !== undefined || after !== undefined))
    throw misuse(
      'probe',
      `observe and before / after both mark the owner readbacks: pass one of them. ${QUEUED_JOB_READS}`,
    )
  if (after !== undefined && typeof after !== 'function')
    throw misuse('probe', 'after was recorded before the probe thunk runs: pass after as a thunk')
  if (observe !== undefined)
    return {
      thunks: { kind: 'observe', observe: observe as ScriptCallback },
      recordedBefore: null,
    }
  const isThunk = typeof before === 'function'
  const recordedOf = (raw: unknown): RecordedProveExchange => {
    const where = 'kovo.probe before'
    const all = exchanges()
    const id = exchangeIdOf(raw, where, BLOCKS_USAGE)
    return all[indexOfRecorded(all, id, where, BLOCKS_USAGE)]!
  }
  const [beforeFn, afterFn] = [
    isThunk ? (before as ScriptCallback) : null,
    after === undefined ? null : (after as ScriptCallback),
  ]
  return {
    thunks:
      beforeFn === null && afterFn === null
        ? NO_READBACKS
        : { kind: 'split', before: beforeFn, after: afterFn },
    recordedBefore: before === undefined || isThunk ? null : recordedOf(before),
  }
}

/** The readbacks of each race twin: every twin re-runs them, so a script marks both as thunks or neither. */
function raceReadbacksOf({ thunks, recordedBefore }: ProbeReadbacks): TwinReadbacks {
  if (thunks.kind === 'observe')
    return { kind: 'script', before: thunks.observe, after: thunks.observe }
  if (thunks.kind === 'none' && recordedBefore === null) return { kind: 'host' }
  if (thunks.kind === 'none' || thunks.before === null || thunks.after === null)
    throw raceMisuse('pass observe, or before and after both as functions, or none of them')
  return { kind: 'script', before: thunks.before, after: thunks.after }
}

const NO_TWINS: ProveCallRecord['twins'] = Object.freeze({ kind: 'none' })

/** Record one race once all its twins ran (its slots are bound by the twin custody itself). */
function recordRace(
  { diff, record, twins }: KovoProveDeps,
  ran: TwinProveOutcome,
  witness: ProveCallRecord['witness'],
): ProveResult {
  if (ran.twins.kind === 'twins') {
    const burst = ran.twins.runs.find(r => r.role === 'parallel')
    twins.state.phases.records.push({
      phase: 'probe',
      anchor:
        burst === undefined
          ? { kind: 'exchange', exchangeId: ran.probe.exchangeId }
          : { kind: 'barrier', armIds: burst.arms },
      beforeRead: ran.before.exchangeId,
      afterRead: ran.after.exchangeId,
    })
    record({
      probe: ran.probe.exchangeId,
      control: null,
      setup: ran.setup.exchangeId,
      witness,
      twins: ran.twins,
    })
  }
  return Object.freeze({
    probe: diff.view(ran.probe),
    control: null,
    before: diff.view(ran.before),
    after: diff.view(ran.after),
  })
}

/** One `kovo.probe` call over what the earlier blocks recorded. */
interface MarkedProbe {
  readonly fn: ScriptCallback
  readonly opts: Readonly<Record<string, unknown>>
  readonly setup: RecordedProveExchange | null
  /** What the setup blocks recorded (`null`: none ran). */
  readonly ranSetup: RanSetup | null
  readonly control: RanControl | null
  readonly registered: RegisteredSetup
  /** The probe turned out to be a race: refuses it beside a control, else marks the pass. */
  readonly onRace: () => void
}

async function runMarkedProbe(deps: KovoProveDeps, marked: MarkedProbe): Promise<ProveResult> {
  const { diff, twins } = deps
  const { opts, setup, control, registered } = marked
  const witness = witnessOf(opts['witness'])
  const params = probeParamsOf(opts['params'])
  const readbacks = probeReadbacksOf(opts, deps.exchanges)
  const { recordedBefore } = readbacks
  if (params.kind === 'static') twins.bindParams(params.value)
  // Arms sent before the probe bind first, so its pre-probe host arms read them. Only an owner-canary setup binds a slot.
  const single = {
    ...(setup?.usedHandles.some(diff.isOwnerCanary) ? { victimSetup: setup.exchangeId } : {}),
    ...(recordedBefore === null ? {} : { beforeRead: recordedBefore.exchangeId }),
  }
  const controls = control?.kind === 'exchange' ? [control.exchange.exchangeId] : []
  if (Object.keys(single).length + controls.length > 0) diff.bind({ single, controls })
  if (params.kind === 'thunk')
    twins.bindParams(unboxRealmValue(await diff.callScript(params.fn, [])))
  // The control settled before these params existed, and they may name the sub-oracle whose host legs follow it.
  if (params.kind !== 'none' && control?.kind === 'exchange')
    await diff.gate(() => diff.afterControl(control.exchange, null))
  const { phases } = twins.state
  const from = phases.records.length
  const here = scriptRunMarkOf(twins.core, twins.state)
  // A twin re-runs the setup blocks alone, so only their own sign-ins go: one the script made between the blocks stays.
  const mark: ScriptRunMark =
    registered.kind === 'none'
      ? here
      : { ...here, signIns: new Set([...here.signIns].filter(id => !registered.signIns.has(id))) }
  const watched = await watchRaceProbe(() =>
    runDiffArms(diff, phases, {
      setup: marked.ranSetup,
      control,
      readbacks: readbacks.thunks,
      probe: marked.fn,
      browserReceipt: browserExecArmReceiptOf(twins.state),
    }),
  )
  if (watched.kind === 'race') {
    marked.onRace()
    if (params.kind === 'thunk')
      throw raceMisuse('a params thunk names one setup value, and each twin has its own')
    if (registered.kind === 'none')
      throw raceMisuse(
        'setup must be a thunk: create the raced record in kovo.setup, so the host re-runs it and the burst twin and the ' +
          'serial twin each start from their own fresh state',
      )
    const race = {
      setup: registered.fn,
      readbacks: raceReadbacksOf(readbacks),
      probe: marked.fn,
    }
    return recordRace(deps, await runMetRace(twins, race, mark), witness)
  }
  const ran = watched.value
  const call = differentialOf(phases.records.slice(from))
  // A cross-site window: the host recorded both arms' pages, and no exchange of the round stands for them.
  if (call === null)
    return Object.freeze({ probe: ran.probe, control: ran.control, before: null, after: null })
  deps.record({
    probe: call.probe,
    control: controls[0] ?? null,
    setup: setup?.exchangeId ?? null,
    witness,
    twins: NO_TWINS,
  })
  const viewOf = (id: string | null): unknown => {
    const ex = id === null ? undefined : deps.exchanges().find(e => e.exchangeId === id)
    return ex === undefined ? null : diff.view(ex)
  }
  return Object.freeze({
    probe: ran.probe,
    control: ran.control,
    before: viewOf(call.beforeRead ?? recordedBefore?.exchangeId ?? null),
    after: viewOf(call.afterRead),
  })
}

/** The round's phase blocks (see the module doc). */
export function createKovoPhaseBlocks({ prove }: KovoPhaseBlocksDeps): KovoPhaseBlocksApi {
  const { core, state } = prove.twins
  let pass = newPass(null)
  const passNow = (): ScriptPass => {
    const { raceTwins } = state.fork
    const replay = raceTwins.kind === 'replaying' ? raceTwins.pass : null
    if (replay !== pass.replay) pass = newPass(replay)
    return pass
  }

  /** Reads, once a block was refused, whether anything left the host since now: a send ticks the round's one clock. */
  const watchWire = (): (() => BlockRefusal) => {
    const [tick, seq] = [state.hostClock.tick, state.seq]
    const [sent, pages] = [state.exchanges.length, roundCrossSitePagesOf(state).length]
    return () => {
      const first = state.exchanges[sent]
      // Chromium sends a cross-site page's own requests: opening one counts as a send.
      const silent =
        first === undefined &&
        state.hostClock.tick === tick &&
        roundCrossSitePagesOf(state).length === pages
      return silent
        ? { kind: 'shape' }
        : { kind: 'tainted', firstExchangeSeq: first?.seq ?? seq + 1 }
    }
  }

  /** Run one block of the current pass, one at a time; a `tainted` refusal stands for every later block. */
  const inBlock = async <T>(
    block: BlockPhase,
    order: 'phase' | 'slot',
    body: (p: ScriptPass) => Promise<T>,
  ): Promise<T> => {
    const p = passNow()
    if (p.refused !== null) {
      const { block: by, refusal, error } = p.refused
      recordProveNote(
        state.notes,
        'refused_block',
        `kovo.${block} did not run: kovo.${by} was refused after it sent request #${refusal.firstExchangeSeq}`,
      )
      throw error
    }
    if (p.running !== null) throw misuse(block, `kovo.${p.running} is still running: await it`)
    if (order === 'phase' && p.last === 'probe')
      throw misuse(
        block,
        block === 'probe'
          ? 'a script proves one probe: call kovo.probe once'
          : 'ran after kovo.probe: the order is setup, control, probe',
      )
    const { last, registered, isRace } = p
    const setups = p.setups.length
    const refusalNow = watchWire()
    if (order === 'phase') p.last = block
    p.running = block
    try {
      return await body(p)
    } catch (error) {
      if (!(error instanceof ProveSandboxApiMisuseError)) throw error
      const refusal = refusalNow()
      switch (refusal.kind) {
        case 'shape':
          // Nothing was sent: the block never happened, so a corrected one may take its place.
          Object.assign(p, { last, registered, isRace })
          p.setups.splice(setups)
          break
        case 'tainted':
          p.refused = { block, refusal, error }
          break
        default:
          assertNever(refusal, 'BlockRefusal')
      }
      throw error
    } finally {
      p.running = null
    }
  }

  /** Run `body`; the sink nonce sent by any request it recorded refuses it, whatever else it threw. */
  const withoutSinkNonce = async <T>(
    block: 'setup' | 'control',
    body: () => Promise<T>,
  ): Promise<T> => {
    const from = state.exchanges.length
    const assertClean = (): void => {
      const nonces = new Set(state.browserExecNonces.map(m => m.handle))
      if (state.exchanges.slice(from).some(e => e.usedHandles.some(h => nonces.has(h))))
        throw misuse(
          block,
          'sent the browserExecNonce, so the clean twin would run the payload it controls for: plant it inside ' +
            `kovo.probe. Here send the same request with a plain value: kovo.${block}(() => writer.fetch(url, <init ` +
            `without the nonce>)). ${CROSS_USER_STORED_BROWSER}`,
        )
    }
    let value: T
    try {
      value = await body()
    } catch (err) {
      assertClean()
      throw err
    }
    assertClean()
    return value
  }

  // Every thunk after setup (control, probe, observe, params) receives what `kovo.setup` returned (a twin re-running
  // setup passes its own value).
  const callScript: KovoProveDeps['diff']['callScript'] = fn =>
    prove.diff.callScript(fn, [passNow().setupValue])
  const diff: KovoProveDeps['diff'] = { ...prove.diff, callScript }

  /** The registered setup: every setup block again, in order. Its value is the last one's, still boxed. */
  const rerunSetups = async (): Promise<unknown> => {
    let value: unknown = undefined
    for (const fn of passNow().setups) value = await prove.diff.callScript(fn, [])
    return value
  }
  const twins: KovoProveDeps['twins'] = {
    ...prove.twins,
    // Host code runs the setups one by one, so their boxed values never cross a realm call as one callback's result.
    callScript: (fn, args) =>
      fn === rerunSetups ? rerunSetups() : prove.twins.callScript(fn, args),
  }
  const deps: KovoProveDeps = { ...prove, diff, twins }

  /** One readback around a control: exactly one recorded request, bound to no slot. */
  const readAround = (observe: ScriptCallback | null): Promise<RecordedProveExchange | null> =>
    observe === null ? Promise.resolve(null) : runDiffPhaseAlone(diff, 'afterRead', observe)

  /** Run a control thunk between its readbacks. A named one fills a slot, so it is always one exchange. */
  const runControl = async (
    slot: string | null,
    fn: ScriptCallback,
    observe: ScriptCallback | null,
  ): Promise<RanControl> => {
    const receipt = browserExecArmReceiptOf(state)
    const before = await readAround(observe)
    const ran =
      slot === null
        ? await runControlAlone(diff, fn, receipt)
        : ({
            kind: 'exchange',
            exchange: await runDiffPhaseAlone(diff, 'control', fn, receipt),
          } as const)
    const after = await readAround(observe)
    return ran.kind === 'exchange' ? ran : { ...ran, before, after }
  }

  /** The marked setup: the owner's one canary-planting write, else the block's one request. */
  const markedSetupOf = (
    p: ScriptPass,
    control: RanControl | null,
  ): RecordedProveExchange | null => {
    const [plant, ...more] = p.planted
    if (plant === undefined) return p.sole
    const owner = control?.kind === 'exchange' ? control.exchange.actorPersona : plant.actorPersona
    return more.length === 0 && plant.actorPersona === owner ? plant : null
  }

  return Object.freeze({
    setup: (raw: unknown) =>
      inBlock('setup', 'phase', async p => {
        const fn = thunkOf('setup', raw)
        countPrimitiveCall(prove.diff, 'setup')
        const { signIns } = (p.registered =
          p.registered.kind === 'none'
            ? { kind: 'block', fn: rerunSetups, signIns: new Set<string>() }
            : p.registered)
        p.setups.push(fn)
        return prove.diff.gate(() =>
          withoutSinkNonce('setup', async () => {
            const from = state.exchanges.length
            const ran = await runExchangeScope({ seriesRead: false }, () =>
              signInsAddedBy(core, state, signIns, () =>
                runPassSetup(prove.twins, () => prove.diff.callScript(fn, [])),
              ),
            )
            p.setupValue = ran.value
            const plants = state.exchanges
              .slice(from)
              .filter(e => e.usedHandles.some(prove.diff.isOwnerCanary))
            p.planted = [...p.planted, ...plants]
            // By position a setup is the state the control read: one behind the control is marked by its owner canary only.
            p.sole =
              ran.recorded.length === 1 && !p.controls.has(DEFAULT_CONTROL)
                ? ran.recorded[0]!
                : null
            return unboxRealmValue(ran.value)
          }),
        )
      }),

    control: (...args: readonly unknown[]) => {
      const slot = typeof args[0] === 'string' ? args[0] : null
      const [rawFn, rawOpts] = slot === null ? args : args.slice(1)
      return inBlock('control', slot === null ? 'phase' : 'slot', async p => {
        if (slot !== null && !isNamedControlSlot(slot))
          throw misuse(
            'control',
            `${JSON.stringify(slot)} is not a slot a control fills: name a KovoControlRole of kovo.d.ts, or drop the ` +
              'name for the plain control',
          )
        const name = slot ?? DEFAULT_CONTROL
        const fn = thunkOf('control', rawFn)
        const { observe } = primitiveOptions(rawOpts ?? {}, 'control', CONTROL_KEYS, BLOCKS_USAGE)
        if (observe !== undefined && typeof observe !== 'function')
          throw misuse('control', 'observe must be a function (the host runs it before and after)')
        const read = observe === undefined ? null : (observe as ScriptCallback)
        // A repeated named slot adds its own exchange (`bindSlotArms`); THE control stays one arm.
        if (slot === null && p.controls.has(name))
          throw misuse('control', 'the unnamed control already ran: a script has one')
        if (p.isRace) throw misuse('control', BESIDE_RACE)
        countPrimitiveCall(prove.diff, 'control')
        const ran = await withoutSinkNonce('control', () => runControl(slot, fn, read))
        p.controls.set(name, ran)
        // A cross-site control has no exchange of its own: the probe's result carries its response.
        if (ran.kind === 'cross_site') return null
        const { exchange } = ran
        // The probe binds THE control beside its own slots; a named control binds its slot now.
        if (slot !== null)
          prove.diff.bind({ single: { [slot]: exchange.exchangeId }, controls: [] })
        await prove.diff.gate(() => prove.diff.afterControl(exchange, slot))
        return prove.diff.view(exchange)
      })
    },

    probe: (raw: unknown, rawOpts?: unknown) =>
      inBlock('probe', 'phase', async p => {
        const fn = thunkOf('probe', raw)
        countPrimitiveCall(prove.diff, 'probe')
        const { raw429, ...opts } = primitiveOptions(
          rawOpts ?? {},
          'probe',
          PROBE_KEYS,
          BLOCKS_USAGE,
        )
        if (raw429 !== undefined && typeof raw429 !== 'boolean')
          throw misuse('probe', 'raw429 must be a boolean')
        const control = p.controls.get(DEFAULT_CONTROL) ?? null
        const marked: MarkedProbe = {
          ...{ fn, opts, control, setup: markedSetupOf(p, control), registered: p.registered },
          ranSetup: p.setups.length === 0 ? null : { planted: p.planted },
          onRace: () => {
            if (p.controls.size > 0) throw misuse('control', BESIDE_RACE)
            p.isRace = true
          },
        }
        const run = () => runMarkedProbe(deps, marked)
        return raw429 === true ? withRaw429Hops(run) : run()
      }),
  })
}
