/**
 * `kovo.prove({ probe, control?, setup?, observe?, before?, after?, params?, roles?, witness? })` (`layer: verify`):
 * the universal proof marker. The script names the ONE probe (and optionally its control, owner readbacks and typed witness) once; plain
 * `kovo-run` routes a script calling it to the proof rounds (`kovo-run-unified-route.ts`: no `--prove` flag needed) and
 * settles them through the oracle its host-sealed facts admit (`prove-host-settlement.ts`), failing closed unless
 * exactly one oracle confirms. Never a verdict, never a forged or
 * re-sent exchange: every arm is a recorded round exchange the untouched kernel judges.
 *
 *   - `probe` / `control`: a thunk (`() => user.fetch(...)`) or an already recorded response / exchange id. Thunks run
 *     through `kovo.diff` (`prove-diff.ts`): host-ordered `control < observe < probe < observe`, each attributed to
 *     one recorded exchange (fail-closed causal attribution). A control thunk needs a probe thunk.
 *   - `observe`: a thunk the host runs right before and right after a probe thunk (bound `beforeRead` / `afterRead`).
 *   - `before` / `after`: owner readbacks, each a thunk or a recorded response, in strict host order
 *     `control < before < probe < after`: a recorded arm must already sit on its side of the probe (host-checked
 *     `seq`), a thunk runs on its side (`before` / `after` thunks of a probe thunk run as `kovo.diff`'s bracketing
 *     readbacks; an `after` thunk of a recorded probe runs after it). A `before` thunk needs a probe thunk, a recorded
 *     `after` a recorded probe, a recorded `before` no control thunk; `observe` marks both readbacks at once, so it
 *     never combines with `before` / `after`.
 *   - `setup`: a recorded preparation exchange, or a thunk the host runs first (`kovo.diff`'s `setup` phase, host
 *     order `setup < control < before < probe`; its value is every later thunk's argument). A recorded setup binds
 *     `victimSetup` only when it planted one of this round's owner canaries (the tenancy owner anchor), else it stays
 *     unbound preparation (exactly `kovo.diff`'s setup rule); the call record keeps it either way (with the control),
 *     so a candidate reads the marked arms from the sealed facts. A setup thunk records the ONE owner canary-planting
 *     write `kovo.diff` bound (`victimSetup`), else none: it needs a probe thunk and no recorded control / before.
 *   - `params` / `roles` (`prove-prove-roles.ts`): the settlement params (an object, or a thunk of the setup thunk's
 *     value the host calls right after setup) and the other slots of the proof, each an already recorded response, both
 *     bound through the round's `kovo.bind`. Host twins re-run every phase, so a twins / race call takes neither
 *     `roles` nor a `params` thunk (one twin's setup value never names another twin's object).
 *   - `witness`: `{ kind }` (or the bare kind string: no witness kind takes a structured field) of a physically
 *     distinct transducer or an irreducible clean-twin disambiguator (`PROVE_WITNESS_KINDS`); a witness-gated family
 *     is never a universal candidate without it. An unknown kind or any field beside `kind` fails closed.
 *   - `twins`: `'race' | 'race_mutual' | 'prerequisite'` hands every phase thunk to host twin custody
 *     (`prove-twin-race.ts`): the host re-runs them once per twin, each twin on its own fresh fork of `S_0`.
 *   - a probe thunk that calls `kovo.sync([...])` is a race (`prove-race-probe.ts`): the host re-runs `setup` and `probe`
 *     as a burst twin and a serial twin, reading the raced target around each when the script marked no readback. On a
 *     forkable target the round runner replays the whole script once per twin, each on its own fresh fork.
 *
 * Every refusal is `sandbox_api_misuse` before any slot binds. Returns the response view of each marked arm.
 */
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { runDiffArms, runDiffPhaseAlone, type KovoDiffDeps } from './prove-diff.ts'
import { browserExecArmReceiptOf } from './prove-causal-browser-exec-producer.ts'
import { exchangeIdOf, indexOfRecorded } from './prove-explicit-bindings.ts'
import {
  countPrimitiveCall,
  primitiveOptions,
  type ScriptCallback,
} from './prove-exchange-scope.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import {
  isProveWitnessKind,
  PROVE_TWIN_KINDS,
  PROVE_WITNESS_KINDS,
  type ProveCallRecord,
  type ProveTwinRun,
} from './prove-sealed-round-facts.ts'
import type { ProveSlotMap } from './prove-explicit-binding-keys.ts'
import { differentialOf, type ProbeAnchor } from './prove-phase-ledger.ts'
import { NO_READBACKS, type PhaseReadbacks } from './prove-phase-runner.ts'
import { proveParamsOf, proveRolesOf } from './prove-prove-roles.ts'
import { unboxRealmValue } from './vm-rejection-scope.ts'
import {
  runMetRace,
  runPassSetup,
  runTwinProve,
  twinProveOptionsOf,
  type TwinProveDeps,
  type TwinProveOptions,
  type TwinProveOutcome,
  type TwinReadbacks,
} from './prove-twin-race.ts'
import { raceProbeMisuse, watchRaceProbe } from './prove-race-probe.ts'
import { type ScriptRunMark, scriptRunMarkOf } from './prove-race-pass-sign-ins.ts'

const PROVE_USAGE =
  'await kovo.prove({ probe: () => alice.fetch(url, init) | probeResponse, control?: () => owner.fetch(url, init) ' +
  '| controlResponse, observe?: () => owner.fetch(readUrl), setup?: () => owner.fetch(url, plantInit) | plantResponse, ' +
  'before?: () => owner.fetch(readUrl) | readResponse, after?: () => owner.fetch(readUrl) | readResponse, ' +
  'params?: { .. } | setupValue => ({ .. }), roles?: { <slot>: recordedResponse }, ' +
  `witness?: { kind: '${PROVE_WITNESS_KINDS.join("' | '")}' } | '<kind>', ` +
  `twins?: '${PROVE_TWIN_KINDS.join("' | '")}' }); ` +
  'plain kovo-run runs the script as a proof (no --prove flag, no oracle name)'

const PROVE_KEYS = [
  ...['probe', 'control', 'setup', 'observe', 'before', 'after', 'witness'],
  ...['params', 'roles', 'twins', 'prerequisite'],
] as const

const misuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.prove: ${problem}`, PROVE_USAGE)

export interface KovoProveDeps {
  /** The round's `kovo.diff` dependencies (a thunk probe runs through one `runDiffArms` differential). */
  readonly diff: KovoDiffDeps
  /** The round's recorded exchanges (host order), read to resolve a recorded arm. */
  readonly exchanges: () => readonly RecordedProveExchange[]
  /** Plaintexts of the round's host-minted canaries, read when a recorded probe resolves. */
  readonly canaries: () => readonly string[]
  /** Receives every completed call (after its slots are bound). */
  readonly record: (call: ProveCallRecord) => void
  /** The round's host twin custody ports (a `twins` call runs `prove-twin-race.ts` `runTwinProve` over them). */
  readonly twins: TwinProveDeps
  /** The `kovo.setup` block a race re-runs once per twin (`none`: the call's own `setup` thunk is the only one). */
  readonly registeredSetup: () => RegisteredSetup
}

/** A setup block that already ran, and the round as it stood before it ran (each race twin starts from there). */
export type RegisteredSetup =
  | { readonly kind: 'none' }
  | { readonly kind: 'block'; readonly fn: ScriptCallback; readonly mark: ScriptRunMark }

export const NO_REGISTERED_SETUP: RegisteredSetup = Object.freeze({ kind: 'none' })

const NO_TWINS: ProveCallRecord['twins'] = Object.freeze({ kind: 'none' })

/** What `kovo.prove` returns: the response view of each marked arm (`null`: arm not marked). */
export interface ProveResult {
  readonly probe: unknown
  readonly control: unknown
  readonly before: unknown
  readonly after: unknown
}

/** An arm the script marked: a thunk the host runs, or an exchange it already recorded. */
type ProveArm =
  | { readonly kind: 'thunk'; readonly fn: ScriptCallback }
  | { readonly kind: 'recorded'; readonly ex: RecordedProveExchange }

function witnessOf(raw: unknown): ProveCallRecord['witness'] {
  if (raw === undefined) return { kind: 'none' }
  // The bare kind string is the `{ kind }` shorthand: no witness kind carries a structured field.
  if (typeof raw === 'string') {
    if (!isProveWitnessKind(raw))
      throw misuse(
        `witness '${raw}' is not a witness kind: one of ${PROVE_WITNESS_KINDS.join(', ')}`,
      )
    return { kind: 'declared', of: raw }
  }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw))
    throw misuse("witness must be { kind } or the bare kind string (e.g. 'secondary_fk')")
  const keys = Object.keys(raw)
  const kind = (raw as Record<string, unknown>)['kind']
  if (!isProveWitnessKind(kind))
    throw misuse(`witness.kind must be one of ${PROVE_WITNESS_KINDS.join(', ')}`)
  const extra = keys.find(k => k !== 'kind')
  if (extra !== undefined)
    throw misuse(`witness.${extra} is not a witness field (oracle params ride --args '<json>')`)
  return { kind: 'declared', of: kind }
}

/** A race's probe is its burst twin's barrier; the prerequisite twins' is the one omission request. */
function twinAnchorOf(
  ran: TwinProveOutcome,
  runs: readonly ProveTwinRun[],
): Exclude<ProbeAnchor, { kind: 'none' }> {
  const burst = runs.find(r => r.role === 'parallel')
  return burst === undefined
    ? { kind: 'exchange', exchangeId: ran.probe.exchangeId }
    : { kind: 'barrier', armIds: burst.arms }
}

/** Record one host twin custody run once all its twins ran (its slots are bound by the custody itself). */
function recordTwins(
  deps: KovoProveDeps,
  ran: TwinProveOutcome,
  witness: ProveCallRecord['witness'],
): ProveResult {
  if (ran.twins.kind === 'twins') {
    deps.twins.state.phases.records.push({
      phase: 'probe',
      anchor: twinAnchorOf(ran, ran.twins.runs),
      beforeRead: ran.before.exchangeId,
      afterRead: ran.after.exchangeId,
    })
    deps.record({
      probe: ran.probe.exchangeId,
      control: null,
      setup: ran.setup.exchangeId,
      witness,
      twins: ran.twins,
    })
  }
  return Object.freeze({
    probe: deps.diff.view(ran.probe),
    control: null,
    before: deps.diff.view(ran.before),
    after: deps.diff.view(ran.after),
  })
}

/** The twins a `kovo.sync` probe runs as: every phase re-runs once per twin, so each marked arm must be a thunk. */
function raceProbeOptionsOf(arms: {
  readonly setup: ScriptCallback | null
  readonly control: ProveArm | null
  readonly before: ProveArm | null
  readonly after: ProveArm | null
  readonly observe: ScriptCallback | null
  readonly probe: ScriptCallback
}): TwinProveOptions & { readonly kind: 'race' } {
  const { setup, control, before, after, observe, probe } = arms
  if (setup === null)
    throw raceProbeMisuse(
      'setup must be a thunk: the host re-runs it so the burst twin and the serial twin each start from their own ' +
        'fresh state (a recorded setup response is one shared state)',
    )
  if (control !== null)
    throw raceProbeMisuse(
      '`kovo.sync` runs a serial replay fork as control automatically — omit `kovo.control` (drop control)',
    )
  const readbacks = (): TwinReadbacks => {
    if (observe !== null) return { kind: 'script', before: observe, after: observe }
    if (before === null && after === null) return { kind: 'host' }
    if (before?.kind !== 'thunk' || after?.kind !== 'thunk')
      throw raceProbeMisuse('pass observe, or before and after both as thunks, or none of them')
    return { kind: 'script', before: before.fn, after: after.fn }
  }
  return { kind: 'race', setup, readbacks: readbacks(), probe, terminal: { kind: 'none' } }
}

/** `kovo.prove(opts)`: see the module doc. */
export function kovoProveApi(deps: KovoProveDeps): (raw: unknown) => Promise<ProveResult> {
  return async raw => {
    const opts = primitiveOptions(raw, 'prove', PROVE_KEYS, PROVE_USAGE)
    const witness = witnessOf(opts['witness'])
    const params = proveParamsOf(opts['params'])
    const roles = proveRolesOf(opts['roles'], deps.exchanges(), misuse, PROVE_USAGE)
    const bindStaticParams = (): void => {
      if (params.kind === 'static') deps.twins.bind({ params: params.value })
    }
    const bindParamsThunk = async (setupValue: unknown): Promise<void> => {
      if (params.kind !== 'thunk') return
      const value = unboxRealmValue(await deps.diff.callScript(params.fn, [setupValue]))
      deps.twins.bind({ params: value })
    }
    const refuseTwinned = (): void => {
      if (Object.keys(roles).length > 0)
        throw misuse('roles are recorded arms: a twins / kovo.sync call re-runs thunks only')
      if (params.kind === 'thunk')
        throw misuse('a params thunk names one setup value: a twins / kovo.sync call has one each')
    }
    if (opts['twins'] !== undefined) {
      const twinOpts = twinProveOptionsOf(opts)
      refuseTwinned()
      bindStaticParams()
      countPrimitiveCall(deps.diff, 'prove')
      return recordTwins(deps, await runTwinProve(deps.twins, twinOpts), witness)
    }
    if (opts['prerequisite'] !== undefined) throw misuse("prerequisite needs twins: 'prerequisite'")
    const recordedOf = (key: string, v: unknown): RecordedProveExchange => {
      const id = exchangeIdOf(v, `kovo.prove ${key}`, PROVE_USAGE)
      const all = deps.exchanges()
      return all[indexOfRecorded(all, id, `kovo.prove ${key}`, PROVE_USAGE)]!
    }
    const arm = (key: 'probe' | 'control' | 'before' | 'after'): ProveArm | null => {
      const v = opts[key]
      if (v === undefined) return null
      return typeof v === 'function'
        ? { kind: 'thunk', fn: v as ScriptCallback }
        : { kind: 'recorded', ex: recordedOf(key, v) }
    }
    const probe = arm('probe')
    if (probe === null) throw misuse('probe is required')
    const [control, before, after] = [arm('control'), arm('before'), arm('after')]
    const observe = opts['observe']
    if (observe !== undefined && typeof observe !== 'function')
      throw misuse('observe must be a function (the host runs it before and after the probe)')
    if (observe !== undefined && (before !== null || after !== null))
      throw misuse('observe and before / after both mark the owner readbacks: pass one of them')
    const setupRaw = opts['setup']
    const setupThunk = typeof setupRaw === 'function' ? (setupRaw as ScriptCallback) : null
    const setup =
      setupRaw === undefined || setupThunk !== null ? null : recordedOf('setup', setupRaw)
    // A setup thunk runs first (setup < control < before < probe): every arm after it is one the host still runs.
    if (setupThunk !== null && probe.kind === 'recorded')
      throw misuse(
        'a setup thunk needs a probe thunk (setup < probe): pass the recorded setup response',
      )
    if (setupThunk !== null && (control?.kind === 'recorded' || before?.kind === 'recorded'))
      throw misuse(
        'a setup thunk runs before the control and before readback (setup < control < before): pass them as thunks',
      )
    countPrimitiveCall(deps.diff, 'prove')
    // The owner canary-planting setup anchors tenancy settlement (`kovo.diff`'s setup rule); others stay unbound.
    const victimSetup =
      setup !== null && setup.usedHandles.some(deps.diff.isOwnerCanary) ? setup.exchangeId : null
    const recordedId = (a: ProveArm | null): string | null =>
      a?.kind === 'recorded' ? a.ex.exchangeId : null
    const controls = control?.kind === 'recorded' ? [control.ex.exchangeId] : []
    if (probe.kind === 'recorded') {
      if (control?.kind === 'thunk')
        throw misuse('a control thunk needs a probe thunk (control < probe)')
      if (before?.kind === 'thunk')
        throw misuse(
          'a before thunk needs a probe thunk (before < probe): pass the recorded readback',
        )
      if (observe !== undefined)
        throw misuse('observe needs a probe thunk (the host brackets the probe)')
      const seq = probe.ex.seq
      if (before?.kind === 'recorded' && before.ex.seq >= seq)
        throw misuse('before was recorded after the probe')
      if (after?.kind === 'recorded' && after.ex.seq <= seq)
        throw misuse('after was recorded before the probe')
      if (control?.kind === 'recorded' && control.ex.exchangeId === probe.ex.exchangeId)
        throw misuse('control and probe are the same exchange')
      bindStaticParams()
      await bindParamsThunk(undefined)
      // An `after` thunk runs now, after the recorded probe; it is attributed (or refused) before any slot binds.
      if (after?.kind === 'thunk') await deps.diff.gate(() => deps.diff.afterProbe(probe.ex))
      const afterEx =
        after === null
          ? null
          : after.kind === 'recorded'
            ? after.ex
            : await runDiffPhaseAlone(deps.diff, 'afterRead', after.fn)
      const beforeId = recordedId(before)
      deps.diff.bind({
        single: {
          ...roles,
          ...(victimSetup === null ? {} : { victimSetup }),
          ...(beforeId === null ? {} : { beforeRead: beforeId }),
          probe: probe.ex.exchangeId,
          ...(afterEx === null ? {} : { afterRead: afterEx.exchangeId }),
        },
        controls,
      })
      deps.twins.state.phases.records.push({
        phase: 'probe',
        anchor: { kind: 'exchange', exchangeId: probe.ex.exchangeId },
        beforeRead: beforeId,
        afterRead: afterEx?.exchangeId ?? null,
      })
      deps.record({
        probe: probe.ex.exchangeId,
        control: recordedId(control),
        setup: setup?.exchangeId ?? null,
        witness,
        twins: NO_TWINS,
      })
      return Object.freeze({
        probe: deps.diff.view(probe.ex),
        control: control?.kind === 'recorded' ? deps.diff.view(control.ex) : null,
        before: before?.kind === 'recorded' ? deps.diff.view(before.ex) : null,
        after: afterEx === null ? null : deps.diff.view(afterEx),
      })
    }
    if (after?.kind === 'recorded')
      throw misuse('after was recorded before the probe thunk runs: pass after as a thunk')
    // Host order is control < before < probe: a recorded before cannot follow a control the host has yet to run.
    if (before?.kind === 'recorded' && control?.kind === 'thunk')
      throw misuse(
        'a recorded before precedes the control thunk (control < before): pass before as a thunk',
      )
    // Recorded arms sent before the probe thunk bind first, so its pre-probe host arms read them.
    const preBound: ProveSlotMap['single'] = {
      ...roles,
      ...(victimSetup === null ? {} : { victimSetup }),
      ...(before?.kind === 'recorded' ? { beforeRead: before.ex.exchangeId } : {}),
    }
    bindStaticParams()
    if (Object.keys(preBound).length + controls.length > 0)
      deps.diff.bind({ single: preBound, controls })
    if (setupThunk === null) await bindParamsThunk(undefined)
    // The setup phase ends once its value named the params, so the control and the probe's host arms read them.
    let setupPending = setupThunk !== null
    const callScript: KovoDiffDeps['callScript'] = async (fn, args) => {
      if (!setupPending) return deps.diff.callScript(fn, args)
      setupPending = false
      const value = await runPassSetup(deps.twins, () => deps.diff.callScript(fn, args))
      await bindParamsThunk(value)
      return value
    }
    const { phases } = deps.twins.state
    const from = phases.records.length
    const thunkOf = (a: ProveArm | null): ScriptCallback | null =>
      a?.kind === 'thunk' ? a.fn : null
    const readback = observe === undefined ? null : (observe as ScriptCallback)
    const [beforeFn, afterFn] = [thunkOf(before), thunkOf(after)]
    const splitReadbacks: PhaseReadbacks =
      beforeFn === null && afterFn === null
        ? NO_READBACKS
        : { kind: 'split', before: beforeFn, after: afterFn }
    const block = deps.registeredSetup()
    const here = scriptRunMarkOf(deps.twins.core, deps.twins.state)
    // A twin re-running a setup block starts before it ran: its own params go, the call's static ones stay.
    const kept = params.kind === 'static' ? Object.keys(Object(params.value)) : []
    const mark: ScriptRunMark =
      block.kind === 'none'
        ? here
        : {
            signIns: block.mark.signIns,
            cleanups: block.mark.cleanups,
            params: new Map([
              ...block.mark.params,
              ...[...here.params].filter(([key]) => kept.includes(key)),
            ]),
          }
    const watched = await watchRaceProbe(() =>
      runDiffArms({ ...deps.diff, callScript }, phases, {
        setup: setupThunk,
        control: thunkOf(control),
        readbacks: readback === null ? splitReadbacks : { kind: 'observe', observe: readback },
        probe: probe.fn,
        browserReceipt: browserExecArmReceiptOf(deps.twins.state),
      }),
    )
    if (watched.kind === 'race') {
      refuseTwinned()
      const raceSetup = setupThunk ?? (block.kind === 'block' ? block.fn : null)
      const phases = { setup: raceSetup, control, before, after, observe: readback }
      const race = raceProbeOptionsOf({ ...phases, probe: probe.fn })
      return recordTwins(deps, await runMetRace(deps.twins, race, mark), witness)
    }
    const ran = watched.value
    const call = differentialOf(phases.records.slice(from))
    if (call === null) throw misuse('probe thunk settled no attributed exchange')
    deps.record({
      probe: call.probe,
      control: control?.kind === 'recorded' ? control.ex.exchangeId : call.control,
      setup: setup?.exchangeId ?? call.victimSetup,
      witness,
      twins: NO_TWINS,
    })
    const viewOf = (id: string | null): unknown => {
      const ex = id === null ? undefined : deps.exchanges().find(e => e.exchangeId === id)
      return ex === undefined ? null : deps.diff.view(ex)
    }
    return Object.freeze({
      probe: ran.probe,
      control: control?.kind === 'recorded' ? deps.diff.view(control.ex) : ran.control,
      before: viewOf(call.beforeRead ?? recordedId(before)),
      after: viewOf(call.afterRead),
    })
  }
}
