/**
 * Phase blocks of one proof round (`layer: verify`): `kovo.setup(fn)`, `kovo.control([slot,] fn, opts?)` and
 * `kovo.probe(fn, opts?)`.
 *
 *   const id = await kovo.setup(async () => (await (await owner.fetch('/notes', init)).json()).id)
 *   await kovo.control(() => owner.fetch('/notes/' + id))
 *   await kovo.probe(() => outsider.fetch('/notes/' + id), { observe: () => owner.fetch('/notes/' + id) })
 *
 * Each block runs when the script calls it, in order `setup* < control < probe`, on the round's ONE fork: every exchange
 * stays in one state universe. The blocks only remember what they recorded and lower into the engine `kovo.prove` runs on:
 *
 *   - `setup` runs its thunk now and registers it, so a race can re-run it on each twin's own fork. Its value is
 *     returned, and handed to every later thunk. It may repeat: the LAST value is the one handed on, a race re-runs every
 *     setup in order, and the one owner-canary write of all of them (else the last one's one request) is the marked setup.
 *   - `control` runs as a `kovo.diff` control phase (`runDiffPhaseAlone`): one attributed request, or page visits alone in
 *     a round holding a sink nonce. The unnamed one is THE control. A named one, `kovo.control('recheck', fn)`, fills that
 *     one `kovo.bind` slot instead and has no place in the order above: an attacker's `commit` precedes the setup, a
 *     `recheck` follows the probe, and the kernel judges the host order of the bound slots. `observe` is read right
 *     before and after the control; those two reads are recorded and fill no slot.
 *   - `probe` is one `kovo.prove` call over the recorded setup and control. A probe that calls `kovo.sync([...])` runs as
 *     a burst twin and its serial twins (`runMetRace`), each on the fresh state its own run of the setup created.
 *     `raw429: true` sends every request of the phase, its owner reads included, as a rate-limit probe hop.
 *
 * Refused as `sandbox_api_misuse`, and the refusal stands for the rest of the script even when the script caught it: a
 * block out of order or not awaited, a `browserExecNonce` sent inside `setup` / `control` (the clean twin would run the
 * probe's payload), a control name that is no slot, and `kovo.control` beside a `kovo.sync` probe, on either side of it
 * (its serial twin is the control).
 */
import { browserExecArmReceiptOf } from './prove-causal-browser-exec-producer.ts'
import { runDiffPhaseAlone } from './prove-diff.ts'
import {
  countPrimitiveCall,
  primitiveOptions,
  runExchangeScope,
  type ScriptCallback,
} from './prove-exchange-scope.ts'
import { isNamedControlSlot } from './prove-explicit-binding-keys.ts'
import {
  kovoProveApi,
  type KovoProveDeps,
  NO_REGISTERED_SETUP,
  type ProveResult,
  type RegisteredSetup,
} from './prove-prove-api.ts'
import { scriptRunMarkOf } from './prove-race-pass-sign-ins.ts'
import { withRaw429Hops } from './prove-rate-limit-probe.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { runPassSetup } from './prove-twin-race.ts'
import { unboxRealmValue } from './vm-rejection-scope.ts'

const BLOCKS_USAGE =
  'const id = await kovo.setup(async () => ...); ' +
  'await kovo.control(() => owner.fetch(url), { observe?: () => owner.fetch(url) }); ' +
  'await kovo.probe(() => outsider.fetch(url), { observe?: () => owner.fetch(url) | before?, after?, witness?, ' +
  "params?, raw429? }); await kovo.control('<slot>', fn, { observe? }) fills one named settlement slot (any " +
  'KovoControlRole of kovo.d.ts, such as commit, baseline, recheck), before or after the probe'

const CONTROL_KEYS = ['observe'] as const
const PROBE_KEYS = ['observe', 'before', 'after', 'witness', 'params', 'raw429'] as const

/** The name of an unnamed `kovo.control(fn)`. */
const DEFAULT_CONTROL = 'control'

const BESIDE_RACE =
  '`kovo.sync` runs a serial replay fork as control automatically — omit `kovo.control`'

export interface KovoPhaseBlocksDeps {
  /** The round's `kovo.prove` dependencies: the blocks run on that one engine. */
  readonly prove: Omit<KovoProveDeps, 'registeredSetup'>
}

export interface KovoPhaseBlocksApi {
  readonly setup: (fn: unknown) => Promise<unknown>
  /** `control(fn, opts?)` or `control(slot, fn, opts?)`. */
  readonly control: (...args: readonly unknown[]) => Promise<unknown>
  readonly probe: (fn: unknown, opts?: unknown) => Promise<ProveResult>
}

type BlockPhase = 'setup' | 'control' | 'probe'
/** Whether `block` belongs before the already run `last` (`setup < control < probe`). */
const runsBefore = (block: BlockPhase, last: BlockPhase): boolean =>
  block !== last && (block === 'setup' || last === 'probe')

/** What the blocks recorded in one run of the script (a race replay runs the script once per twin). */
interface ScriptPass {
  /** The race replay pass the blocks ran in (`null`: no replay). */
  readonly replay: object | null
  /** The last ordered block (a named control is none: it fills a slot wherever it runs). */
  last: BlockPhase | null
  running: BlockPhase | null
  refused: ProveSandboxApiMisuseError | null
  registered: RegisteredSetup
  /** Every setup thunk, in the order it ran. */
  readonly setups: ScriptCallback[]
  /** What the last setup thunk returned (boxed), every owner-canary write, and the last setup's one request. */
  setupValue: unknown
  planted: readonly RecordedProveExchange[]
  sole: RecordedProveExchange | null
  readonly controls: Map<string, RecordedProveExchange>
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

  /** Run one block of the current pass, one at a time; a refusal stands for every later block. */
  const inBlock = async <T>(
    block: BlockPhase,
    order: 'phase' | 'slot',
    body: (p: ScriptPass) => Promise<T>,
  ): Promise<T> => {
    const p = passNow()
    const refuse = (err: ProveSandboxApiMisuseError): never => {
      p.refused ??= err
      throw err
    }
    if (p.refused !== null) throw p.refused
    if (p.running !== null) refuse(misuse(block, `kovo.${p.running} is still running: await it`))
    if (order === 'phase') {
      const last = p.last
      if (last !== null && runsBefore(block, last))
        refuse(misuse(block, `ran after kovo.${last}: the order is setup, control, probe`))
      if (last === block && block === 'probe')
        refuse(misuse(block, 'a script proves one probe: call kovo.probe once'))
      p.last = block
    }
    p.running = block
    try {
      return await body(p)
    } catch (err) {
      return err instanceof ProveSandboxApiMisuseError ? refuse(err) : Promise.reject(err)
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
          'sent the browserExecNonce, so the clean twin would run the payload it controls for: plant it inside kovo.probe',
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
    // A `kovo.probe` reaches this gate only to run its race twins (`runMetRace`).
    gate: async op => {
      const p = passNow()
      if (p.controls.size > 0) throw misuse('control', BESIDE_RACE)
      p.isRace = true
      return prove.twins.gate(op)
    },
  }
  const runProve = kovoProveApi({
    ...prove,
    diff,
    twins,
    registeredSetup: () => passNow().registered,
  })

  /** One readback around a control: exactly one recorded request, bound to no slot. */
  const readAround = async (observe: ScriptCallback | null): Promise<void> => {
    if (observe !== null) await runDiffPhaseAlone(diff, 'afterRead', observe)
  }

  /** The marked setup: the owner's one canary-planting write (`kovo.diff`'s rule), else the block's one request. */
  const markedSetupOf = (p: ScriptPass, control: RecordedProveExchange | null): string | null => {
    const [plant, ...more] = p.planted
    if (plant === undefined) return p.sole?.exchangeId ?? null
    const owner = control?.actorPersona ?? plant.actorPersona
    return more.length === 0 && plant.actorPersona === owner ? plant.exchangeId : null
  }

  return Object.freeze({
    setup: (raw: unknown) =>
      inBlock('setup', 'phase', async p => {
        const fn = thunkOf('setup', raw)
        countPrimitiveCall(prove.diff, 'setup')
        // A twin starts before the first setup ran, then re-runs them all.
        if (p.registered.kind === 'none')
          p.registered = { kind: 'block', fn: rerunSetups, mark: scriptRunMarkOf(core, state) }
        p.setups.push(fn)
        return prove.diff.gate(() =>
          withoutSinkNonce('setup', async () => {
            const from = state.exchanges.length
            const ran = await runExchangeScope({ seriesRead: false }, () =>
              runPassSetup(prove.twins, () => prove.diff.callScript(fn, [])),
            )
            p.setupValue = ran.value
            const plants = state.exchanges
              .slice(from)
              .filter(e => e.usedHandles.some(prove.diff.isOwnerCanary))
            p.planted = [...p.planted, ...plants]
            p.sole = ran.recorded.length === 1 ? ran.recorded[0]! : null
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
        if (p.controls.has(name))
          throw misuse('control', `${name} already ran: each control fills its own slot, once`)
        if (p.isRace) throw misuse('control', BESIDE_RACE)
        countPrimitiveCall(prove.diff, 'control')
        const ex = await withoutSinkNonce('control', async () => {
          await readAround(read)
          const ran = await runDiffPhaseAlone(diff, 'control', fn, browserExecArmReceiptOf(state))
          await readAround(read)
          return ran
        })
        // The probe binds THE control beside its own slots; a named control binds its slot now.
        if (slot === null) await prove.diff.gate(() => prove.diff.afterControl(ex))
        else prove.diff.bind({ single: { [slot]: ex.exchangeId }, controls: [] })
        p.controls.set(name, ex)
        return prove.diff.view(ex)
      })
    },

    probe: (raw: unknown, rawOpts?: unknown) =>
      inBlock('probe', 'phase', async p => {
        const fn = thunkOf('probe', raw)
        // The call itself is counted by the `kovo.prove` it lowers into.
        prove.diff.onCounter?.('coding_prove.sdk.primitive_calls.probe')
        const { raw429, ...opts } = primitiveOptions(
          rawOpts ?? {},
          'probe',
          PROBE_KEYS,
          BLOCKS_USAGE,
        )
        if (raw429 !== undefined && typeof raw429 !== 'boolean')
          throw misuse('probe', 'raw429 must be a boolean')
        const control = p.controls.get(DEFAULT_CONTROL) ?? null
        const setup = markedSetupOf(p, control)
        const proveBlock = () =>
          runProve({
            ...opts,
            probe: fn,
            ...(control === null ? {} : { control: control.exchangeId }),
            ...(setup === null ? {} : { setup }),
          })
        return raw429 === true ? withRaw429Hops(proveBlock) : proveBlock()
      }),
  })
}
