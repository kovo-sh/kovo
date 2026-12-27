/**
 * Phase blocks of one proof round (`layer: verify`): `kovo.setup(fn)`, `kovo.control(fn)` and `kovo.probe(fn, opts?)`.
 *
 *   const id = await kovo.setup(async () => (await (await owner.fetch('/notes', init)).json()).id)
 *   await kovo.control(() => owner.fetch('/notes/' + id))
 *   await kovo.probe(() => outsider.fetch('/notes/' + id), { observe: () => owner.fetch('/notes/' + id) })
 *
 * Each block runs when the script calls it, in order `setup < control < probe`, on the round's ONE fork: every exchange
 * stays in one state universe. The blocks only remember what they recorded and lower into the engine `kovo.prove` runs on:
 *
 *   - `setup` runs its thunk now and registers it, so a race can re-run it on each twin's own fork. Its value is
 *     returned, and handed to every later thunk. Its one owner-canary write (else its one request) is the marked setup.
 *   - `control` runs as a `kovo.diff` control phase (`runDiffPhaseAlone`): one attributed request, or page visits alone in
 *     a round holding a sink nonce. Several controls take distinct names; the unnamed (else the first) one is THE control.
 *   - `probe` is one `kovo.prove` call over the recorded setup and control. A probe that calls `kovo.sync([...])` runs as
 *     a burst twin and its serial twins (`runMetRace`), each on the fresh state its own run of the setup created.
 *     `raw429: true` sends every request of the phase, its `observe` reads included, as a rate-limit probe hop.
 *
 * Refused as `sandbox_api_misuse`, and the refusal stands for the rest of the script even when the script caught it: a
 * block out of order or not awaited, a `browserExecNonce` sent inside `setup` / `control` (the clean twin would run the
 * probe's payload), and `kovo.control` beside a `kovo.sync` probe (its serial twin is the control).
 */
import { browserExecArmReceiptOf } from './prove-causal-browser-exec-producer.ts'
import { runDiffPhaseAlone } from './prove-diff.ts'
import {
  countPrimitiveCall,
  primitiveOptions,
  runExchangeScope,
  type ScriptCallback,
} from './prove-exchange-scope.ts'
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
  'const id = await kovo.setup(async () => ...); await kovo.control(() => owner.fetch(url)); ' +
  'await kovo.probe(() => outsider.fetch(url), { observe?: () => owner.fetch(url), witness?, params?, raw429? })'

const PROBE_KEYS = ['observe', 'witness', 'params', 'raw429'] as const

/** The name of an unnamed `kovo.control(fn)`. */
const DEFAULT_CONTROL = 'control'

export interface KovoPhaseBlocksDeps {
  /** The round's `kovo.prove` dependencies: the blocks run on that one engine. */
  readonly prove: Omit<KovoProveDeps, 'registeredSetup'>
}

export interface KovoPhaseBlocksApi {
  readonly setup: (fn: unknown) => Promise<unknown>
  /** `control(fn)` or `control(name, fn)`. */
  readonly control: (nameOrFn: unknown, fn?: unknown) => Promise<unknown>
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
  last: BlockPhase | null
  running: BlockPhase | null
  refused: ProveSandboxApiMisuseError | null
  registered: RegisteredSetup
  /** What the setup thunk returned (boxed), and the exchanges it could mark. */
  setupValue: unknown
  planted: readonly RecordedProveExchange[]
  sole: RecordedProveExchange | null
  readonly controls: Map<string, RecordedProveExchange>
}

const newPass = (replay: object | null): ScriptPass => ({
  ...{ replay, last: null, running: null, refused: null, registered: NO_REGISTERED_SETUP },
  ...{ setupValue: undefined, planted: [], sole: null, controls: new Map() },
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

  /** Run one block of the current pass: in order, one at a time; a refusal stands for every later block. */
  const inBlock = async <T>(block: BlockPhase, body: (p: ScriptPass) => Promise<T>): Promise<T> => {
    const p = passNow()
    const refuse = (err: ProveSandboxApiMisuseError): never => {
      p.refused ??= err
      throw err
    }
    if (p.refused !== null) throw p.refused
    if (p.running !== null) refuse(misuse(block, `kovo.${p.running} is still running: await it`))
    const last = p.last
    if (last !== null && runsBefore(block, last))
      refuse(misuse(block, `ran after kovo.${last}: the order is setup, control, probe`))
    if (last === block && block !== 'control')
      refuse(misuse(block, `a script proves one probe: call kovo.${block} once`))
    p.last = block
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
  const runProve = kovoProveApi({
    ...prove,
    diff,
    registeredSetup: () => passNow().registered,
  })

  /** The marked setup: the owner's one canary-planting write (`kovo.diff`'s rule), else the block's one request. */
  const markedSetupOf = (p: ScriptPass, control: RecordedProveExchange | null): string | null => {
    const [plant, ...more] = p.planted
    if (plant === undefined) return p.sole?.exchangeId ?? null
    const owner = control?.actorPersona ?? plant.actorPersona
    return more.length === 0 && plant.actorPersona === owner ? plant.exchangeId : null
  }

  return Object.freeze({
    setup: (raw: unknown) =>
      inBlock('setup', async p => {
        const fn = thunkOf('setup', raw)
        countPrimitiveCall(prove.diff, 'setup')
        p.registered = { kind: 'block', fn, mark: scriptRunMarkOf(core, state) }
        return prove.diff.gate(() =>
          withoutSinkNonce('setup', async () => {
            const from = state.exchanges.length
            const ran = await runExchangeScope({ seriesRead: false }, () =>
              runPassSetup(prove.twins, () => prove.diff.callScript(fn, [])),
            )
            p.setupValue = ran.value
            p.planted = state.exchanges
              .slice(from)
              .filter(e => e.usedHandles.some(prove.diff.isOwnerCanary))
            p.sole = ran.recorded.length === 1 ? ran.recorded[0]! : null
            return unboxRealmValue(ran.value)
          }),
        )
      }),

    control: (nameOrFn: unknown, named?: unknown) =>
      inBlock('control', async p => {
        const name = typeof nameOrFn === 'string' ? nameOrFn : DEFAULT_CONTROL
        const fn = thunkOf('control', typeof nameOrFn === 'string' ? named : nameOrFn)
        if (p.controls.has(name))
          throw misuse('control', `${name} already ran: name each control, kovo.control(name, fn)`)
        countPrimitiveCall(prove.diff, 'control')
        const ex = await withoutSinkNonce('control', () =>
          runDiffPhaseAlone(diff, 'control', fn, browserExecArmReceiptOf(state)),
        )
        p.controls.set(name, ex)
        await prove.diff.gate(() => prove.diff.afterControl(ex))
        return prove.diff.view(ex)
      }),

    probe: (raw: unknown, rawOpts?: unknown) =>
      inBlock('probe', async p => {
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
        const control = p.controls.get(DEFAULT_CONTROL) ?? [...p.controls.values()][0] ?? null
        const others = [...p.controls.values()].filter(ex => ex !== control)
        if (others.length > 0)
          prove.diff.bind({ single: {}, controls: others.map(ex => ex.exchangeId) })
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
