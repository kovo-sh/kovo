/**
 * `kovo.diff({ setup?, observe?, control?, probe })` (`layer: verify`): the SDK v2 differential primitive.
 *
 *   setup() > control(s)? > observe(s) > probe(s) > observe(s)
 *
 * where `s` is what `setup` returned (`undefined` without one). Each phase runs in its own async context: an
 * {@link ExchangeScope} (`prove-exchange-scope.ts`) records every `kovo.http` / `user.fetch` exchange it sends, and the arm
 * store below carries the active phase across nested `fetch()` / browser calls, so a `user.newPage()` opened inside
 * an arm is that arm's own blank browser context and is closed when the arm ends (no cookie / storage bleed between
 * `control` and `probe`).
 *
 * Attribution: an arm (and each `observe`) is attributed to ONE recorded exchange by the tag-free causal slot resolver
 * (`prove-causal-slot-resolver.ts`): its single state-changing request (as its last request), else its single request,
 * all sent by one jar; anything else (no request, two jars, two writes, a request after the write, two reads) fails
 * closed as `sandbox_api_misuse`. The `probe` phase's attributed request must also be its FIRST request: the
 * dispatcher arms the host's pre-probe negative controls on that hop ({@link claimDiffProbeHop}), so preparation
 * inside `probe` fails closed (it belongs in `setup`).
 *
 * Binding: each attributed exchange is bound through the round's `kovo.bind` path (`victimSetup`, `control`,
 * `beforeRead`, `probe`, `afterRead`, the one authoritative slot assignment settlement reads). The slots resolved
 * before the probe are staged and bound on the probe phase's claimed first hop, so its pre-probe host arms
 * (`prove-pre-probe-arms.ts`, `prove-control-first-arms.ts`) read the owner's bound `victimSetup` / `beforeRead` before
 * the probe reaches the wire; a probe arm that never claims a hop binds them with its own slot once it resolves. A
 * refused arm's own slot never binds, and an arm refused before the probe's first hop binds nothing. A preparation
 * request inside an arm never carries the arm's slot. Never a forged, replayed or re-sent exchange: the untouched kernel still judges.
 *
 * `control` is optional: without one, the round's negative controls are the host-synthesized ones alone (anonymous /
 * third-tenant controls armed before the probe, the post-probe anonymous control) and the call returns
 * `control: null`; its `DiffCallRecord.control` is `null`, which auto-settlement never promotes.
 *
 * Owner canary setup: when exactly one `setup` exchange carries a `victimCanary` handle (`kovo.mint.canary({ kind:
 * 'owner' })`) and the owner sent it (the control's own persona; without a control, the planting persona itself),
 * that exchange is bound as `victimSetup` (the owner's planting write a tenancy settlement anchors on); any other
 * setup stays unbound preparation. Every completed call is recorded (`DiffCallRecord`) for the host's post-round
 * auto-settlement reading (`prove-auto-settle.ts`).
 *
 * Cleanup is the one global `afterEach(fn)`: a script registers its restore inside `setup` right after the write it
 * undoes, so it runs after settlement on every round, also when a later phase throws (no per-diff cleanup option).
 * Returns `{ setup, control, probe }`: what `setup` returned (`undefined` without one) and the response view of each
 * arm's attributed exchange (`control: null` without a `control` arm).
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import {
  countPrimitiveCall,
  primitiveOptions,
  runExchangeScope,
  type ChoreographyDeps,
  type ScriptCallback,
} from './prove-exchange-scope.ts'
import { causalSlotRefusalMessage, resolveCausalSlot } from './prove-causal-slot-resolver.ts'
import type { KovoPage } from './prove-playwright-page.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { unboxRealmValue } from './vm-rejection-scope.ts'

const DIFF_USAGE =
  'const { control, probe } = await kovo.diff({ setup?: () => s, observe?: s => owner.fetch(readUrl), ' +
  'control?: s => owner.fetch(url, init), probe: s => outsider.fetch(url, init) }); ' +
  "cleanup: afterEach(() => owner.fetch(url, { method: 'DELETE' })) inside setup"

const DIFF_KEYS = ['setup', 'observe', 'control', 'probe'] as const

/** An attributed `kovo.diff` phase: the `kovo.bind` slot its one exchange is bound to. */
type DiffArmLabel = 'control' | 'probe' | 'beforeRead' | 'afterRead'

/** One completed `kovo.diff` call: the recorded exchange id each bound slot holds (`null`: slot not bound). */
export interface DiffCallRecord {
  readonly victimSetup: string | null
  /** `null`: the call declared no `control` (host-synthesized negative controls only). */
  readonly control: string | null
  readonly beforeRead: string | null
  readonly probe: string
  readonly afterRead: string | null
}

/** A `kovo.diff` phase: `setup` (unbound preparation) or an attributed arm. */
type DiffPhase = 'setup' | DiffArmLabel

/** The active `kovo.diff` phase of the calling async context: the browser pages it opened, its hop count. */
interface DiffArm {
  readonly phase: DiffPhase
  readonly pages: KovoPage[]
  /** Hops the dispatcher prepared in this phase (script and host-armed alike). */
  hops: number
  /** Runs once, on a `probe` phase's claimed first hop: binds the slots staged before the probe. */
  readonly onProbeHop: () => void
}

const diffArmStore = new AsyncLocalStorage<DiffArm>()

/**
 * True exactly once per `kovo.diff` `probe` phase: for the FIRST hop the dispatcher prepares in it, the probe hop the
 * host arms its pre-probe negative controls on (`prove-host-dispatch.ts`). Every later hop of the phase (the host's own
 * arm sends included) and every hop outside a probe phase reads `false`.
 */
export function claimDiffProbeHop(): boolean {
  const arm = diffArmStore.getStore()
  if (arm === undefined) return false
  arm.hops += 1
  if (arm.phase !== 'probe' || arm.hops !== 1) return false
  arm.onProbeHop()
  return true
}

/** A page opened inside a `kovo.diff` phase belongs to that phase and closes when it ends (returned unchanged). */
export function enrolDiffArmPage(page: KovoPage): KovoPage {
  diffArmStore.getStore()?.pages.push(page)
  return page
}

export interface KovoDiffDeps extends Pick<ChoreographyDeps, 'gate' | 'callScript' | 'onCounter'> {
  /** Bind recorded exchanges to settlement slots (the round's `kovo.bind`). */
  readonly bind: (slots: Readonly<Record<string, string>>) => void
  /** The script-visible response view of a recorded exchange of this round. */
  readonly view: (recorded: RecordedProveExchange) => unknown
  /** True iff `handle` is one of this round's owner (`victimCanary`) canary mints. */
  readonly isOwnerCanary: (handle: string) => boolean
  /** Receives every completed call (after its slots are bound). */
  readonly record: (call: DiffCallRecord) => void
}

const PROBE_NOT_FIRST =
  'probe sent a preparation request before its attributed request; the host arms its pre-probe negative ' +
  "controls on the probe phase's first request: move preparation into setup"

const misuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.diff: ${problem}`, DIFF_USAGE)

/** The one exchange a phase is attributed to (`resolveCausalSlot`); a refusal fails closed before any bind. */
function attributedExchange(
  label: DiffArmLabel,
  recorded: readonly RecordedProveExchange[],
): RecordedProveExchange {
  const resolved = resolveCausalSlot(recorded)
  if (resolved.kind === 'resolved') return resolved.exchange
  throw misuse(causalSlotRefusalMessage(label, resolved.refusal))
}

/** Run one phase in its own arm context and an unforced recording scope; its pages close when it ends. */
async function runDiffPhase(
  phase: DiffPhase,
  fn: () => Promise<unknown>,
  onProbeHop: () => void,
): Promise<{ readonly value: unknown; readonly recorded: readonly RecordedProveExchange[] }> {
  const arm: DiffArm = { phase, pages: [], hops: 0, onProbeHop }
  try {
    return await diffArmStore.run(arm, () =>
      runExchangeScope({ seriesRead: false }, fn),
    )
  } finally {
    for (const page of arm.pages.splice(0)) if (!page.isClosed()) await page.close()
  }
}

/**
 * What `kovo.diff` returns: what `setup` returned (`undefined` without one) and each arm's attributed response
 * (`control: null` without a `control` arm).
 */
export interface DiffResult {
  readonly setup: unknown
  readonly control: unknown
  readonly probe: unknown
}

/** `kovo.diff(opts)`: see the module doc. */
export function kovoDiffApi(deps: KovoDiffDeps): (raw: unknown) => Promise<DiffResult> {
  return raw => {
    const opts = primitiveOptions(raw, 'diff', DIFF_KEYS, DIFF_USAGE)
    const optional = (k: (typeof DIFF_KEYS)[number]): ScriptCallback | null => {
      const fn = opts[k]
      if (fn === undefined) return null
      if (typeof fn !== 'function') throw misuse(`${k} must be a function`)
      return fn as ScriptCallback
    }
    const probe = optional('probe')
    if (probe === null) throw misuse('probe is required')
    const [setup, control, observe] = [optional('setup'), optional('control'), optional('observe')]
    countPrimitiveCall(deps, 'diff')
    let setupValue: unknown = undefined
    const call = (fn: ScriptCallback) => () => deps.callScript(fn, [setupValue])
    return deps.gate(async () => {
      let planted: readonly RecordedProveExchange[] = []
      if (setup !== null) {
        const ran = await runDiffPhase('setup', call(setup), () => {})
        setupValue = unboxRealmValue(ran.value)
        planted = ran.recorded.filter(e => e.usedHandles.some(deps.isOwnerCanary))
      }
      // Slots resolved before the probe are staged, then bound in ONE call on the probe's claimed first hop (before
      // its pre-probe host arms read them), else together with the probe slot once the probe arm resolves.
      let staged: Record<string, string> = {}
      const bindStaged = () => {
        if (Object.keys(staged).length > 0) deps.bind(staged)
        staged = {}
      }
      const runArm = async (label: DiffArmLabel, fn: ScriptCallback) => {
        const { recorded } = await runDiffPhase(label, call(fn), bindStaged)
        const ex = attributedExchange(label, recorded)
        if (label === 'probe' && ex.exchangeId !== recorded[0]!.exchangeId)
          throw misuse(PROBE_NOT_FIRST)
        staged[label] = ex.exchangeId
        return ex
      }
      const controlEx = control !== null ? await runArm('control', control) : null
      // The owner (the control's persona, else the planting persona itself) anchors settlement on its ONE
      // canary-planting setup write; several (or another persona's) stay unbound.
      const owner = controlEx?.actorPersona ?? planted[0]?.actorPersona
      const victimSetup =
        planted.length === 1 && planted[0]!.actorPersona === owner ? planted[0]!.exchangeId : null
      if (victimSetup !== null) staged['victimSetup'] = victimSetup
      const beforeEx = observe !== null ? await runArm('beforeRead', observe) : null
      const probeEx = await runArm('probe', probe)
      bindStaged()
      const afterEx = observe !== null ? await runArm('afterRead', observe) : null
      bindStaged()
      deps.record({
        victimSetup,
        control: controlEx?.exchangeId ?? null,
        beforeRead: beforeEx?.exchangeId ?? null,
        probe: probeEx.exchangeId,
        afterRead: afterEx?.exchangeId ?? null,
      })
      return Object.freeze({
        setup: setupValue,
        control: controlEx === null ? null : deps.view(controlEx),
        probe: deps.view(probeEx),
      })
    })
  }
}
