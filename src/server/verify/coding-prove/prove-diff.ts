/**
 * `kovo.diff({ setup?, observe?, control, probe })` (`layer: verify`): the SDK v2 differential primitive.
 *
 *   setup() > control(s) > observe(s) > probe(s) > observe(s)
 *
 * where `s` is what `setup` returned (`undefined` without one). Each phase runs in its own async context: an
 * {@link ExchangeScope} (`prove-bracket.ts`) records every `kovo.http` / `user.fetch` exchange it sends, and the arm
 * store below carries the active arm across nested `fetch()` / browser calls, so a `user.newPage()` opened inside
 * an arm is that arm's own blank browser context and is closed when the arm ends (no cookie / storage bleed between
 * `control` and `probe`).
 *
 * Send-time phase role: each attributed phase (`control`, `probe`, `beforeRead`, `afterRead`) runs in a role-forcing
 * scope, so every hop it sends reaches `prepareExchange` carrying that phase's role (`scopedExchangeRole`): the
 * pre-send host brokers (pre-probe causal arms, CONTROL_FIRST write arms) see the `probe` hop and the owner's
 * `beforeRead` exactly as a `{ role }` tag would show them, with no script-supplied role. `setup` stays unforced.
 *
 * Attribution: an arm (and each `observe`) is attributed to ONE recorded exchange, its single state-changing request,
 * else its single request; anything else (no request, two writes, two reads) fails closed as `sandbox_api_misuse`
 * before settlement. When a phase ends its other (preparation) exchanges drop the phase role, so a preparation request
 * inside an arm never carries the arm's slot; the attributed exchanges are then bound through the round's `kovo.bind`
 * path, the one authoritative slot assignment settlement reads. Never a forged, replayed or re-sent exchange: the
 * untouched kernel still judges.
 *
 * Owner canary setup: when exactly one `setup` exchange carries a `victimCanary` handle (`kovo.mint.canary({ kind:
 * 'owner' })`) and the control's own persona sent it, that exchange is bound as `victimSetup` (the owner's planting
 * write a tenancy settlement anchors on); any other setup stays unbound preparation. Every completed call is recorded
 * (`DiffCallRecord`) for the host's post-round auto-settlement reading (`prove-auto-settle.ts`).
 *
 * Cleanup is the one global `afterEach(fn)`: a script registers its restore inside `setup` right after the write it
 * undoes, so it runs after settlement on every round, also when a later phase throws (no per-diff cleanup option).
 * Returns `{ setup, control, probe }`: what `setup` returned (`undefined` without one) and the response view of each
 * arm's attributed exchange.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  countPrimitiveCall,
  primitiveOptions,
  runExchangeScope,
  type ChoreographyDeps,
  type ScriptCallback,
} from './prove-bracket.ts'
import type { KovoPage } from './prove-playwright-page.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { retagRecordedExchange } from './prove-wire-body.ts'
import { unboxRealmValue } from './vm-rejection-scope.ts'

const DIFF_USAGE =
  'const { control, probe } = await kovo.diff({ setup?: () => s, observe?: s => owner.fetch(readUrl), ' +
  'control: s => owner.fetch(url, init), probe: s => outsider.fetch(url, init) }); ' +
  "cleanup: afterEach(() => owner.fetch(url, { method: 'DELETE' })) inside setup"

const DIFF_KEYS = ['setup', 'observe', 'control', 'probe'] as const

/** An attributed `kovo.diff` phase: the `kovo.bind` slot its one exchange is bound to. */
type DiffArmLabel = 'control' | 'probe' | 'beforeRead' | 'afterRead'

/** One completed `kovo.diff` call: the recorded exchange id each bound slot holds (`null`: slot not bound). */
export interface DiffCallRecord {
  readonly victimSetup: string | null
  readonly control: string
  readonly beforeRead: string | null
  readonly probe: string
  readonly afterRead: string | null
}

/** The active `kovo.diff` phase of the calling async context: the browser pages it opened. */
interface DiffArm {
  readonly pages: KovoPage[]
}

const diffArmStore = new AsyncLocalStorage<DiffArm>()

/** A page opened inside a `kovo.diff` phase belongs to that phase and closes when it ends (returned unchanged). */
export function enrolDiffArmPage(page: KovoPage): KovoPage {
  diffArmStore.getStore()?.pages.push(page)
  return page
}

export interface KovoDiffDeps extends Pick<ChoreographyDeps, 'gate' | 'callScript' | 'onCounter'> {
  /** Bind recorded exchanges to settlement slots (the round's `kovo.bind`). */
  readonly bind: (slots: Readonly<Record<string, string>>) => void
  /** The round's live recorded exchanges (a phase's preparation exchanges drop its forced role in place). */
  readonly roundExchanges: () => RecordedProveExchange[]
  /** The script-visible response view of a recorded exchange of this round. */
  readonly view: (recorded: RecordedProveExchange) => unknown
  /** True iff `handle` is one of this round's owner (`victimCanary`) canary mints. */
  readonly isOwnerCanary: (handle: string) => boolean
  /** Receives every completed call (after its slots are bound). */
  readonly record: (call: DiffCallRecord) => void
}

const misuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.diff: ${problem}`, DIFF_USAGE)

/** The one exchange a phase is attributed to: its single state-changing request, else its single request. */
function attributedExchange(
  label: DiffArmLabel,
  recorded: readonly RecordedProveExchange[],
): RecordedProveExchange {
  const writes = recorded.filter(e => !isReplaySafeReadMethod(e.method))
  if (writes.length === 1) return writes[0]!
  if (writes.length === 0 && recorded.length === 1) return recorded[0]!
  throw misuse(
    recorded.length === 0
      ? `${label} must await at least one request`
      : `${label} sent ${recorded.length} requests (${writes.length} state-changing); a phase is attributed to ` +
          'its one state-changing request, else its one request: move preparation into setup',
  )
}

/** Drop `role` from a phase's non-attributed exchanges: a preparation request never keeps the arm's slot. */
function releasePreparation(
  exchanges: RecordedProveExchange[],
  role: DiffArmLabel,
  recorded: readonly RecordedProveExchange[],
  attributed: RecordedProveExchange,
): void {
  const prep = new Set(recorded.map(e => e.exchangeId).filter(id => id !== attributed.exchangeId))
  exchanges.forEach((e, i) => {
    if (prep.has(e.exchangeId) && e.roleTag === role) exchanges[i] = retagRecordedExchange(e)
  })
}

/**
 * Run one phase in its own arm context and recording scope (forcing `role` on every hop it sends; `null` for `setup`);
 * its pages close when it ends.
 */
async function runDiffPhase(
  role: DiffArmLabel | null,
  fn: () => Promise<unknown>,
): Promise<{ readonly value: unknown; readonly recorded: readonly RecordedProveExchange[] }> {
  const arm: DiffArm = { pages: [] }
  try {
    return await diffArmStore.run(arm, () => runExchangeScope({ role, seriesRead: false }, fn))
  } finally {
    for (const page of arm.pages.splice(0)) if (!page.isClosed()) await page.close()
  }
}

/** What `kovo.diff` returns: what `setup` returned (`undefined` without one) and each arm's attributed response. */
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
    const required = (k: 'control' | 'probe'): ScriptCallback => {
      const fn = optional(k)
      if (fn === null) throw misuse(`${k} is required`)
      return fn
    }
    const [control, probe] = [required('control'), required('probe')]
    const [setup, observe] = [optional('setup'), optional('observe')]
    countPrimitiveCall(deps, 'diff')
    let setupValue: unknown = undefined
    const call = (fn: ScriptCallback) => () => deps.callScript(fn, [setupValue])
    return deps.gate(async () => {
      let planted: readonly RecordedProveExchange[] = []
      if (setup !== null) {
        const ran = await runDiffPhase(null, call(setup))
        setupValue = unboxRealmValue(ran.value)
        planted = ran.recorded.filter(e => e.usedHandles.some(deps.isOwnerCanary))
      }
      const slots: Record<string, string> = {}
      const attributed = async (label: DiffArmLabel, fn: ScriptCallback) => {
        const { recorded } = await runDiffPhase(label, call(fn))
        const ex = attributedExchange(label, recorded)
        releasePreparation(deps.roundExchanges(), label, recorded, ex)
        slots[label] = ex.exchangeId
        return ex
      }
      const controlEx = await attributed('control', control)
      const beforeEx = observe !== null ? await attributed('beforeRead', observe) : null
      const probeEx = await attributed('probe', probe)
      const afterEx = observe !== null ? await attributed('afterRead', observe) : null
      // The owner's one canary-planting setup write anchors settlement; several (or another persona's) stay unbound.
      const owned = planted.length === 1 && planted[0]!.actorPersona === controlEx.actorPersona
      const victimSetup = owned ? planted[0]!.exchangeId : null
      if (victimSetup !== null) slots['victimSetup'] = victimSetup
      deps.bind(slots)
      deps.record({
        victimSetup,
        control: controlEx.exchangeId,
        beforeRead: beforeEx?.exchangeId ?? null,
        probe: probeEx.exchangeId,
        afterRead: afterEx?.exchangeId ?? null,
      })
      return Object.freeze({
        setup: setupValue,
        control: deps.view(controlEx),
        probe: deps.view(probeEx),
      })
    })
  }
}
