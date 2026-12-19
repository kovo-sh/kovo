/**
 * `kovo.diff({ setup?, observe?, control, probe, teardown? })` (`layer: verify`): the SDK v2 differential primitive.
 *
 *   setup() > control(s) > observe(s) > probe(s) > observe(s) ; teardown(s, result) registered as an `afterEach`
 *
 * where `s` is what `setup` returned (`undefined` without one). Each phase runs in its own async context: an
 * {@link ExchangeScope} (`prove-bracket.ts`) records every `kovo.http` / `user.fetch` exchange it sends, and the arm
 * store below carries the active arm across nested `fetch()` / browser calls, so a `user.newPage()` opened inside
 * an arm is that arm's own blank browser context and is closed when the arm ends (no cookie / storage bleed between
 * `control` and `probe`).
 *
 * Attribution: an arm (and each `observe`) is attributed to ONE recorded exchange by the tag-free causal slot resolver
 * (`prove-causal-slot-resolver.ts`): its single state-changing request (as its last request), else its single request,
 * all sent by one jar; anything else (no request, two jars, two writes, a request after the write, two reads) fails
 * closed as `sandbox_api_misuse` before settlement. The attributed exchanges are bound through the round's `kovo.bind` path (`control`, `probe`,
 * `beforeRead`, `afterRead`), the one authoritative slot assignment settlement reads; a preparation request inside an
 * arm never carries the arm's slot. Never a forged, replayed or re-sent exchange: the untouched kernel still judges.
 *
 * Owner canary setup: when exactly one `setup` exchange carries a `victimCanary` handle (`kovo.mint.canary({ kind:
 * 'owner' })`) and the control's own persona sent it, that exchange is bound as `victimSetup` (the owner's planting
 * write a tenancy settlement anchors on); any other setup stays unbound preparation. Every completed call is recorded
 * (`DiffCallRecord`) for the host's post-round auto-settlement reading (`prove-auto-settle.ts`).
 *
 * `teardown` is registered BEFORE `setup` runs, so it runs after settlement on every round, also when a phase throws;
 * its 2nd argument is the call's `{ control, probe }` result, `null` when the arms did not complete. Returns `{ control, probe }`: the response view of each arm's attributed exchange.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import {
  countPrimitiveCall,
  primitiveOptions,
  runExchangeScope,
  type ChoreographyDeps,
  type ScriptCallback,
} from './prove-bracket.ts'
import { causalSlotRefusalMessage, resolveCausalSlot } from './prove-causal-slot-resolver.ts'
import type { KovoPage } from './prove-playwright-page.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { unboxRealmValue } from './vm-rejection-scope.ts'

const DIFF_USAGE =
  'const { control, probe } = await kovo.diff({ setup?: () => s, observe?: s => owner.fetch(readUrl), ' +
  'control: s => owner.fetch(url, init), probe: s => outsider.fetch(url, init), ' +
  "teardown?: (s, result) => owner.fetch(url, { method: 'DELETE' }) })"

const DIFF_KEYS = ['setup', 'observe', 'control', 'probe', 'teardown'] as const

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
  /** Register a script callback as a LIFO `afterEach` cleanup; `args` is read when the cleanup runs. */
  readonly afterEach: (fn: ScriptCallback, args: () => readonly unknown[]) => void
  /** Bind recorded exchanges to settlement slots (the round's `kovo.bind`). */
  readonly bind: (slots: Readonly<Record<string, string>>) => void
  /** The script-visible response view of a recorded exchange of this round. */
  readonly view: (recorded: RecordedProveExchange) => unknown
  /** True iff `handle` is one of this round's owner (`victimCanary`) canary mints. */
  readonly isOwnerCanary: (handle: string) => boolean
  /** Receives every completed call (after its slots are bound). */
  readonly record: (call: DiffCallRecord) => void
}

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
  fn: () => Promise<unknown>,
): Promise<{ readonly value: unknown; readonly recorded: readonly RecordedProveExchange[] }> {
  const arm: DiffArm = { pages: [] }
  try {
    return await diffArmStore.run(arm, () =>
      runExchangeScope({ role: null, seriesRead: false }, fn),
    )
  } finally {
    for (const page of arm.pages.splice(0)) if (!page.isClosed()) await page.close()
  }
}

/** What `kovo.diff` returns: each arm's attributed response. */
export interface DiffResult {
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
    const [setup, observe, teardown] = [
      optional('setup'),
      optional('observe'),
      optional('teardown'),
    ]
    countPrimitiveCall(deps, 'diff')
    let setupValue: unknown = undefined
    let result: DiffResult | null = null
    // Registered before any phase runs: the cleanup runs after settlement even when a phase throws (result `null`).
    if (teardown !== null) deps.afterEach(teardown, () => [setupValue, result])
    const call = (fn: ScriptCallback) => () => deps.callScript(fn, [setupValue])
    return deps.gate(async () => {
      let planted: readonly RecordedProveExchange[] = []
      if (setup !== null) {
        const ran = await runDiffPhase(call(setup))
        setupValue = unboxRealmValue(ran.value)
        planted = ran.recorded.filter(e => e.usedHandles.some(deps.isOwnerCanary))
      }
      const slots: Record<string, string> = {}
      const attributed = async (label: DiffArmLabel, fn: ScriptCallback) => {
        const ex = attributedExchange(label, (await runDiffPhase(call(fn))).recorded)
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
      result = Object.freeze({ control: deps.view(controlEx), probe: deps.view(probeEx) })
      return result
    })
  }
}
