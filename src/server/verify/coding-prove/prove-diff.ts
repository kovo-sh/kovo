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
 * Attribution: an arm (and each `observe`) is attributed to ONE recorded exchange: its `kovo.http` / `user.fetch` hops
 * plus the committed hops of every live page the phase opened (a page's hops belong to the phase that opened it; the
 * round ledger commits them in that phase's async context), in host commit order (`seq`). Every refusal fails closed
 * as `sandbox_api_misuse` before settlement:
 *
 *   - Redirect chains collapse first: a replay-safe read Chromium followed from an earlier hop of the phase continues
 *     that hop (a Post-Redirect-Get form submit is ONE write; a 307 / 308 write continuation stays its own write).
 *   - The tag-free causal slot resolver (`prove-causal-slot-resolver.ts`) then picks the phase's single state-changing
 *     request (as its last request), else its single request, all sent by one jar; no request, two jars, two writes,
 *     a request after the write or two reads are refused.
 *   - Explicit return: the phase returns a page response (`return await page.waitForResponse(...)`, `page.goto()`);
 *     its request's round exchange (registered in a `WeakMap` when the response was handed to the script), collapsed
 *     to its redirect-chain head, must be a hop of this phase and every state-changing request of the phase must BE
 *     that exchange. It resolves only the resolver's read ambiguity (a noisy SPA), never a write, jar or order one.
 *
 * A page hop with no lossless ledger row (raw-bytes body, repeated query key, no broker answer) fails its phase closed
 * (an unrecorded write may have reached the wire). The attributed exchanges are bound through the round's `kovo.bind`
 * path (`control`, `probe`,
 * `beforeRead`, `afterRead`), the one authoritative slot assignment settlement reads; a preparation request inside an
 * arm never carries the arm's slot. Never a forged, replayed or re-sent exchange: the untouched kernel still judges.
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
import { assertNever } from '../../../shared/run-status.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  countPrimitiveCall,
  primitiveOptions,
  runExchangeScope,
  type ChoreographyDeps,
  type ScriptCallback,
} from './prove-bracket.ts'
import {
  causalSlotRefusalMessage,
  resolveCausalSlot,
  type CausalSlotRefusal,
} from './prove-causal-slot-resolver.ts'
import type { KovoPage } from './prove-playwright-page.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { hostRecordOfRealmCopy } from './prove-realm-copy-identity.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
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

/** Every `kovo.diff` phase: the unbound `setup` preparation, or an attributed slot. */
type DiffPhase = 'setup' | DiffArmLabel

/** One live page hop the round ledger committed for a page the phase opened. */
interface DiffPageHop {
  readonly recorded: RecordedProveExchange
  /** Round exchange id of the hop Chromium redirected this one from (`null`: none). */
  readonly redirectedFrom: string | null
}

/** The active `kovo.diff` phase of the calling async context: the browser pages it opened and their ledger hops. */
interface DiffArm {
  readonly phase: DiffPhase
  readonly pages: KovoPage[]
  readonly pageHops: DiffPageHop[]
  /** Page hops of the phase that reached the wire with no lossless ledger row. */
  unrecordedPageHops: number
}

const diffArmStore = new AsyncLocalStorage<DiffArm>()

/** A page opened inside a `kovo.diff` phase belongs to that phase and closes when it ends (returned unchanged). */
export function enrolDiffArmPage(page: KovoPage): KovoPage {
  diffArmStore.getStore()?.pages.push(page)
  return page
}

/** The `kovo.diff` phase of the calling async context (`null`: outside every `kovo.diff`). */
export function activeDiffPhase(): DiffPhase | null {
  return diffArmStore.getStore()?.phase ?? null
}

/** A page hop the round committed, in the async context of the phase that opened its page (no-op outside one). */
export function recordDiffArmPageHop(
  recorded: RecordedProveExchange,
  redirectedFrom: string | null,
): void {
  diffArmStore.getStore()?.pageHops.push({ recorded, redirectedFrom })
}

/** A page hop of the calling phase reached the wire with no lossless ledger row: the phase fails closed. */
export function noteDiffArmUnrecordedPageHop(): void {
  const arm = diffArmStore.getStore()
  if (arm !== undefined) arm.unrecordedPageHops += 1
}

/**
 * Tier 1: every page response handed to the script, mapped to the round exchange id of the request it answered
 * (`null`: a response with no round ledger row). Weak: dropped with the response object.
 */
const DIFF_PAGE_RESPONSES = new WeakMap<object, string | null>()

/** Register a script-facing page response and its request's round exchange id (`null`: no ledger row). */
export function bindDiffPageResponse(response: object, roundExchangeId: string | null): void {
  DIFF_PAGE_RESPONSES.set(response, roundExchangeId)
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

const misuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.diff: ${problem}`, DIFF_USAGE)

/** One finished phase: its (unboxed) return value and every exchange it recorded. */
interface DiffPhaseRun {
  readonly value: unknown
  /** The phase's `kovo.http` / `user.fetch` exchanges and its pages' committed hops, in host commit order (`seq`). */
  readonly recorded: readonly RecordedProveExchange[]
  /** Page hop exchange id -> the exchange id Chromium redirected it from. */
  readonly redirects: ReadonlyMap<string, string>
  readonly unrecordedPageHops: number
}

/** The one exchange a phase is attributed to (module doc); every refusal fails closed before any bind. */
function attributedExchange(label: DiffArmLabel, run: DiffPhaseRun): RecordedProveExchange {
  if (run.unrecordedPageHops > 0)
    throw misuse(
      `${label} sent ${run.unrecordedPageHops} page request(s) with no lossless ledger row (a raw-bytes body, a ` +
        'repeated query key, or no broker answer); send that request with user.fetch, or move it into setup',
    )
  const byId = new Map(run.recorded.map(e => [e.exchangeId, e]))
  // A replay-safe read Chromium followed from an earlier hop of this phase continues that hop (a 307 / 308 write
  // continuation stays its own state-changing request).
  const headOf = (e: RecordedProveExchange): RecordedProveExchange => {
    let cur = e
    for (;;) {
      const from = run.redirects.get(cur.exchangeId)
      const prev = from === undefined ? undefined : byId.get(from)
      if (prev === undefined || !isReplaySafeReadMethod(cur.method)) return cur
      cur = prev
    }
  }
  const units = run.recorded.filter(e => headOf(e) === e)
  const resolved = resolveCausalSlot(units)
  // The script returns the realm copy of the host response record; its host source is the registered key.
  const value = hostRecordOfRealmCopy(run.value) ?? run.value
  if (typeof value === 'object' && value !== null && DIFF_PAGE_RESPONSES.has(value)) {
    const id = DIFF_PAGE_RESPONSES.get(value) ?? null
    const hit = id === null ? undefined : byId.get(id)
    if (hit === undefined)
      throw misuse(
        `${label} returned a page response this phase has no ledger row for: return a response of a page the ` +
          'phase opened (a passive static resource is never an operation)',
      )
    const head = headOf(hit)
    const writes = units.filter(e => !isReplaySafeReadMethod(e.method))
    if (writes.some(w => w !== head))
      throw misuse(
        `${label} returned a page response but sent ${writes.length} state-changing request(s) another request ` +
          'among them: a phase is attributed to its one state-changing request: move preparation into setup',
      )
    if (resolved.kind === 'resolved' && resolved.exchange === head) return head
    // An explicit return disambiguates reads only: a jar, order or write refusal still fails closed.
    if (resolved.kind === 'refused' && resolved.refusal.kind === 'ambiguous_reads') return head
    if (resolved.kind === 'refused') throw misuse(causalSlotRefusalMessage(label, resolved.refusal))
    throw misuse(`${label} returned a page response that is not its attributed request`)
  }
  if (resolved.kind === 'resolved') return resolved.exchange
  throw misuse(
    `${causalSlotRefusalMessage(label, resolved.refusal)}${pageHintOf(resolved.refusal)}`,
  )
}

/** The browser half of a refusal's fix: where a page's requests belong, and how a noisy page names its request. */
function pageHintOf(refusal: CausalSlotRefusal): string {
  switch (refusal.kind) {
    case 'no_exchange':
      return " (a page's requests belong to the phase that opened it: call user.newPage() inside the phase)"
    case 'ambiguous_reads':
      return ', else the page response it returns (`return await page.waitForResponse(...)`)'
    case 'mixed_jar_lineage':
    case 'ambiguous_writes':
    case 'trailing_after_write':
      return ''
    default:
      return assertNever(refusal, 'CausalSlotRefusal')
  }
}

/** Run one phase in its own arm context and an unforced recording scope; its pages close when it ends. */
async function runDiffPhase(phase: DiffPhase, fn: () => Promise<unknown>): Promise<DiffPhaseRun> {
  const arm: DiffArm = { phase, pages: [], pageHops: [], unrecordedPageHops: 0 }
  let ran: Awaited<ReturnType<typeof runExchangeScope>>
  try {
    ran = await diffArmStore.run(arm, () => runExchangeScope({ role: null, seriesRead: false }, fn))
  } finally {
    for (const page of arm.pages.splice(0)) if (!page.isClosed()) await page.close()
  }
  // Read once the pages closed: a hop that landed while its page closed still counts against the phase.
  const redirects = new Map<string, string>()
  for (const h of arm.pageHops)
    if (h.redirectedFrom !== null) redirects.set(h.recorded.exchangeId, h.redirectedFrom)
  return {
    value: unboxRealmValue(ran.value),
    // One causal axis: the round's commit `seq` interleaves the phase's script hops and its page hops.
    recorded: [...ran.recorded, ...arm.pageHops.map(h => h.recorded)].toSorted(
      (a, b) => a.seq - b.seq,
    ),
    redirects,
    unrecordedPageHops: arm.unrecordedPageHops,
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
        const ran = await runDiffPhase('setup', call(setup))
        setupValue = ran.value
        planted = ran.recorded.filter(e => e.usedHandles.some(deps.isOwnerCanary))
      }
      const slots: Record<string, string> = {}
      const attributed = async (label: DiffArmLabel, fn: ScriptCallback) => {
        const ex = attributedExchange(label, await runDiffPhase(label, call(fn)))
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
