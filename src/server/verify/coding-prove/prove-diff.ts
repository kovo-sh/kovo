/**
 * `kovo.diff({ setup?, observe?, control?, probe })` (`layer: verify`): the SDK v2 differential primitive.
 *
 *   setup() > control(s)? > observe(s) > probe(s) > observe(s)
 *
 * where `s` is what `setup` returned (`undefined` without one). Each phase runs in its own async context: an
 * {@link ExchangeScope} (`prove-exchange-scope.ts`) records every `kovo.http` / `user.fetch` exchange it sends, and the arm
 * store below carries the active phase across nested `fetch()` / browser calls, so a `user.newPage()` opened inside
 * an arm is that arm's own blank browser context and is closed when the arm ends (no cookie / storage bleed between
 * `control` and `probe`). Its broker jar is a fork of the round's ({@link diffArmJarForkRole}): a `control` / `probe`
 * page starts from the round jar's cookies and anti-forgery tokens, and its `Set-Cookie` rotations never reach a sibling
 * phase or the round itself.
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
 *   - Explicit return: the phase returns a page response (`return await page.waitForResponse(...)`, `page.goto()`)
 *     or a `user.fetch()` response; its request's round exchange (registered in a `WeakMap` when the response was
 *     handed to the script), collapsed
 *     to its redirect-chain head, must be a hop of this phase and every state-changing request of the phase must BE
 *     that exchange. It resolves only the resolver's read ambiguity (a noisy SPA), never a write, jar or order one.
 *
 * A page hop with no lossless ledger row (raw-bytes body, repeated query key, no broker answer) fails its phase closed
 * (an unrecorded write may have reached the wire).
 *
 * Probe hop: the host arms its pre-probe negative controls on the `probe` phase's FIRST claimable hop
 * ({@link claimDiffProbeHop}): its first `kovo.http` / `user.fetch` hop, or its first state-changing page hop (the
 * WireTap's pre-send hook; a page's navigation reads are never the armed hop). The probe's attributed request must be
 * that first claimable hop, so preparation inside `probe` fails closed (it belongs in `setup`).
 *
 * Binding: each attributed exchange is bound through the round's `kovo.bind` path (`victimSetup`, `control`,
 * `beforeRead`, `probe`, `afterRead`, the one authoritative slot assignment settlement reads). The slots resolved
 * before the probe are staged and bound on the probe phase's claimed hop, so its pre-probe host arms
 * (`prove-pre-probe-arms.ts`, `prove-control-first-arms.ts`) read the owner's bound `victimSetup` / `beforeRead` before
 * the probe reaches the wire; a probe arm that never claims a hop binds them with its own slot once it resolves. A
 * refused arm's own slot never binds, and an arm refused before the probe's claimed hop binds nothing. A preparation
 * request inside an arm never carries the arm's slot. Never a forged, replayed or re-sent exchange: the untouched
 * kernel still judges.
 *
 * Hook 1: once the `control` phase resolved its attributed exchange, the host's {@link KovoDiffDeps.afterControl} legs
 * run before the first `observe` (a `step_up_bypass` round's anonymous control, `prove-protocol-state-diff-synthesis.ts`).
 *
 * Hook 1b: once the probe is attributed and bound, {@link KovoDiffDeps.afterProbe} sends a tenancy read's anonymous
 * control BEFORE the post-probe `observe`, so a `POST` readback never lies between the probe and its control. A proof
 * the kernel rejected over a non-read pre-probe `observe` is replayed without that one phase (`prove-read-observe.ts`).
 *
 * `control` is optional: without one, the round's negative controls are the host-synthesized ones alone (anonymous /
 * third-tenant controls armed before the probe, the post-probe anonymous control) and the call returns
 * `control: null`; its `DiffCallRecord.control` is `null`, which auto-settlement never promotes.
 *
 * Cross-site pages: a `kovo.crossSite` page opened inside a phase belongs to it like a `user.newPage()` page (closed
 * when the phase ends); once closed, its target-origin CDP exchanges are committed to the round ledger
 * (`DiffCrossSitePort.enrol`, `prove-cross-site-enrol.ts`) under their own browser-context actor and the `crossSiteCdp`
 * tag: never a phase's attributed exchange, never a bound slot. Each cross-site arm's `observe` bracket must hold nothing
 * but those tagged hops and its readbacks (`prove-cross-site-window.ts`): a script request sent from a cross-site arm
 * (or any other round exchange overlapping its window) fails its record closed.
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
import { assertNever } from '../../../shared/run-status.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  countPrimitiveCall,
  primitiveOptions,
  runExchangeScope,
  type ChoreographyDeps,
  type ScriptCallback,
} from './prove-exchange-scope.ts'
import { consumedDeleteTargetReason } from './prove-diff-consumed-target.ts'
import {
  causalSlotRefusalMessage,
  resolveCausalSlot,
  type CausalSlotRefusal,
} from './prove-causal-slot-resolver.ts'
import type { CrossSitePageRecord } from './prove-cross-site-round-records.ts'
import type { KovoPage } from './prove-playwright-page-wrap.ts'
import { prgCookieSwitchTarget } from './prove-prg-cookie-switch.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { hostRecordOfRealmCopy } from './prove-realm-copy-identity.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { unboxRealmValue } from './vm-rejection-scope.ts'

const DIFF_USAGE =
  'const { control, probe } = await kovo.diff({ setup?: () => s, observe?: s => owner.fetch(readUrl), ' +
  'control?: s => owner.fetch(url, init), probe: s => outsider.fetch(url, init) }); ' +
  "cleanup: afterEach(() => owner.fetch(url, { method: 'DELETE' })) inside setup"

const DIFF_KEYS = ['setup', 'observe', 'control', 'probe'] as const

/**
 * `kovo.prove` arm names a script passes to `kovo.diff` by mistake. They stay unknown keys (no alias): the refusal
 * names the primitive that owns them so the caller switches in one turn.
 */
const PROVE_ONLY_ARM_KEYS: readonly string[] = ['before', 'after']
const PROVE_ARMS_HINT =
  'owner `before`/`after` reads are kovo.prove arms: kovo.prove({ before, after, ... }) ' +
  '(kovo.diff takes one `observe` read for both)'

/** Refuse `before`/`after` on `kovo.diff` with a pointer to `kovo.prove`, before the generic unknown-key refusal. */
function rejectProveOnlyArms(raw: unknown): void {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return
  const key = Object.keys(raw).find(k => PROVE_ONLY_ARM_KEYS.includes(k))
  if (key === undefined) return
  const allowed = [...DIFF_KEYS].sort().join(', ')
  throw new ProveSandboxApiMisuseError(
    `kovo.diff: unknown option "${key}" (allowed: ${allowed}); ${PROVE_ARMS_HINT}`,
    DIFF_USAGE,
  )
}

/** An attributed `kovo.diff` phase: the `kovo.bind` slot its one exchange is bound to. */
type DiffArmLabel = 'control' | 'probe' | 'beforeRead' | 'afterRead'

/** Every slot a `kovo.diff` call binds: exactly the keys of its {@link DiffCallRecord} (a tsc error otherwise). */
const DIFF_BOUND_SLOT_KEYS: { readonly [K in keyof DiffCallRecord]: true } = {
  victimSetup: true,
  control: true,
  beforeRead: true,
  probe: true,
  afterRead: true,
}

/**
 * A slot a `kovo.diff` call binds (its attributed phases plus the owner's canary-planting `victimSetup`): an oracle
 * whose own roles are other names reads these as the call's causal anchors, never as its own role tags.
 */
export const isDiffBoundSlot = (tag: string): tag is keyof DiffCallRecord =>
  Object.hasOwn(DIFF_BOUND_SLOT_KEYS, tag)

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

/** One live page hop the round ledger committed for a page the phase opened. */
interface DiffPageHop {
  readonly recorded: RecordedProveExchange
  /** Round exchange id of the hop Chromium redirected this one from (`null`: none). */
  readonly redirectedFrom: string | null
}

/** The active `kovo.diff` phase of the calling async context: its pages, claimable hop count and page ledger hops. */
interface DiffArm {
  readonly phase: DiffPhase
  readonly pages: KovoPage[]
  readonly crossSitePages: CrossSitePageRecord[]
  /** Claimable hops prepared in this phase (script, host-armed and state-changing page hops alike). */
  hops: number
  /** Runs once, on a `probe` phase's claimed first hop: binds the slots staged before the probe. */
  readonly onProbeHop: () => void
  /** Host step run right before each cross-site page click of this phase dispatches (`null`: none). */
  readonly beforeCrossSiteClick: (() => Promise<void>) | null
  readonly pageHops: DiffPageHop[]
  /** Page hops of the phase that reached the wire with no lossless ledger row. */
  unrecordedPageHops: number
}

const diffArmStore = new AsyncLocalStorage<DiffArm>()

/**
 * True exactly once per `kovo.diff` `probe` phase: for the FIRST claimable hop prepared in it (a dispatcher hop,
 * `prove-host-dispatch.ts`, or a state-changing page hop at the WireTap's pre-send hook,
 * `prove-playwright-round-recorder.ts`), the probe hop the host arms its pre-probe negative controls on. Every later
 * hop of the phase (the host's own arm sends included) and every hop outside a probe phase reads `false`.
 */
export function claimDiffProbeHop(): boolean {
  const arm = diffArmStore.getStore()
  if (arm === undefined) return false
  arm.hops += 1
  if (arm.phase !== 'probe' || arm.hops !== 1) return false
  arm.onProbeHop()
  return true
}

/** The `kovo.diff` phases whose pages ride a fork of the round jar (the broker's `sessionGroupRole`). */
export type DiffJarForkRole = 'control' | 'probe'

/**
 * The jar fork of a page opened in the calling async context: a `kovo.diff` `control` / `probe` phase's pages ride their
 * own fork of the round jar (`null`: any other phase, or outside every `kovo.diff`: the round jar itself).
 */
export function diffArmJarForkRole(): DiffJarForkRole | null {
  const phase = diffArmStore.getStore()?.phase
  return phase === 'control' || phase === 'probe' ? phase : null
}

/** Whether the calling async context runs a differential's `probe` phase (`prove-race-probe.ts` diverts a race there). */
export const inDiffProbePhase = (): boolean => diffArmStore.getStore()?.phase === 'probe'

/** A page opened inside a `kovo.diff` phase belongs to that phase and closes when it ends (returned unchanged). */
export function enrolDiffArmPage(page: KovoPage): KovoPage {
  diffArmStore.getStore()?.pages.push(page)
  return page
}

/** A cross-site page opened inside a `kovo.diff` phase belongs to that phase and drains/closes when it ends. */
export function enrolDiffArmCrossSitePage(page: KovoPage, record: CrossSitePageRecord): KovoPage {
  const arm = diffArmStore.getStore()
  if (arm !== undefined) {
    arm.pages.push(page)
    arm.crossSitePages.push(record)
    record.session.setBeforeClickHook(arm.beforeCrossSiteClick)
  }
  return page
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
 * Tier 1: every page response and `user.fetch()` response handed to the script, mapped to the round exchange id of the
 * request it answered (`null`: a response with no round ledger row). Weak: dropped with the response object.
 */
const DIFF_RETURNED_RESPONSES = new WeakMap<object, string | null>()

/**
 * Register a script-facing response and its request's round exchange id (`null`: no ledger row): a live page response
 * (`prove-playwright-page.ts`), or the host response view a `user.fetch()` / `kovo.http` resolves with (the round
 * sandbox's `frame`).
 */
export function bindDiffPageResponse(response: object, roundExchangeId: string | null): void {
  DIFF_RETURNED_RESPONSES.set(response, roundExchangeId)
}

export interface CrossSiteDiffInput {
  readonly twinBefore: RecordedProveExchange | null
  readonly twinPages: readonly CrossSitePageRecord[]
  readonly twinAfter: RecordedProveExchange | null
  readonly victimBefore: RecordedProveExchange | null
  /** The `observe()` readback taken after the pre-click drain, right before the probe's first cross-site click. */
  readonly preClickStabilityReadback: RecordedProveExchange | null
  readonly ownerPages: readonly CrossSitePageRecord[]
  readonly victimAfter: RecordedProveExchange | null
}

export interface CrossSiteDiffViews {
  readonly control: unknown
  readonly probe: unknown
}

export type DiffCrossSitePort =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'bound'
      readonly hasOrigin: () => boolean
      readonly record: (input: CrossSiteDiffInput) => CrossSiteDiffViews
      /** Commit the target-origin CDP exchanges of a finished phase's (closed) cross-site pages to the round ledger. */
      readonly enrol: (pages: readonly CrossSitePageRecord[]) => Promise<void>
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
  /**
   * Hook 1, awaited once the `control` phase resolved its attributed exchange and before the call's first `observe`:
   * the round's host legs that must precede `beforeRead` (`protocolStateDiffAfterControl`; a no-op elsewhere).
   */
  readonly afterControl: (control: RecordedProveExchange) => Promise<void>
  /** Whether this round runs its owner readback before the probe (`prove-read-observe.ts`: an ablated proof does not). */
  readonly observesBeforeProbe: () => boolean
  /**
   * Hook 1b, awaited between the attributed probe and a post-probe `observe`: the host control that must follow the probe
   * with no owner request in between (`armPostProbeReadControl`; a no-op elsewhere).
   */
  readonly afterProbe: (probe: RecordedProveExchange) => Promise<void>
  /** Cross-site diff arm bridge (`NO_CROSS_SITE_DIFF` in unit harnesses with no cross-site origin). */
  readonly crossSite: DiffCrossSitePort
}

const PROBE_NOT_FIRST =
  'probe sent a preparation request before its attributed request; the host arms its pre-probe negative ' +
  "controls on the probe phase's first request: move preparation into setup"

const misuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.diff: ${problem}`, DIFF_USAGE)

/** One finished phase: its (unboxed) return value and every exchange it recorded. */
interface DiffPhaseRun {
  readonly value: unknown
  /** The phase's `kovo.http` / `user.fetch` exchanges and its pages' committed hops, in host commit order (`seq`). */
  readonly recorded: readonly RecordedProveExchange[]
  /** Page hop exchange id -> the exchange id Chromium redirected it from. */
  readonly redirects: ReadonlyMap<string, string>
  /** Exchange ids of the phase's page hops (the rest are `kovo.http` / `user.fetch` hops). */
  readonly pageHopIds: ReadonlySet<string>
  readonly unrecordedPageHops: number
  /** Cross-site Mode 2 pages opened inside this phase (already drained and closed). */
  readonly crossSitePages: readonly CrossSitePageRecord[]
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
  if (typeof value === 'object' && value !== null && DIFF_RETURNED_RESPONSES.has(value)) {
    const id = DIFF_RETURNED_RESPONSES.get(value) ?? null
    const hit = id === null ? undefined : byId.get(id)
    if (hit === undefined)
      throw misuse(
        `${label} returned a response this phase has no ledger row for: return a response of a request the ` +
          'phase sent (a passive static resource is never an operation)',
      )
    const head = headOf(hit)
    const writes = units.filter(e => !isReplaySafeReadMethod(e.method))
    const prgSwitch = writes.find(w => w !== head && prgCookieSwitchTarget(w) !== null)
    if (prgSwitch !== undefined)
      throw misuse(
        `${label} sent ${prgSwitch.method} ${prgSwitch.path} (a ${prgSwitch.status} redirect with Set-Cookie and an ` +
          "empty body: a session context switch on the actor's own jar) before the response it returned: switch in " +
          'setup, probe the read: kovo.prove({ setup: () => user.fetch(switchUrl, init), probe: () => user.fetch(readUrl) })',
      )
    if (writes.some(w => w !== head))
      throw misuse(
        `${label} returned a response but sent ${writes.length} state-changing request(s) another request ` +
          'among them: a phase is attributed to its one state-changing request: move preparation into setup ' +
          'and return the created id read from its create response ((await res.json()).id or its Location ' +
          'header), which every later phase receives as its argument, rather than fetching the full list',
      )
    if (resolved.kind === 'resolved' && resolved.exchange === head) return head
    // An explicit return disambiguates reads only: a jar, order or write refusal still fails closed.
    if (resolved.kind === 'refused' && resolved.refusal.kind === 'ambiguous_reads') return head
    if (resolved.kind === 'refused') throw misuse(causalSlotRefusalMessage(label, resolved.refusal))
    throw misuse(`${label} returned a response that is not its attributed request`)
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
      return (
        ', else the response it returns (`return await page.waitForResponse(...)` or ' +
        '`return await user.fetch(...)`)'
      )
    case 'mixed_jar_lineage':
    case 'ambiguous_writes':
    case 'trailing_after_write':
      return ''
    default:
      return assertNever(refusal, 'CausalSlotRefusal')
  }
}

/** Run one phase in its own arm context and an unforced recording scope; its pages close when it ends. */
async function runDiffPhase(
  phase: DiffPhase,
  fn: () => Promise<unknown>,
  onProbeHop: () => void,
  beforeCrossSiteClick: (() => Promise<void>) | null,
): Promise<DiffPhaseRun> {
  const arm: DiffArm = {
    phase,
    pages: [],
    crossSitePages: [],
    hops: 0,
    onProbeHop,
    beforeCrossSiteClick,
    pageHops: [],
    unrecordedPageHops: 0,
  }
  let ran: Awaited<ReturnType<typeof runExchangeScope>>
  try {
    ran = await diffArmStore.run(arm, () => runExchangeScope({ seriesRead: false }, fn))
  } finally {
    for (const cs of arm.crossSitePages) cs.session.setBeforeClickHook(null)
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
    pageHopIds: new Set(arm.pageHops.map(h => h.recorded.exchangeId)),
    unrecordedPageHops: arm.unrecordedPageHops,
    crossSitePages: arm.crossSitePages,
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
    rejectProveOnlyArms(raw)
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
    return runDiffArms(deps, { setup, control, before: observe, after: observe, probe })
  }
}

/**
 * The script callbacks of one host-ordered differential: `setup > control? > before? > probe > after?`. `kovo.diff`
 * passes its one `observe` as both readbacks; `kovo.prove` passes its `before` / `after` thunks.
 */
export interface DiffArmCallbacks {
  readonly setup: ScriptCallback | null
  readonly control: ScriptCallback | null
  /** The owner readback run right before the probe (bound `beforeRead`; `null`: none). */
  readonly before: ScriptCallback | null
  /** The owner readback run right after the probe (bound `afterRead`; `null`: none). */
  readonly after: ScriptCallback | null
  readonly probe: ScriptCallback
}

/** Every phase's closed cross-site pages enrol their target-origin CDP exchanges before the next phase runs. */
async function runEnrolledPhase(
  deps: KovoDiffDeps,
  ...args: Parameters<typeof runDiffPhase>
): Promise<DiffPhaseRun> {
  const run = await runDiffPhase(...args)
  if (run.crossSitePages.length > 0 && deps.crossSite.kind === 'bound')
    await deps.crossSite.enrol(run.crossSitePages)
  return run
}

/**
 * One gated readback phase run after an already recorded probe (`kovo.prove`'s `after` thunk): attributed to its ONE
 * exchange exactly like a `kovo.diff` `observe`, never bound here (the caller binds it with the probe's slots).
 */
export function runDiffReadback(
  deps: KovoDiffDeps,
  label: 'afterRead',
  fn: ScriptCallback,
): Promise<RecordedProveExchange> {
  return deps.gate(async () =>
    attributedExchange(
      label,
      await runEnrolledPhase(
        deps,
        label,
        () => deps.callScript(fn, [undefined]),
        () => {},
        null,
      ),
    ),
  )
}

/** Run one differential's phases in host order (module doc), binding each attributed exchange. */
export function runDiffArms(deps: KovoDiffDeps, arms: DiffArmCallbacks): Promise<DiffResult> {
  const { setup, control, after, probe } = arms
  const before = arms.before !== null && deps.observesBeforeProbe() ? arms.before : null
  let setupValue: unknown = undefined
  const call = (fn: ScriptCallback) => () => deps.callScript(fn, [setupValue])
  const runPhase = (...args: Parameters<typeof runDiffPhase>): Promise<DiffPhaseRun> =>
    runEnrolledPhase(deps, ...args)
  return deps.gate(async () => {
    let planted: readonly RecordedProveExchange[] = []
    if (setup !== null) {
      const ran = await runPhase('setup', call(setup), () => {}, null)
      setupValue = ran.value
      planted = ran.recorded.filter(e => e.usedHandles.some(deps.isOwnerCanary))
    }
    // Slots resolved before the probe are staged, then bound in ONE call on the probe's claimed first hop (before
    // its pre-probe host arms read them), else together with the probe slot once the probe arm resolves.
    let staged: Record<string, string> = {}
    const bindStaged = () => {
      if (Object.keys(staged).length > 0) deps.bind(staged)
      staged = {}
    }
    const runObserve = async (label: 'beforeRead' | 'afterRead') =>
      attributedExchange(
        label,
        await runPhase(label, call(label === 'beforeRead' ? before! : after!), () => {}, null),
      )
    const crossSiteActive =
      deps.crossSite.kind === 'bound' && deps.crossSite.hasOrigin() ? deps.crossSite : null
    const twinBefore =
      before !== null && control !== null && crossSiteActive !== null
        ? await runObserve('beforeRead')
        : null
    let controlEx: RecordedProveExchange | null = null
    let controlCrossSitePages: readonly CrossSitePageRecord[] = []
    let twinAfter: RecordedProveExchange | null = null
    if (control !== null) {
      const controlRun = await runPhase('control', call(control), bindStaged, null)
      if (controlRun.crossSitePages.length > 0) {
        controlCrossSitePages = controlRun.crossSitePages
        if (after !== null) twinAfter = await runObserve('afterRead')
      } else {
        controlEx = attributedExchange('control', controlRun)
        staged['control'] = controlEx.exchangeId
        await deps.afterControl(controlEx)
      }
    }
    // The owner (the control's persona, else the planting persona itself) anchors settlement on its ONE
    // canary-planting setup write; several (or another persona's) stay unbound.
    const owner = controlEx?.actorPersona ?? planted[0]?.actorPersona
    const victimSetup =
      planted.length === 1 && planted[0]!.actorPersona === owner ? planted[0]!.exchangeId : null
    if (victimSetup !== null) staged['victimSetup'] = victimSetup
    const beforeEx = before !== null ? await runObserve('beforeRead') : null
    if (beforeEx !== null && controlCrossSitePages.length === 0)
      staged['beforeRead'] = beforeEx.exchangeId
    // The probe's FIRST cross-site click reads the owner state once more right before it dispatches (the
    // framed-click stability readback); later clicks reuse it.
    let preClickStabilityReadback: RecordedProveExchange | null = null
    const beforeCrossSiteClick =
      before !== null && crossSiteActive !== null
        ? async () => {
            preClickStabilityReadback ??= await runObserve('beforeRead')
          }
        : null
    const probeRun = await runPhase('probe', call(probe), bindStaged, beforeCrossSiteClick)
    if (probeRun.crossSitePages.length > 0) {
      if (deps.crossSite.kind !== 'bound') throw misuse('cross-site diff binding is unavailable')
      if (control !== null && controlCrossSitePages.length === 0)
        throw misuse('probe used kovo.crossSite() but control did not')
      const afterEx = after !== null ? await runObserve('afterRead') : null
      const views = deps.crossSite.record({
        twinBefore,
        twinPages: controlCrossSitePages,
        twinAfter,
        victimBefore: beforeEx,
        preClickStabilityReadback,
        ownerPages: probeRun.crossSitePages,
        victimAfter: afterEx,
      })
      return Object.freeze({
        setup: setupValue,
        control: control === null ? null : views.control,
        probe: views.probe,
      })
    }
    if (controlCrossSitePages.length > 0)
      throw misuse('control used kovo.crossSite() but probe did not')
    const probeEx = attributedExchange('probe', probeRun)
    const consumed = consumedDeleteTargetReason(controlEx, probeEx) // a control DELETE that ate the probe target
    if (consumed !== null) throw misuse(consumed)
    // The armed hop is the phase's first claimable one: a script hop, or a state-changing page hop.
    const claimable = probeRun.recorded.find(
      e => !probeRun.pageHopIds.has(e.exchangeId) || !isReplaySafeReadMethod(e.method),
    )
    if (claimable !== undefined && claimable !== probeEx) throw misuse(PROBE_NOT_FIRST)
    staged['probe'] = probeEx.exchangeId
    bindStaged()
    if (after !== null) await deps.afterProbe(probeEx)
    const afterEx = after !== null ? await runObserve('afterRead') : null
    if (afterEx !== null) staged['afterRead'] = afterEx.exchangeId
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
