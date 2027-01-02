/**
 * The differential engine under `kovo.control` / `kovo.probe` (`layer: verify`, host-internal): what one phase IS, which
 * exchange it is attributed to and which slot that exchange fills. `prove-phase-runner.ts` owns the order.
 *
 *   setup(s) > control(s)? > before(s)? > probe(s) > after(s)?
 *
 * where `s` is what the setup returned. Each phase runs in its own async context: an {@link ExchangeScope}
 * (`prove-exchange-scope.ts`) records every `user.fetch` / `kovo.ws` exchange it sends, and the arm store below carries the
 * active phase across nested `fetch()` / page calls, so a `user.newPage()` opened inside an arm is that arm's own blank
 * browser context and is closed when the arm ends (no cookie / storage bleed between `control` and `probe`). Its broker
 * jar is a fork of the round's ({@link diffArmJarForkRole}): a `control` / `probe` page starts from the round jar's
 * cookies and anti-forgery tokens, and its `Set-Cookie` rotations never reach a sibling phase or the round itself.
 *
 * Attribution: an arm (and each readback) is attributed to ONE recorded exchange: its `user.fetch` hops plus the
 * committed hops of every live page the phase opened (a page's hops belong to the phase that opened it; the round ledger
 * commits them in that phase's async context), in host commit order (`seq`). Every refusal fails closed as
 * `sandbox_api_misuse` before settlement:
 *
 *   - Redirect chains collapse first: a read Chromium followed from an earlier hop of the phase continues
 *     that hop (a Post-Redirect-Get form submit is ONE write; a 307 / 308 write continuation stays its own write).
 *   - The tag-free causal slot resolver (`prove-causal-slot-resolver.ts`) then picks the phase's single state-changing
 *     request, else its single request, all sent by one jar; no request, two jars, two writes or two reads are refused.
 *     Of a probe's several writes, the only one that carried a host-minted sink handle is its request.
 *     A round that reads a minted `fsSentinel` may upload, then trigger: the trigger is its request.
 *     Reads after the write stay in the round ledger, in host order, and fill no slot.
 *   - Explicit return: the phase returns a page response (`return await page.waitForResponse(...)`, `page.goto()`)
 *     or a `user.fetch()` response; its request's round exchange (registered in a `WeakMap` when the response was
 *     handed to the script), collapsed
 *     to its redirect-chain head, must be a hop of this phase, and it must be the write the resolver picked or every
 *     state-changing request of the phase must BE that exchange. It resolves the resolver's read ambiguity (a noisy SPA), never a write or jar one.
 *
 * Page hops with no ledger row ({@link UnrecordedPageHop}) still take part in attribution: one the host withheld, or an
 * unanswered write (it may have reached the wire, so it is a candidate for the phase's slot), fails the phase closed. An
 * unanswered read counts like a recorded one (it can make a phase ambiguous) but never takes the place of the exchange
 * the phase is about: beside a write or an explicitly returned response it is background, counted by cause.
 *
 * Probe hop: the host arms its pre-probe negative controls on the `probe` phase's FIRST claimable hop
 * ({@link claimDiffProbeHop}): its first `user.fetch` hop, or its first state-changing page hop (the WireTap's pre-send
 * hook; a page's navigation reads are never the armed hop), and again on its first state-changing hop when only reads went
 * before it. The probe's attributed request must be the first claimable hop, or a write that carries the anti-forgery
 * token those reads fetched (`carriesFetchedToken`); any other preparation inside `probe` fails closed (it belongs in
 * `setup`).
 *
 * Binding: each attributed exchange fills its settlement slot (`victimSetup`, `control`, `beforeRead`, `probe`,
 * `afterRead`) through {@link KovoDiffDeps.bind}, the one authoritative slot assignment settlement reads. The slots
 * resolved before the probe are staged and bound on the probe phase's claimed hop, so its pre-probe host arms
 * (`choreography/pre-probe-spine.ts`) read the owner's bound `victimSetup` / `beforeRead` before
 * the probe reaches the wire; a probe arm that never claims a hop binds them with its own slot once it resolves. A
 * refused arm's own slot never binds, and an arm refused before the probe's claimed hop binds nothing. A preparation
 * request inside an arm never carries the arm's slot. Never a forged, replayed or re-sent exchange: the untouched
 * kernel still judges.
 *
 * Hook 1: once the control resolved its attributed exchange, the host's {@link KovoDiffDeps.afterControl} legs
 * run before the first readback (a `step_up_bypass` round's anonymous control, `prove-protocol-state-diff-synthesis.ts`).
 *
 * Hook 1b: once the probe is attributed and bound, {@link KovoDiffDeps.afterProbe} sends a tenancy read's anonymous
 * control BEFORE the post-probe readback, so a `POST` readback never lies between the probe and its control. A proof
 * the kernel rejected over a non-read pre-probe readback is replayed without that one phase (`prove-read-observe.ts`).
 *
 * The control is optional: without one, the round's negative controls are the host-synthesized ones alone (anonymous /
 * third-tenant controls armed before the probe, the post-probe anonymous control) and `DiffCallRecord.control` is `null`,
 * which auto-settlement never promotes. A `kovo.control` block ran before the probe's own call: {@link runControlAlone}
 * hands its outcome over as a {@link RanControl}.
 *
 * Cross-site pages: a `kovo.crossSite` page opened inside a phase belongs to it like a `user.newPage()` page (closed
 * when the phase ends); once closed, its target-origin CDP exchanges are committed to the round ledger
 * (`DiffCrossSitePort.enrol`, `prove-cross-site-enrol.ts`) under their own browser-context actor and the `crossSiteCdp`
 * tag: never a phase's attributed exchange, never a bound slot. Each cross-site arm's readback bracket must hold nothing
 * but those tagged hops and its readbacks (`prove-cross-site-window.ts`): a script request sent from a cross-site arm
 * (or any other round exchange overlapping its window) fails its record closed. Both arms open cross-site pages, or
 * neither does.
 *
 * Owner canary setup: when exactly one `setup` exchange carries a `victimCanary` handle
 * (`kovo.mint('victimCanary')`) and the owner sent it (the control's own persona; without a control, the planting persona itself),
 * that exchange is bound as `victimSetup` (the owner's planting write a tenancy settlement anchors on); any other
 * setup stays unbound preparation. Every completed differential is recorded (`DiffCallRecord`) for the host's post-round
 * auto-settlement reading (`prove-auto-settle.ts`).
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import { assertNever } from '../../../shared/run-status.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  runExchangeScope,
  type ChoreographyDeps,
  type ScriptCallback,
} from './prove-exchange-scope.ts'
import {
  causalSlotRefusalMessage,
  CROSS_USER_STORED_BROWSER,
  ONE_WRITE_PER_PHASE,
  resolveCausalSlot,
  type CausalSlotExchange,
  type CausalSlotRefusal,
  type CausalSlotResolution,
} from './prove-causal-slot-resolver.ts'
import type { requestSurfaceOf } from '../../boundary/browser/wire-tap-resource-types.ts'
import type { CrossSitePageRecord } from './prove-cross-site-round-records.ts'
import type { ProveSlotMap } from './prove-explicit-binding-keys.ts'
import {
  differentialOf,
  ownerPlantOf,
  type DiffCallRecord,
  type RoundPhaseLedger,
} from './prove-phase-ledger.ts'
import {
  beforeReadbackOf,
  hasAfterReadback,
  NO_CONTROL,
  refOf,
  runControlPhase,
  runProbePhase,
  runSetupPhase,
  withoutBeforeReadback,
  type AttributedPhase,
  type ControlOutcome,
  type PhaseLabel,
  type PhaseReadbacks,
  type PhaseRun,
  type PhaseSpine,
} from './prove-phase-runner.ts'
import type { KovoPage } from './prove-playwright-page.ts'
import { stagedReadArmOf, type StagedReadPort } from './prove-file-boundary-staged.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { hostRecordOfRealmCopy } from './prove-realm-copy-identity.ts'
import { isReadOperationRequest } from './prove-request-targets.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { unboxRealmValue } from './vm-rejection-scope.ts'

export type { DiffCallRecord }

const PHASE_USAGE =
  'const s = await kovo.setup(() => owner.fetch(url, init)); await kovo.control(() => owner.fetch(url, init)); ' +
  'await kovo.probe(() => outsider.fetch(url, init), { observe?: () => owner.fetch(readUrl) }); ' +
  "cleanup: afterEach(() => owner.fetch(url, { method: 'DELETE' })) inside kovo.setup"

/** Every slot a differential binds: exactly the keys of its {@link DiffCallRecord} (a tsc error otherwise). */
const DIFF_BOUND_SLOT_KEYS: { readonly [K in keyof DiffCallRecord]: true } = {
  victimSetup: true,
  control: true,
  beforeRead: true,
  probe: true,
  afterRead: true,
}

/**
 * A slot a differential binds (its attributed phases plus the owner's canary-planting `victimSetup`): an oracle
 * whose own roles are other names reads these as its causal anchors, never as its own role tags.
 */
export const isDiffBoundSlot = (tag: string): tag is keyof DiffCallRecord =>
  Object.hasOwn(DIFF_BOUND_SLOT_KEYS, tag)

/** One live page hop the round ledger committed for a page the phase opened. */
interface DiffPageHop {
  readonly recorded: RecordedProveExchange
  /** Round exchange id of the hop Chromium redirected this one from (`null`: none). */
  readonly redirectedFrom: string | null
  readonly surface: ReturnType<typeof requestSurfaceOf>
}

/** The active phase of the calling async context: its pages, claimable hop count and page ledger hops. */
interface DiffArm {
  readonly phase: PhaseLabel
  /** The phase reads the owner's state: a readback, or a control that fills a readback slot. */
  readonly isReadback: boolean
  readonly pages: KovoPage[]
  readonly crossSitePages: CrossSitePageRecord[]
  /** What the claimable hops prepared in this phase so far were (script, host-armed and state-changing page hops alike). */
  sent: 'nothing' | 'reads' | 'write'
  /** Runs on each claimed hop of a `probe` phase: binds the slots staged before the probe (a second run binds none). */
  readonly onProbeHop: () => void
  /** Host step run right before each cross-site page click of this phase dispatches (`null`: none). */
  readonly beforeCrossSiteClick: (() => Promise<void>) | null
  readonly pageHops: DiffPageHop[]
  /** Page hops of the phase the round ledger holds no row for. */
  readonly unrecordedPageHops: UnrecordedPageHop[]
}

/**
 * A page hop with no ledger row, by cause: the host refused to send it, or the broker never answered it (it may have
 * reached the wire), with the wire facts attribution reads.
 */
export type UnrecordedPageHop =
  | { readonly cause: 'withheld' }
  | (CausalSlotExchange & { readonly cause: 'unanswered'; readonly resourceType: string })

/** Counter prefix: an unrecorded page hop beside a phase's attributed exchange was read as background (`.<cause>`). */
const BACKGROUND_HOP_UNRECORDED = 'coding_prove.phase.background_hop_unrecorded'

const diffArmStore = new AsyncLocalStorage<DiffArm>()

/**
 * True for a hop the host arms its pre-probe negative controls on: the FIRST claimable hop prepared in a `probe` phase
 * (a dispatcher hop, `prove-host-dispatch.ts`, or a state-changing page hop at the WireTap's pre-send hook,
 * `prove-playwright-round-recorder.ts`), and, when only replay-safe reads went before it, the phase's first
 * state-changing one (a token `GET` ahead of the write: the write needs its own controls right before it). Every later
 * hop of the phase (the host's own arm sends included) and every hop outside a probe phase reads `false`.
 */
export function claimDiffProbeHop(method: string): boolean {
  const arm = diffArmStore.getStore()
  if (arm === undefined) return false
  const before = arm.sent
  const reads = isReplaySafeReadMethod(method)
  if (before !== 'write') arm.sent = reads ? 'reads' : 'write'
  const claims = before === 'nothing' || (before === 'reads' && !reads)
  if (arm.phase !== 'probe' || !claims) return false
  arm.onProbeHop()
  return true
}

/** The phases whose pages ride a fork of the round jar (the broker's `sessionGroupRole`). */
export type DiffJarForkRole = 'control' | 'probe'

/**
 * The jar fork of a page opened in the calling async context: a `control` / `probe` phase's pages ride their
 * own fork of the round jar (`null`: any other phase, or outside every phase: the round jar itself).
 */
export function diffArmJarForkRole(): DiffJarForkRole | null {
  const phase = diffArmStore.getStore()?.phase
  return phase === 'control' || phase === 'probe' ? phase : null
}

/** Whether the calling async context runs a differential's `probe` phase (`prove-fork-blocks.ts` diverts a race there). */
export const inDiffProbePhase = (): boolean => diffArmStore.getStore()?.phase === 'probe'

/** Whether the calling async context is an explicit readback (`prove-post-read-bracket.ts` brackets its `POST`s). */
export const inDiffReadback = (): boolean => diffArmStore.getStore()?.isReadback === true

/** A page opened inside a phase belongs to that phase and closes when it ends (returned unchanged). */
export function enrolDiffArmPage(page: KovoPage): KovoPage {
  diffArmStore.getStore()?.pages.push(page)
  return page
}

/** A cross-site page opened inside a phase belongs to that phase and drains/closes when it ends. */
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
export function recordDiffArmPageHop(hop: DiffPageHop): void {
  diffArmStore.getStore()?.pageHops.push(hop)
}

/** A page hop of the calling phase has no ledger row: attribution judges it by its cause (no-op outside a phase). */
export function noteDiffArmUnrecordedPageHop(hop: UnrecordedPageHop): void {
  diffArmStore.getStore()?.unrecordedPageHops.push(hop)
}

/**
 * Tier 1: every page response and `user.fetch()` response handed to the script, mapped to the round exchange id of the
 * request it answered (`null`: a response with no round ledger row). Weak: dropped with the response object.
 */
const DIFF_RETURNED_RESPONSES = new WeakMap<object, string | null>()

/**
 * Register a script-facing response and its request's round exchange id (`null`: no ledger row): a live page response
 * (`prove-playwright-page.ts`), or the host response view a `user.fetch()` resolves with (the round
 * sandbox's `frame`).
 */
export function bindDiffPageResponse(response: object, roundExchangeId: string | null): void {
  DIFF_RETURNED_RESPONSES.set(response, roundExchangeId)
}

/**
 * The round exchange id of the response object `value` the host handed the script (`null`: it has no ledger row;
 * `undefined`: no such object: a copy, a clone or a hand-built one never resolves).
 */
export function roundExchangeIdOfResponse(value: unknown): string | null | undefined {
  // The script holds the realm copy of the host response record; its host source is the registered key.
  const source = hostRecordOfRealmCopy(value) ?? value
  return typeof source === 'object' && source !== null
    ? DIFF_RETURNED_RESPONSES.get(source)
    : undefined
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

export interface KovoDiffDeps
  extends Pick<ChoreographyDeps, 'gate' | 'callScript' | 'onCounter'>, StagedReadPort {
  /** Bind recorded exchanges to settlement slots (`bindSlotArms`). */
  readonly bind: (slots: ProveSlotMap) => void
  /** The script-visible response view of a recorded exchange of this round. */
  readonly view: (recorded: RecordedProveExchange) => unknown
  /** True iff `handle` is one of this round's owner (`victimCanary`) canary mints. */
  readonly isOwnerCanary: (handle: string) => boolean
  /** True iff `handle` is one of this round's sink mints (`browserExecNonce` / `oobCanary` / `blindExecChallenge`). */
  readonly isSinkHandle: (handle: string) => boolean
  /** True iff `handle` is a `blindExecChallenge` mint: the only one whose inert literal a control also plants. */
  readonly isBlindExecHandle: (handle: string) => boolean
  /** Receives every completed call (after its slots are bound). */
  readonly record: (call: DiffCallRecord) => void
  /**
   * Hook 1, awaited once the `control` phase resolved its attributed exchange and before the call's first `observe`:
   * the round's host legs that must precede `beforeRead` (`protocolStateDiffAfterControl`; a no-op elsewhere).
   * `slot` is the slot a named `kovo.control` filled, `null` for THE control.
   * Offered again once `kovo.probe` bound its `params`, still before `beforeRead`: a leg already bound is never re-sent.
   */
  readonly afterControl: (control: RecordedProveExchange, slot: string | null) => Promise<void>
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

const NO_SLOTS: ProveSlotMap = Object.freeze({ single: {}, controls: [] })

const misuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`proof phase: ${problem}`, PHASE_USAGE)

/** A phase the causal slot resolver refused: the same misuse, with the typed refusal for the host's rejection facts. */
const unattributed = (phase: AttributedPhase, refusal: CausalSlotRefusal, problem: string) =>
  new ProveSandboxApiMisuseError(`proof phase: ${problem}`, PHASE_USAGE, 'sandbox_api_misuse', {
    kind: 'phase_attribution_gap',
    phase,
    refusal,
  })

/** One finished phase of a differential, with the facts its attribution reads. */
interface DiffPhaseRun extends PhaseRun {
  /** Page hop exchange id -> the exchange id Chromium redirected it from. */
  readonly redirects: ReadonlyMap<string, string>
  /** Images and media its pages loaded: background, unless the phase returned one or sent nothing else. */
  readonly mediaHopIds: ReadonlySet<string>
  readonly unrecordedPageHops: readonly UnrecordedPageHop[]
}

/**
 * What a phase is as a browser-execution arm (`browserExecArmReceiptOf`): `plant` = the sink nonce's one planting write,
 * beside the page visits that render it; `visit` = page visits alone, the first page read their document. A `visit`
 * yields to the one read the causal slot resolver found and to an explicitly returned page read, never to a write its page
 * sent by itself. A readback may be a `visit` (the viewer's page rendering the plant), never a `plant`.
 */
export type BrowserArmReceipt =
  | { readonly kind: 'none' }
  | { readonly kind: 'plant' | 'visit'; readonly exchange: RecordedProveExchange }
export type BrowserArmReceiptOf = (
  recorded: readonly RecordedProveExchange[],
  pageHopIds: ReadonlySet<string>,
) => BrowserArmReceipt

export const NO_BROWSER_RECEIPT: BrowserArmReceipt = Object.freeze({ kind: 'none' })

type UnansweredPageHop = Extract<UnrecordedPageHop, { readonly cause: 'unanswered' }>

const isUnanswered = (hop: UnrecordedPageHop): hop is UnansweredPageHop =>
  hop.cause === 'unanswered'

const noLedgerRow = (label: AttributedPhase, sent: string): ProveSandboxApiMisuseError =>
  misuse(
    `${label} ${sent}, so its request has no lossless ledger row; send that request with user.fetch, or move it ` +
      'into setup',
  )

/**
 * The slot of `units` beside `unanswered` reads: they add ambiguity (another read, another jar), never a receipt.
 * `isSinkHandle` marks the writes that carried a host-minted sink handle.
 */
function recordedSlotOf(
  units: readonly RecordedProveExchange[],
  unanswered: readonly UnansweredPageHop[],
  isSinkHandle: (handle: string) => boolean,
): CausalSlotResolution<RecordedProveExchange> {
  const attested = units.map(e => ({ ...e, carriesSinkHandle: e.usedHandles.some(isSinkHandle) }))
  const beside = resolveCausalSlot<CausalSlotExchange>([...attested, ...unanswered])
  if (beside.kind === 'refused') return beside
  const slot = resolveCausalSlot(attested)
  return slot.kind === 'refused'
    ? slot
    : { kind: 'resolved', exchange: units[attested.indexOf(slot.exchange)]! }
}

/** The handles that name a phase's one planting write among several; any other second write stays ambiguous. */
function plantedHandleOf(
  deps: Pick<KovoDiffDeps, 'isSinkHandle' | 'isBlindExecHandle'>,
  label: AttributedPhase,
): (handle: string) => boolean {
  switch (label) {
    case 'probe':
      return deps.isSinkHandle
    case 'control':
      return deps.isBlindExecHandle
    case 'beforeRead':
    case 'afterRead':
      return () => false
    default:
      return assertNever(label, 'AttributedPhase')
  }
}

/** The one exchange a phase is attributed to; every unrecorded hop it leaves as background is counted by cause. */
function attributedExchange(
  deps: StagedReadPort & Pick<KovoDiffDeps, 'onCounter' | 'isSinkHandle' | 'isBlindExecHandle'>,
  label: AttributedPhase,
  run: DiffPhaseRun,
  browserReceipt: BrowserArmReceiptOf,
): RecordedProveExchange {
  const staged = label === 'control' || label === 'probe' ? deps : null
  const planted = plantedHandleOf(deps, label)
  const exchange = attributionOf(label, run, browserReceipt, planted, staged)
  for (const hop of run.unrecordedPageHops)
    deps.onCounter?.(`${BACKGROUND_HOP_UNRECORDED}.${hop.cause}`)
  return exchange
}

/** The attribution itself (module doc); every refusal fails closed before any bind. */
function attributionOf(
  label: AttributedPhase,
  run: DiffPhaseRun,
  browserReceipt: BrowserArmReceiptOf,
  isSinkHandle: (handle: string) => boolean,
  stagedRead: StagedReadPort | null,
): RecordedProveExchange {
  const unanswered = run.unrecordedPageHops.filter(isUnanswered)
  if (unanswered.length < run.unrecordedPageHops.length)
    throw noLedgerRow(label, 'opened a page whose request the host refused to send')
  // It may have changed state, so it is a candidate for the slot whatever else the phase sent.
  const lostWrite = unanswered.find(h => !isReadOperationRequest(h))
  if (lostWrite !== undefined)
    throw noLedgerRow(label, `sent a ${lostWrite.method} page request that got no broker answer`)
  const receipt = browserReceipt(run.recorded, run.pageHopIds)
  if (receipt.kind === 'plant' && (label === 'control' || label === 'probe'))
    return receipt.exchange
  const byId = new Map(run.recorded.map(e => [e.exchangeId, e]))
  // A read Chromium followed from an earlier hop of this phase continues that hop (a 307 / 308 write
  // continuation stays its own state-changing request).
  const headOf = (e: RecordedProveExchange): RecordedProveExchange => {
    let cur = e
    for (;;) {
      const from = run.redirects.get(cur.exchangeId)
      const prev = from === undefined ? undefined : byId.get(from)
      if (prev === undefined || !isReadOperationRequest(cur)) return cur
      cur = prev
    }
  }
  const id = roundExchangeIdOfResponse(run.value)
  const hit = typeof id === 'string' ? byId.get(id) : undefined
  const returned = hit && headOf(hit)
  const heads = run.recorded.filter(e => headOf(e) === e)
  const named = heads.filter(e => e === returned || !run.mediaHopIds.has(e.exchangeId))
  const units = named.length > 0 ? named : heads
  if (units.length === 0 && unanswered.length > 0)
    throw noLedgerRow(label, 'sent only page requests that got no broker answer')
  const slot = recordedSlotOf(units, unanswered, isSinkHandle)
  const writes = units.filter(e => !isReadOperationRequest(e))
  // Only a write ambiguity: two jars stay refused whatever the round minted.
  const staged =
    stagedRead !== null && slot.kind === 'refused' && slot.refusal.kind === 'ambiguous_writes'
      ? stagedReadArmOf(stagedRead, writes, returned ?? null)
      : null
  const resolved: typeof slot = staged === null ? slot : { kind: 'resolved', exchange: staged }
  if (id !== undefined) {
    if (hit === undefined)
      throw misuse(
        `${label} returned a response this phase has no ledger row for: return a response of a request the ` +
          `phase sent (a passive static resource is never an operation)${PAGE_IN_PHASE}`,
      )
    const head = headOf(hit)
    // Every write of a `visit` is its page's own background one: the returned document stays the phase's request.
    const isMixed = resolved.kind === 'refused' && resolved.refusal.kind === 'mixed_jar_lineage'
    if (receipt.kind === 'visit' && !isMixed && isReadOperationRequest(head)) return head
    if (resolved.kind === 'resolved' && resolved.exchange === head) return head
    if (writes.some(w => w !== head)) {
      const problem =
        `${label} returned a response but sent ${writes.length} state-changing request(s), at least one of them not ` +
        `the request it returned; ${ONE_WRITE_PER_PHASE}`
      throw resolved.kind === 'refused'
        ? unattributed(label, resolved.refusal, problem)
        : misuse(problem)
    }
    // An explicit return disambiguates reads; a jar or write refusal still fails closed.
    if (resolved.kind === 'refused' && resolved.refusal.kind === 'ambiguous_reads') return head
    if (resolved.kind === 'refused')
      throw unattributed(label, resolved.refusal, causalSlotRefusalMessage(label, resolved.refusal))
    throw misuse(`${label} returned a response that is not its attributed request`)
  }
  // A lost document may be the very one a `visit` is about: the first recorded read would then be another page.
  if (receipt.kind === 'visit' && unanswered.some(h => h.resourceType === 'document'))
    throw noLedgerRow(label, 'opened a document that got no broker answer')
  // A lone write of a `visit` is its page's own background one: the phase is the document, never that write.
  if (
    receipt.kind === 'visit' &&
    !(resolved.kind === 'resolved' && isReadOperationRequest(resolved.exchange))
  )
    return receipt.exchange
  if (resolved.kind === 'resolved') return resolved.exchange
  throw unattributed(
    label,
    resolved.refusal,
    `${causalSlotRefusalMessage(label, resolved.refusal)}${pageHintOf(resolved.refusal)}`,
  )
}

/** A page opened outside the phase keeps its requests outside it too. */
const PAGE_IN_PHASE =
  " (a page's requests belong to the phase that opened it: call user.newPage() inside the phase or its callback). " +
  CROSS_USER_STORED_BROWSER

/** The browser half of a refusal's fix: where a page's requests belong, and how a noisy page names its request. */
function pageHintOf(refusal: CausalSlotRefusal): string {
  switch (refusal.kind) {
    case 'no_exchange':
      return PAGE_IN_PHASE
    case 'ambiguous_reads':
      return (
        ', or return the response the phase is about (`return await page.waitForResponse(...)` or ' +
        '`return await user.fetch(...)`)'
      )
    case 'mixed_jar_lineage':
    case 'ambiguous_writes':
      return ''
    default:
      return assertNever(refusal, 'CausalSlotRefusal')
  }
}

/** The slots an owner readback fills. */
const isReadbackSlot = (slot: string): boolean => slot === 'beforeRead' || slot === 'afterRead'

/** Run one phase in its own arm context and an unforced recording scope; its pages close when it ends. */
async function runDiffPhase(
  phase: PhaseLabel,
  fn: () => Promise<unknown>,
  onProbeHop: () => void,
  beforeCrossSiteClick: (() => Promise<void>) | null,
  isReadback: boolean = isReadbackSlot(phase),
): Promise<DiffPhaseRun> {
  const arm: DiffArm = {
    phase,
    isReadback,
    pages: [],
    crossSitePages: [],
    sent: 'nothing',
    onProbeHop,
    beforeCrossSiteClick,
    pageHops: [],
    unrecordedPageHops: [],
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
    mediaHopIds: new Set(
      arm.pageHops
        .filter(h => h.surface.kind === 'unanswered_media')
        .map(h => h.recorded.exchangeId),
    ),
    pageHopIds: new Set(arm.pageHops.map(h => h.recorded.exchangeId)),
    unrecordedPageHops: arm.unrecordedPageHops,
    crossSitePages: arm.crossSitePages,
  }
}

/** What a differential returns: what `setup` returned and each arm's attributed response (`control: null` without one). */
export interface DiffResult {
  readonly setup: unknown
  readonly control: unknown
  readonly probe: unknown
}

/** What an already run `kovo.control` block recorded: its one exchange, or its cross-site pages and their readbacks. */
export type RanControl = Exclude<ControlOutcome, { readonly kind: 'none' }>

/** What the already run `kovo.setup` blocks recorded: every owner-canary write of theirs (their slot is already bound). */
export interface RanSetup {
  readonly planted: readonly RecordedProveExchange[]
}

/** The script callbacks of one host-ordered differential: `setup > control? > before? > probe > after?`. */
export interface DiffArmCallbacks {
  /** A thunk to run now, or what earlier `kovo.setup` blocks recorded. */
  readonly setup: ScriptCallback | RanSetup | null
  /** A thunk to run now, or what an earlier `kovo.control` block recorded (its exchange is already bound). */
  readonly control: ScriptCallback | RanControl | null
  /** The owner readbacks right around the probe (bound `beforeRead` / `afterRead`). */
  readonly readbacks: PhaseReadbacks
  readonly probe: ScriptCallback
  /** Reads a browser-execution phase's receipt (readbacks included) ahead of the causal slot resolver. */
  readonly browserReceipt: BrowserArmReceiptOf
}

/** Every phase's closed cross-site pages enrol their target-origin CDP exchanges before the next phase runs. */
async function runEnrolledPhase(
  deps: KovoDiffDeps,
  ...args: Parameters<typeof runDiffPhase>
): Promise<DiffPhaseRun> {
  const run = await runDiffPhase(...args)
  if (run.crossSitePages.length > 0) {
    if (deps.crossSite.kind !== 'bound') throw misuse('cross-site diff binding is unavailable')
    await deps.crossSite.enrol(run.crossSitePages)
  }
  return run
}

/** One gated phase run on its own, with no hook: every single-phase entry below runs through it. */
const runPhaseAlone = (
  deps: KovoDiffDeps,
  label: 'control' | 'afterRead',
  fn: ScriptCallback,
  slot: string = label,
): Promise<DiffPhaseRun> =>
  runEnrolledPhase(
    deps,
    label,
    () => deps.callScript(fn, [undefined]),
    () => {},
    null,
    isReadbackSlot(slot),
  )

/**
 * One gated phase run on its own and attributed to its ONE exchange exactly like a differential's arm: a readback around a
 * `kovo.control` block, or a named control, which fills `slot`. Never bound here (the caller binds it).
 */
export function runDiffPhaseAlone(
  deps: KovoDiffDeps,
  label: 'control' | 'afterRead',
  fn: ScriptCallback,
  browserReceipt: BrowserArmReceiptOf,
  slot: string = label,
): Promise<RecordedProveExchange> {
  return deps.gate(async () =>
    attributedExchange(deps, label, await runPhaseAlone(deps, label, fn, slot), browserReceipt),
  )
}

/** One gated unnamed `kovo.control` block: its attributed exchange, or the cross-site pages it opened (closed and enrolled). */
export function runControlAlone(
  deps: KovoDiffDeps,
  fn: ScriptCallback,
  browserReceipt: BrowserArmReceiptOf,
): Promise<
  | Extract<RanControl, { readonly kind: 'exchange' }>
  | { readonly kind: 'cross_site'; readonly pages: readonly CrossSitePageRecord[] }
> {
  return deps.gate(async () => {
    const run = await runPhaseAlone(deps, 'control', fn)
    return run.crossSitePages.length > 0
      ? { kind: 'cross_site', pages: run.crossSitePages }
      : {
          kind: 'exchange',
          exchange: attributedExchange(deps, 'control', run, browserReceipt),
        }
  })
}

/** Run one differential's phases in host order (module doc), binding each attributed exchange. */
export function runDiffArms(
  deps: KovoDiffDeps,
  ledger: RoundPhaseLedger,
  arms: DiffArmCallbacks,
): Promise<DiffResult> {
  const { setup, control, probe } = arms
  const readbacks =
    beforeReadbackOf(arms.readbacks) !== null && !deps.observesBeforeProbe()
      ? withoutBeforeReadback(arms.readbacks)
      : arms.readbacks
  return deps.gate(async () => {
    const from = ledger.records.length
    let setupValue: unknown = undefined
    const spine: PhaseSpine<DiffPhaseRun> = {
      run: (label, fn, hooks) =>
        runEnrolledPhase(
          deps,
          label,
          () => deps.callScript(fn, [setupValue]),
          hooks.onProbeHop,
          hooks.beforeCrossSiteClick,
        ),
      attribute: (label, run) => attributedExchange(deps, label, run, arms.browserReceipt),
      isStagedProbe: (exchange, earlier) => {
        const writes = [...earlier.filter(e => !isReadOperationRequest(e)), exchange]
        return stagedReadArmOf(deps, writes, null) === exchange
      },
      misuse,
      ledger,
    }
    if (typeof setup === 'function') {
      const plants = (e: RecordedProveExchange) => e.usedHandles.some(deps.isOwnerCanary)
      setupValue = (await runSetupPhase(spine, setup, plants)).value
    }
    // Slots resolved before the probe are staged, then bound in ONE call on the probe's claimed first hop (before
    // its pre-probe host arms read them), else together with the probe slot once the probe arm resolves.
    let staged: ProveSlotMap = NO_SLOTS
    const stage = (single: ProveSlotMap['single']) => {
      staged = { ...staged, single: { ...staged.single, ...single } }
    }
    const bindStaged = () => {
      if (staged !== NO_SLOTS) deps.bind(staged)
      staged = NO_SLOTS
    }
    const crossSiteOpen = deps.crossSite.kind === 'bound' && deps.crossSite.hasOrigin()
    const controlled =
      control === null
        ? NO_CONTROL
        : typeof control === 'function'
          ? await runControlPhase(spine, control, readbacks, crossSiteOpen)
          : control
    if (typeof control === 'function' && controlled.kind === 'exchange') {
      staged = { ...staged, controls: [controlled.exchange.exchangeId] }
      await deps.afterControl(controlled.exchange, null)
    }
    const victimSetup = ownerPlantOf(ledger.records.slice(from))
    if (victimSetup !== null) stage({ victimSetup })
    // Phases that ran as their own blocks join the call record here, their slots already bound by the caller.
    if (setup !== null && typeof setup !== 'function')
      ledger.records.push({ phase: 'setup', planted: setup.planted.map(refOf) })
    if (control !== null && typeof control !== 'function' && control.kind === 'exchange')
      ledger.records.push({ phase: 'control', exchange: refOf(control.exchange) })
    const probed = await runProbePhase(spine, probe, readbacks, controlled, {
      onBeforeRead: ex => {
        if (controlled.kind !== 'cross_site') stage({ beforeRead: ex.exchangeId })
      },
      onProbeHop: bindStaged,
      onProbe: async ex => {
        stage({ probe: ex.exchangeId })
        bindStaged()
        if (hasAfterReadback(readbacks)) await deps.afterProbe(ex)
      },
    })
    if (probed.kind === 'cross_site') {
      if (deps.crossSite.kind !== 'bound') throw misuse('cross-site diff binding is unavailable')
      const twin = controlled.kind === 'cross_site' ? controlled : null
      const views = deps.crossSite.record({
        twinBefore: twin?.before ?? null,
        twinPages: twin?.pages ?? [],
        twinAfter: twin?.after ?? null,
        victimBefore: probed.before,
        preClickStabilityReadback: probed.preClickStabilityReadback,
        ownerPages: probed.pages,
        victimAfter: probed.after,
      })
      return Object.freeze({
        setup: setupValue,
        control: control === null ? null : views.control,
        probe: views.probe,
      })
    }
    const call = differentialOf(ledger.records.slice(from))
    if (call === null) throw misuse('probe settled no attributed exchange')
    if (call.afterRead !== null) stage({ afterRead: call.afterRead })
    bindStaged()
    deps.record(call)
    return Object.freeze({
      setup: setupValue,
      control: controlled.kind === 'exchange' ? deps.view(controlled.exchange) : null,
      probe: deps.view(probed.exchange),
    })
  })
}
