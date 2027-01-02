/**
 * The ordered phases of one differential (`layer: verify`): `setup* > control? > before? > probe > after?`, all in the
 * round's one universe. `prove-diff.ts` owns what a phase IS (its single-jar async scope, its pages, its causal
 * attribution through `resolveCausalSlot`) and passes it in as a {@link PhaseScope}; this module owns only the order, the
 * readback brackets and the {@link RoundPhaseLedger} records. It binds no slot and reaches no verdict.
 *
 *   - Each phase runs in its own scope, so two phases never share a page, a jar fork or an attribution.
 *   - `{ observe }` is ONE thunk on BOTH sides of the probe: neither side is ever skipped here. A caller that wants one
 *     side names it (`split`), e.g. an `auth_state_machine` round whose script read `B` itself, sent the denied
 *     transition `N` as its control and leaves only the readback after `T` to the host (`B < N < T < R`).
 *   - The probe's attributed request is its phase's first claimable one: the host arms its pre-probe negative controls on
 *     that hop, so preparation inside the probe is refused. Two preparations are allowed: replay-safe reads that fetched
 *     the anti-forgery token the attributed write carries (the host arms the controls on that write again), and the upload
 *     stage of a sentinel read (`isStagedProbe`; the host arms no pre-probe control in such a round).
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { CrossSitePageRecord } from './prove-cross-site-round-records.ts'
import { carriesFetchedToken } from './prove-csrf-token-carrier.ts'
import type { ScriptCallback } from './prove-exchange-scope.ts'
import type { PhaseExchangeRef, RoundPhaseLedger } from './prove-phase-ledger.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** A phase attributed to ONE recorded exchange: the `kovo.bind` slot that exchange is bound to. */
export type AttributedPhase = 'control' | 'probe' | 'beforeRead' | 'afterRead'
/** Every phase: `setup` is unbound preparation. */
export type PhaseLabel = 'setup' | AttributedPhase

/** One finished phase (its pages are closed). */
export interface PhaseRun {
  readonly value: unknown
  /** Its exchanges in host commit order (`seq`). */
  readonly recorded: readonly RecordedProveExchange[]
  /** Exchange ids of its page hops (the rest are `kovo.http` / `user.fetch` hops). */
  readonly pageHopIds: ReadonlySet<string>
  readonly crossSitePages: readonly CrossSitePageRecord[]
}

/** What the host does inside a running phase. */
export interface PhaseHooks {
  /** Runs on each hop a `probe` phase claims (`claimDiffProbeHop`), before that hop leaves. */
  readonly onProbeHop: () => void
  /** Runs right before each cross-site page click of the phase dispatches (`null`: nothing to do). */
  readonly beforeCrossSiteClick: (() => Promise<void>) | null
}
const NO_HOOKS: PhaseHooks = Object.freeze({ onProbeHop: () => {}, beforeCrossSiteClick: null })

/** What the runner is given: how one phase runs and is attributed, and where its record goes. */
export interface PhaseSpine<R extends PhaseRun> {
  /** Run one phase in its own single-jar scope. */
  readonly run: (label: PhaseLabel, fn: ScriptCallback, hooks: PhaseHooks) => Promise<R>
  /** The ONE exchange a phase is attributed to; every ambiguity throws. */
  readonly attribute: (label: AttributedPhase, run: R) => RecordedProveExchange
  /** Whether `earlier`, all a probe sent before its attributed request, is that request's own upload stage. */
  readonly isStagedProbe: (
    exchange: RecordedProveExchange,
    earlier: readonly RecordedProveExchange[],
  ) => boolean
  readonly misuse: (problem: string) => Error
  readonly ledger: RoundPhaseLedger
}

/** The owner readbacks around the probe. */
export type PhaseReadbacks =
  | { readonly kind: 'none' }
  | { readonly kind: 'observe'; readonly observe: ScriptCallback }
  | {
      readonly kind: 'split'
      readonly before: ScriptCallback | null
      readonly after: ScriptCallback | null
    }
export const NO_READBACKS: PhaseReadbacks = Object.freeze({ kind: 'none' })

export const beforeReadbackOf = (r: PhaseReadbacks): ScriptCallback | null =>
  r.kind === 'none' ? null : r.kind === 'observe' ? r.observe : r.before
const afterReadbackOf = (r: PhaseReadbacks): ScriptCallback | null =>
  r.kind === 'none' ? null : r.kind === 'observe' ? r.observe : r.after
export const hasAfterReadback = (r: PhaseReadbacks): boolean => afterReadbackOf(r) !== null

/** `r` with no readback before the probe (a proof replayed without that phase keeps the one after it). */
export const withoutBeforeReadback = (r: PhaseReadbacks): PhaseReadbacks => {
  const after = afterReadbackOf(r)
  return after === null ? NO_READBACKS : { kind: 'split', before: null, after }
}

export const refOf = ({ exchangeId, actorPersona }: RecordedProveExchange): PhaseExchangeRef => ({
  exchangeId,
  actorPersona,
})

/** One readback phase, attributed to its one exchange (`null`: no thunk on that side). */
async function readbackOf<R extends PhaseRun>(
  spine: PhaseSpine<R>,
  label: 'beforeRead' | 'afterRead',
  fn: ScriptCallback | null,
): Promise<RecordedProveExchange | null> {
  return fn === null ? null : spine.attribute(label, await spine.run(label, fn, NO_HOOKS))
}

/**
 * Run one `setup` phase (a differential may run several). The caller reads `value` off the finished run: a script value
 * never resolves a host promise by itself, which would read its realm `then`.
 */
export async function runSetupPhase<R extends PhaseRun>(
  spine: PhaseSpine<R>,
  setup: ScriptCallback,
  plantsOwnerCanary: (ex: RecordedProveExchange) => boolean,
): Promise<R> {
  const ran = await spine.run('setup', setup, NO_HOOKS)
  spine.ledger.records.push({
    phase: 'setup',
    planted: ran.recorded.filter(plantsOwnerCanary).map(refOf),
  })
  return ran
}

/** What a control phase ran: its one exchange, or cross-site pages with their own readback bracket. */
export type ControlOutcome =
  | { readonly kind: 'none' }
  | { readonly kind: 'exchange'; readonly exchange: RecordedProveExchange }
  | {
      readonly kind: 'cross_site'
      readonly pages: readonly CrossSitePageRecord[]
      readonly before: RecordedProveExchange | null
      readonly after: RecordedProveExchange | null
    }
export const NO_CONTROL: ControlOutcome = Object.freeze({ kind: 'none' })

/** Run the `control` phase. `crossSiteOpen`: the round opened a cross-site origin, so its pages need a bracket too. */
export async function runControlPhase<R extends PhaseRun>(
  spine: PhaseSpine<R>,
  control: ScriptCallback,
  readbacks: PhaseReadbacks,
  crossSiteOpen: boolean,
): Promise<ControlOutcome> {
  const before = crossSiteOpen
    ? await readbackOf(spine, 'beforeRead', beforeReadbackOf(readbacks))
    : null
  const ran = await spine.run('control', control, NO_HOOKS)
  if (ran.crossSitePages.length > 0) {
    const after = await readbackOf(spine, 'afterRead', afterReadbackOf(readbacks))
    return { kind: 'cross_site', pages: ran.crossSitePages, before, after }
  }
  const exchange = spine.attribute('control', ran)
  spine.ledger.records.push({ phase: 'control', exchange: refOf(exchange) })
  return { kind: 'exchange', exchange }
}

/** What a probe phase ran: its one exchange, or a cross-site window. */
export type ProbeOutcome =
  | { readonly kind: 'exchange'; readonly exchange: RecordedProveExchange }
  | {
      readonly kind: 'cross_site'
      readonly pages: readonly CrossSitePageRecord[]
      readonly before: RecordedProveExchange | null
      /** The owner state read once more right before the window's first click (the framed-click stability readback). */
      readonly preClickStabilityReadback: RecordedProveExchange | null
      readonly after: RecordedProveExchange | null
    }

/** The host steps between a probe phase's requests. */
export interface ProbeSteps {
  /** The readback before the probe was attributed. */
  readonly onBeforeRead: (ex: RecordedProveExchange) => void
  /** A hop the probe phase claimed is about to leave. */
  readonly onProbeHop: () => void
  /** The probe was attributed, and no readback after it ran yet. */
  readonly onProbe: (ex: RecordedProveExchange) => Promise<void>
}

const PROBE_NOT_FIRST =
  'probe sent a preparation request before its attributed request; the host arms its pre-probe negative ' +
  "controls on the probe phase's first request (only a GET whose anti-forgery token the write then sends may precede " +
  'it): move preparation into setup, e.g. ' +
  "const csrf = await kovo.setup(async () => (await (await user.fetch('/csrf')).json()).token); " +
  "await kovo.probe(() => user.fetch('/items', { method: 'POST', headers: { 'x-csrf-token': csrf }, json: {} }))"

/** One cross-site arm beside a same-site one: the twin visit, as `kovo.d.ts` types it. */
const CROSS_SITE_BOTH_BLOCKS =
  ': use kovo.crossSite in both blocks or in neither, e.g. const visit = (user: KovoUser) => ' +
  "kovo.crossSite.submitForm(user, { action: '/items', fields: { name: 'x' } }); " +
  "const observe = () => owner.fetch('/items'); " +
  'await kovo.control(() => visit(kovo.users.anon), { observe }); await kovo.probe(() => visit(owner), { observe })'

/** Run `before? > probe > after?`. A cross-site probe is recorded with its window (`recordCrossSiteDiffInput`). */
export async function runProbePhase<R extends PhaseRun>(
  spine: PhaseSpine<R>,
  probe: ScriptCallback,
  readbacks: PhaseReadbacks,
  control: ControlOutcome,
  steps: ProbeSteps,
): Promise<ProbeOutcome> {
  const readBefore = beforeReadbackOf(readbacks)
  const before = await readbackOf(spine, 'beforeRead', readBefore)
  if (before !== null) steps.onBeforeRead(before)
  let preClickStabilityReadback: RecordedProveExchange | null = null
  const beforeCrossSiteClick =
    readBefore === null
      ? null
      : async () => {
          preClickStabilityReadback ??= await readbackOf(spine, 'beforeRead', readBefore)
        }
  const ran = await spine.run('probe', probe, {
    onProbeHop: steps.onProbeHop,
    beforeCrossSiteClick,
  })
  if (ran.crossSitePages.length > 0) {
    if (control.kind === 'exchange')
      throw spine.misuse(`probe used kovo.crossSite but control did not${CROSS_SITE_BOTH_BLOCKS}`)
    const after = await readbackOf(spine, 'afterRead', afterReadbackOf(readbacks))
    return {
      kind: 'cross_site',
      pages: ran.crossSitePages,
      before,
      preClickStabilityReadback,
      after,
    }
  }
  if (control.kind === 'cross_site')
    throw spine.misuse(`control used kovo.crossSite but probe did not${CROSS_SITE_BOTH_BLOCKS}`)
  const exchange = spine.attribute('probe', ran)
  // The armed hop is the phase's first claimable one: a script hop, or a state-changing page hop.
  const claimable = ran.recorded.filter(
    e => !ran.pageHopIds.has(e.exchangeId) || !isReplaySafeReadMethod(e.method),
  )
  const at = claimable.indexOf(exchange)
  const earlier = claimable.slice(0, Math.max(at, 0))
  if (at > 0 && !carriesFetchedToken(exchange, earlier) && !spine.isStagedProbe(exchange, earlier))
    throw spine.misuse(PROBE_NOT_FIRST)
  await steps.onProbe(exchange)
  const after = await readbackOf(spine, 'afterRead', afterReadbackOf(readbacks))
  spine.ledger.records.push({
    phase: 'probe',
    anchor: { kind: 'exchange', exchangeId: exchange.exchangeId },
    beforeRead: before?.exchangeId ?? null,
    afterRead: after?.exchangeId ?? null,
  })
  return { kind: 'exchange', exchange }
}
