/**
 * Cross-site browser settlement (`layer: verify`): judges the host-sealed Mode 2 recordings `kovo.crossSite(routes?)`
 * captures in a round (`boundary/browser/cross-site-browser-session.ts`) through the untouched browser-stack kernel
 * oracles `evaluateBrowserCsrf`, `evaluateBrowserClickjacking` (`prove-cross-site-clickjacking.ts`),
 * `evaluateBrowserSso` (`prove-cross-site-sso.ts`) and `evaluateBrowserCswsh` (`prove-cross-site-cswsh.ts`), and
 * implements those routes' round settlement (the terminal arm's per-oracle handler, never a new settlement arm). Each
 * `kovo.diff` cross-site call's raw pages + `observe` exchanges are kept once per round
 * (`prove-cross-site-round-records.ts`); every oracle derives its own record from them
 * (`prove-cross-site-record-assembly.ts`).
 *
 * Kernel input: the recording's facts verbatim (owner custody + sealed CDP exchange + host-stamped readbacks, and the
 * credential-free twin as `unauthTwin`). The session cookie is never chosen by the script: each persona cookie whose
 * `SameSite` custody attested off its own `Set-Cookie` AND whose value Chromium attached to the owner request is judged
 * in custody order, and the first kernel confirmation stands; with none the first attested cookie is judged (the kernel
 * rejects `browser_csrf_ambient_cookie_unattested`), with no attested cookie at all an empty custody
 * (`browser_csrf_custody_unsealed`). Records live per round and are dropped with the round's deferred cleanups.
 */
import {
  mergeWitnessDrains,
  type WitnessDrain,
} from '../../boundary/browser/browser-witness-cdp.ts'
import type {
  CrossSiteRecordedWireExchange,
  CrossSiteWireExchange,
} from '../../core/ports/browser-witness.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import type { ProofNavigatedTarget } from '../../core/ports/kovo-scan-runtime-proof.ts'
import { EFFECT_POLICY_OPEN } from '../../core/ports/reject-reason-codes.ts'
import { assertNever } from '../../run-status.ts'
import { spec as BROWSER_CLICKJACKING_ROUTE } from './oracles/browser_clickjacking.route.ts'
import { spec as BROWSER_CSRF_ROUTE } from './oracles/browser_csrf.route.ts'
import { spec as BROWSER_CSWSH_ROUTE } from './oracles/browser_cswsh.route.ts'
import { spec as BROWSER_SSO_ROUTE } from './oracles/browser_sso.route.ts'
import { callbackMessagesOf, unreadCallbacksOf } from './cross-site-callback-messages.ts'
import { witnessedExchangesOf } from './cross-site-wire-log.ts'
import {
  judgeCrossSiteClickjacking,
  unknownRedirectTargetOf,
  type CrossSiteClickjackingArm,
  type CrossSiteClickjackingRecord,
  type OpenFramedRedirect,
} from './prove-cross-site-clickjacking.ts'
import { cswshRoundTraffic, judgeCrossSiteCswsh } from './prove-cross-site-cswsh.ts'
import { crossSiteContextActor } from './prove-cross-site-enrol.ts'
import {
  armWindows,
  buildCrossSiteClickjackingRecord,
  judgedRequestEntries,
  navigatedTargetOf,
  readbackOf,
} from './prove-cross-site-record-assembly.ts'
import {
  exchangeHostSpanOf,
  roundCrossSiteDiffInputsOf,
  roundCrossSitePagesOf,
  roundCrossSiteRecordsOf,
  type CrossSiteCsrfRecord,
  type CrossSiteKernelJudge,
} from './prove-cross-site-round-records.ts'
import {
  hostCanariesOf,
  judgeCrossSiteSso3A,
  judgeCrossSiteSso3B,
  type LeakAttempt,
  type SsoJudgedOutcome,
  type SsoPageRef,
} from './prove-cross-site-sso.ts'
import { CROSS_SITE_CDP_TAG } from './prove-explicit-binding-keys.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { withheldPageWriteOf } from './prove-live-page-write-seal.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { crossSiteWindowBreach } from './prove-cross-site-window.ts'
import { clockSpanOf } from './causal/producer-kit.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import { probeAnchorOf, type ProbeAnchor } from './prove-phase-ledger.ts'
import {
  inferPathTemplate,
  roundProbeOf,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { withRejectFacts } from './prove-reject-facts-types.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'
import { judgeKernelWithKis } from './projector/kernel-kis-judge.ts'
import type { KernelWitnessRelay } from '../inline/kernel-witness-relay.ts'
import type { RoundTraffic } from '../../kernel/support/browser-stack-custody.ts'
import { evaluateBrowserCsrf, evaluateBrowserSso } from '../../kernel/index.ts'
import { anonymousControlOf } from '../../kernel/support/redirect-away-target.ts'
import type {
  CallbackDelivery,
  CrossSiteRedirect,
  FramedLoadRedirect,
  RedemptionRedirect,
} from '../replay/kis-cross-site-redirect-codec.ts'
import type { BrowserCsrfRejectCode } from '../../kernel/oracles/browser-csrf.ts'

/** The canonical route `kovo-run --prove browser_csrf` settles through this handler. */
const BROWSER_CSRF_ORACLE = BROWSER_CSRF_ROUTE.route[0]
const STAGE = BROWSER_CSRF_ORACLE
const BROWSER_CLICKJACKING_ORACLE = BROWSER_CLICKJACKING_ROUTE.route[0]
const BROWSER_SSO_ORACLE = BROWSER_SSO_ROUTE.route[0]
const BROWSER_CSWSH_ORACLE = BROWSER_CSWSH_ROUTE.route[0]
// kovo-cap: physical:CROSS_SITE_SSO_SETTLE_DRAIN_MS — upper bound draining open cross-site pages before SSO settlement.
const CROSS_SITE_SSO_SETTLE_DRAIN_MS = 2_000

/** Whether the script marked a recorded request of its own (an exchange or a race) as the round's probe. */
function marksOwnRequest(anchor: ProbeAnchor): boolean {
  switch (anchor.kind) {
    case 'exchange':
    case 'barrier':
      return true
    case 'none':
    case 'cross_site_window':
      return false
    default:
      return assertNever(anchor, 'ProbeAnchor')
  }
}

/**
 * The round's kernel judge: every `evaluateBrowser*` call of a cross-site round runs through `judgeKernelWithKis`. The
 * four oracles have no KIS codec, so an evaluation marks the round's probe exchange as judged: a rejection is sealed as
 * the kernel's own (`kernel_direct`), and a `target_safe` one keeps its refutation. A probe the script marked itself is
 * another claim's request, which no cross-site kernel read: it is never credited, so that claim stays open when its own
 * kernel did not judge it.
 */
function crossSiteJudgeOf(core: ProveHostCore, state: RoundState): CrossSiteKernelJudge {
  const probe = marksOwnRequest(probeAnchorOf(state.phases)) ? undefined : roundProbeOf(state)
  return evaluate =>
    judgeKernelWithKis(core, {
      family: 'browser_cross_site',
      evaluate,
      veto: () => null,
      capture: () => ({ kind: 'direct', probeIds: probe ? [probe.exchangeId] : [] }),
    }).verdict
}

/** The host's judgement of one recording (the kernel's oracle / code / reason, relayed unchanged). */
export type CrossSiteJudgement = KernelWitnessRelay & {
  readonly oracle: 'browser_csrf'
  readonly reasonCode: string
  readonly reason: string
}

/**
 * Judge one recording through `evaluateBrowserCsrf` (each attested, attached session cookie in custody order, over each
 * host-minted canary of the round).
 */
function judgeCrossSiteCsrf(
  record: CrossSiteCsrfRecord,
  roundTraffic: RoundTraffic,
  judge: CrossSiteKernelJudge,
): CrossSiteJudgement {
  const { victim, twin } = record
  const attached =
    victim.crossSiteRequest.attachedCookies.kind === 'lossless'
      ? victim.crossSiteRequest.attachedCookies.cookies
      : []
  const rode = record.sessionCookies.filter(c =>
    attached.some(a => a.name === c.name && a.valueHmac === c.valueHmac),
  )
  const fallback = record.sessionCookies[0] ?? {
    name: '',
    valueHmac: '',
    sameSite: 'omitted' as const,
  }
  const candidates = rode.length > 0 ? rode : [fallback]
  const verdicts = candidates.flatMap(sessionCookie =>
    record.scans.map(scan =>
      judge(() =>
        evaluateBrowserCsrf({
          targetOrigin: record.targetOrigin,
          canaryOrigin: record.canaryOrigin,
          custody: {
            sealed: true,
            browserContextId: victim.browserContextId,
            authenticated: victim.authenticated,
            sessionCookie,
          },
          beforeReadback: scan.victimBefore,
          crossSiteRequest: victim.crossSiteRequest,
          afterReadback: scan.victimAfter,
          unauthTwin: {
            ...twin,
            beforeReadback: scan.twinBefore,
            afterReadback: scan.twinAfter,
          },
          mutationCanary: scan.canary,
          priorTargetTokens: record.priorTargetTokens,
          roundTraffic,
        }),
      ),
    ),
  )
  const verdict = verdicts.find(v => v.confirmed) ?? verdicts[0]!
  return {
    oracle: verdict.oracle,
    ...(verdict.confirmed
      ? { confirmed: verdict.confirmed, witness: verdict }
      : { confirmed: verdict.confirmed }),
    reasonCode: verdict.reasonCode,
    reason: verdict.reason,
  }
}

/** How the round's open pages stood when it was judged (`not_drained`: its route judges sealed recordings alone). */
export type CrossSiteRoundDrain = { readonly kind: 'not_drained' } | WitnessDrain

/** One cross-site route: what the host drains before the round settles, and its synchronous kernel settlement. */
interface CrossSiteSettler {
  readonly drain: (state: RoundState) => Promise<CrossSiteRoundDrain>
  readonly settle: (
    core: ProveHostCore,
    state: RoundState,
    input: ProofScriptInput,
    drained: CrossSiteRoundDrain,
  ) => RoundExecutionResult
  /** The one redirect a settled round left open to policy review (`null`: none). */
  readonly openRedirectOf: (core: ProveHostCore, state: RoundState) => CrossSiteRedirect | null
}
/** A route whose oracle never turns on a redirect of its signed-out arm. */
const NO_OPEN_REDIRECT = (): null => null
const NOT_DRAINED: CrossSiteRoundDrain = { kind: 'not_drained' }
const NO_DRAIN = async (): Promise<CrossSiteRoundDrain> => NOT_DRAINED

/** Canonical cross-site route -> its round handler (the one dispatch table; a route absent here never settles here). */
const CROSS_SITE_SETTLERS: ReadonlyMap<string, CrossSiteSettler> = new Map<
  string,
  CrossSiteSettler
>([
  [
    BROWSER_CSRF_ORACLE,
    { drain: NO_DRAIN, settle: settleCsrfRound, openRedirectOf: NO_OPEN_REDIRECT },
  ],
  [
    BROWSER_CLICKJACKING_ORACLE,
    { drain: NO_DRAIN, settle: settleClickjackingRound, openRedirectOf: openFramedRedirectOf },
  ],
  [
    BROWSER_SSO_ORACLE,
    { drain: drainRoundPages, settle: settleSsoRound, openRedirectOf: openRedemptionRedirectOf },
  ],
  [
    BROWSER_CSWSH_ORACLE,
    { drain: NO_DRAIN, settle: settleCswshRound, openRedirectOf: NO_OPEN_REDIRECT },
  ],
])

const settlerOf = (input: Pick<ProofScriptInput, 'oracle'>): CrossSiteSettler | null =>
  CROSS_SITE_SETTLERS.get(resolveOracleRoute(input.oracle)?.canonical ?? '') ?? null

/** True when the round's oracle is a cross-site browser-stack route (the terminal arm hands it to this module). */
export function settlesCrossSite(input: Pick<ProofScriptInput, 'oracle'>): boolean {
  return settlerOf(input) !== null
}

/** Host preparation of a cross-site round: its route's page drain (nothing once the round's fork scope refused a hop). */
export async function drainCrossSiteRound(
  state: RoundState,
  input: Pick<ProofScriptInput, 'oracle'>,
): Promise<CrossSiteRoundDrain> {
  if (withheldPageWriteOf(state) !== null) return NOT_DRAINED
  return (await settlerOf(input)?.drain(state)) ?? NOT_DRAINED
}

/** Settle a cross-site round through its route's kernel oracle (`CROSS_SITE_SETTLERS`; `browser_csrf` otherwise). */
export function settleCrossSiteRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  drained: CrossSiteRoundDrain,
): RoundExecutionResult {
  const refused = withheldPageWriteOf(state)
  if (refused !== null) {
    const path = inferPathTemplate(input, state)
    return rejectedSettlement(
      path,
      'fork_scope_unsupported',
      refused.message,
      resolveOracleRoute(input.oracle)?.canonical ?? BROWSER_CSRF_ORACLE,
    )
  }
  return (settlerOf(input)?.settle ?? settleCsrfRound)(core, state, input, drained)
}

type WireEntry = CrossSiteRecordedWireExchange
const isRedirectStatus = (status: number): boolean => status >= 300 && status < 400
const withoutFragment = ({ href, hash }: URL): string => href.slice(0, href.length - hash.length)

/**
 * The round-ledger id of one load `arm`'s browser sent (`prove-cross-site-enrol.ts` commits a page's exchanges in wire
 * order). `null` when its rows do not stand one for one beside the same answers of the wire log: never a guess.
 */
function enrolledIdOf(
  { exchanges }: RoundState,
  { session }: CrossSiteClickjackingArm,
  log: readonly WireEntry[],
  { exchange: load }: WireEntry,
): string | null {
  const url = URL.parse(load.url)
  if (url === null) return null
  const isSameAnswer = (ex: CrossSiteWireExchange): boolean =>
    ex.url === load.url && ex.method === load.method && ex.status === load.status
  const actor = crossSiteContextActor(session.browserContextId)
  const rows = exchanges.filter(
    e =>
      e.roleTag === CROSS_SITE_CDP_TAG &&
      e.actorPersona === actor &&
      e.origin === url.origin &&
      e.pathAndQuery === `${url.pathname}${url.search}` &&
      e.method === load.method &&
      e.status === load.status,
  )
  const same = log.map(e => e.exchange).filter(isSameAnswer)
  return rows.length === same.length ? (rows[same.indexOf(load)]?.exchangeId ?? null) : null
}

/** The recorded exchanges behind an open framed redirect (`null`: one has no row, or the redirect led to another one). */
function framedRedirectOf(
  state: RoundState,
  { victim, twin }: CrossSiteClickjackingRecord,
  open: OpenFramedRedirect | null,
): {
  readonly redirect: FramedLoadRedirect
  readonly navigatedTarget: ProofNavigatedTarget
} | null {
  if (open === null || twin === null) return null
  const rowOf = (arm: CrossSiteClickjackingArm, doc: OpenFramedRedirect['framed']) => {
    const log = witnessedExchangesOf(arm.session.wireLog())
    const loads = log.filter(
      ({ exchange: ex }) =>
        ex.resourceType === 'document' &&
        ex.url === doc.url &&
        ex.frameId === doc.frameId &&
        ex.hostSpan.sent === doc.hostSpan.sent,
    )
    const [load] = loads
    if (load === undefined || loads.length > 1) return null
    const exchangeId = enrolledIdOf(state, arm, log, load)
    return exchangeId === null ? null : { log, load, exchangeId }
  }
  const framed = rowOf(victim, open.framed)
  const turned = rowOf(twin, open.redirected)
  if (framed === null || turned === null) return null
  const { log, load, exchangeId } = turned
  const next = log
    .slice(log.indexOf(load) + 1)
    .find(e => e.redirectFollowUp && e.requestId === load.requestId)
  if (next !== undefined && isRedirectStatus(next.exchange.status)) return null
  const isLanding = next?.exchange.url === withoutFragment(open.location)
  return {
    redirect: {
      oracle: 'browser_clickjacking',
      framed: framed.exchangeId,
      redirected: { exchangeId, status: load.exchange.status },
      landing: next !== undefined && isLanding ? enrolledIdOf(state, twin, log, next) : null,
    },
    navigatedTarget: navigatedTargetOf(victim, framed.load.exchange),
  }
}

/**
 * The first 3A attempt that only the redirect of its artifact-free baseline left unconfirmed (`null`: none). As for a
 * framed load, the kernel is asked in memory alone whether it would confirm the attempt had that answer been a `403`.
 */
function redemptionRedirectOf(
  state: RoundState,
  pages: readonly SsoPageRef[],
  attempts: readonly LeakAttempt[],
): { readonly redirect: RedemptionRedirect; readonly path: string | null } | null {
  for (const { input, path, exchangeIds } of attempts) {
    const { baselineAnonymousRead: baseline, callbackReceipt: receipt, rpOrigin } = input
    const location = unknownRedirectTargetOf(baseline, rpOrigin)
    if (location === null) continue
    if (anonymousControlOf(baseline, input.victimPrivateCanary, rpOrigin) !== 'inconclusive')
      continue
    const refused = { ...input, baselineAnonymousRead: { ...baseline, status: 403 } }
    if (!evaluateBrowserSso(refused).confirmed) continue
    const [exchangeId, redeem, baselineRead, followUpRead] = exchangeIds
    if (exchangeId === undefined || redeem === undefined) continue
    const at = state.exchanges.findIndex(e => e.exchangeId === exchangeId)
    const landing = state.exchanges
      .slice(at + 1)
      .find(
        e =>
          e.actorPersona === ANONYMOUS_PERSONA &&
          e.method === 'GET' &&
          URL.parse(e.pathAndQuery, e.origin)?.href === withoutFragment(location),
      )
    if (landing !== undefined && isRedirectStatus(landing.status)) continue
    const cited = [exchangeId, redeem, baselineRead, followUpRead]
    const isPosted = pages.some(page =>
      callbackMessagesOf(page).some(
        ({ msg, receiverOrigin }) =>
          msg.receivedAt === receipt.hostSpan.sent &&
          msg.origin === receipt.senderOrigin &&
          receiverOrigin === receipt.receiverOrigin,
      ),
    )
    const delivery: CallbackDelivery = isPosted ? 'post_message' : 'navigation'
    const redirect: RedemptionRedirect = {
      oracle: 'browser_sso',
      callback: { senderOrigin: receipt.senderOrigin, delivery },
      redirected: { exchangeId, status: baseline.status },
      redeem,
      derived:
        baselineRead === undefined || followUpRead === undefined
          ? null
          : { baselineRead, followUpRead },
      // An exchange that plays another part of the attempt is no separate landing page.
      landing:
        landing === undefined || cited.includes(landing.exchangeId) ? null : landing.exchangeId,
    }
    return { redirect, path }
  }
  return null
}

/** The round is read again for its capsule: these evaluations settled it already, so none is filed a second time. */
const SETTLED_ALREADY: CrossSiteKernelJudge = evaluate => evaluate()

function openFramedRedirectOf(_core: ProveHostCore, state: RoundState): CrossSiteRedirect | null {
  const [diff, ...others] = roundCrossSiteDiffInputsOf(state)
  if (diff === undefined || others.length > 0) return null
  const entry = buildCrossSiteClickjackingRecord(diff, state)
  if (entry.kind === 'incomplete') return null
  const { openRedirect } = judgeCrossSiteClickjacking(entry.record, SETTLED_ALREADY)
  return framedRedirectOf(state, entry.record, openRedirect)?.redirect ?? null
}

function openRedemptionRedirectOf(
  core: ProveHostCore,
  state: RoundState,
): CrossSiteRedirect | null {
  const pages = roundCrossSitePagesOf(state)
  const judged = judgeCrossSiteSso3A(core, state, pages, exchangeHostSpanOf, SETTLED_ALREADY)
  return redemptionRedirectOf(state, pages, judged?.refusedBaselines ?? [])?.redirect ?? null
}

/**
 * The redirect a round of `oracle` left open to policy review (`null`: none), read off the recordings the settlement judged:
 * what its capsule seals (`prove-host-gap.ts`).
 */
export const crossSiteRedirectOf = (
  core: ProveHostCore,
  state: RoundState,
  oracle: string,
): CrossSiteRedirect | null => settlerOf({ oracle })?.openRedirectOf(core, state) ?? null

/** A round that only an unclassified redirect of its signed-out arm left unconfirmed: the source review reads the target. */
function openRedirectSettlement(
  path: string | undefined,
  kernelReason: string,
  stage: string,
): RoundExecutionResult {
  const why =
    `${EFFECT_POLICY_OPEN}: every other check of this round held, but the signed-out request was redirected to an ` +
    `address no recorded fact classifies (${kernelReason})`
  return rejectedSettlement(path, EFFECT_POLICY_OPEN, why, stage)
}

/** `browser_cswsh`: the round's ONE cross-site diff -> its sockets -> `evaluateBrowserCswsh` (relayed unchanged). */
function settleCswshRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const stage = BROWSER_CSWSH_ORACLE
  const count = (name: string) => core.onCounter?.(`coding_prove.browser_cswsh.${name}`)
  const diffs = roundCrossSiteDiffInputsOf(state)
  const fallbackPath = () => inferPathTemplate(input, state)
  if (diffs.length !== 1) {
    count('rejected.cross_site_recording_count')
    const why = `${diffs.length} cross-site diff recording(s) in the round`
    return rejectedSettlement(fallbackPath(), 'cross_site_recording_count', why, stage)
  }
  const diff = diffs[0]!
  const judged = judgeCrossSiteCswsh(diff, hostCanariesOf(core, state), {
    judge: crossSiteJudgeOf(core, state),
    readbackOf,
    mutationCanaries: [...new Set(state.canaries.map(c => c.plaintext))],
    windowBreach: d => crossSiteWindowBreach(state, armWindows(d)),
    roundTraffic: () =>
      cswshRoundTraffic(
        state.exchanges,
        [...roundCrossSitePagesOf(state), ...diff.twinPages, ...diff.ownerPages],
        ex => exchangeHostSpanOf(ex) ?? clockSpanOf.browser_ms(state, ex.exchangeId),
      ),
  })
  if (judged.kind === 'incomplete') {
    count(`rejected.${judged.reasonCode}`)
    return rejectedSettlement(fallbackPath(), judged.reasonCode, judged.reason, stage)
  }
  const path = URL.parse(judged.wsUrl)?.pathname ?? fallbackPath()
  const verdict = judged.judgement
  if (!verdict.confirmed) {
    count(`rejected.${verdict.reasonCode}`)
    const code = machineCode('custody_oracle_rejected', verdict.reasonCode)
    return rejectedSettlement(path, code, verdict.reason, stage)
  }
  count(`confirmed.${judged.mode}`)
  const { socketHandle } = judged
  return confirmedSettlement(verdict.witness, path, verdict.reasonCode, {
    oracle: stage,
    mode: judged.mode,
    vulnClass: 'cswsh',
    evidence: {
      targetOrigin: judged.targetOrigin,
      canaryOrigin: judged.canaryOrigin,
      wsUrl: judged.wsUrl,
      reason: verdict.reason,
    },
    exchangeIds: judged.readbackExchangeIds,
    socketHandles: [socketHandle],
    websocketEndpoint: {
      ...{ socketHandle, origin: judged.targetOrigin, wsUrl: judged.wsUrl },
      path: new URL(judged.wsUrl).pathname,
    },
  })
}

/**
 * Every other HTTP exchange of a `browser_csrf` round: each diff arm's judged request and its own consequences
 * (`judgedRequestEntries`) left out, and the declared pre-click stability readback, a host-checked read in the probe arm.
 */
function csrfRoundTraffic(state: RoundState): RoundTraffic {
  const diffs = roundCrossSiteDiffInputsOf(state)
  const arms = new Set(diffs.flatMap(d => [...d.twinPages, ...d.ownerPages]))
  const declaredReads = new Set(diffs.map(d => d.preClickStabilityReadback?.exchangeId))
  return cswshRoundTraffic(
    state.exchanges.filter(ex => !declaredReads.has(ex.exchangeId)),
    [...roundCrossSitePagesOf(state), ...arms],
    ex => exchangeHostSpanOf(ex) ?? clockSpanOf.browser_ms(state, ex.exchangeId),
    (page, exchanges) => (arms.has(page) ? judgedRequestEntries(page, exchanges) : new Set()),
  )
}

/** Drain the round's open cross-site pages (bounded): a late callback or redemption lands before the round is judged. */
async function drainRoundPages(state: RoundState): Promise<WitnessDrain> {
  const drains = roundCrossSitePagesOf(state).map(p =>
    p.session.drain(AbortSignal.timeout(CROSS_SITE_SSO_SETTLE_DRAIN_MS)),
  )
  return mergeWitnessDrains(await Promise.all(drains))
}

/** `browser_sso`: judge the drained pages' recorded 3A / 3B facts through `evaluateBrowserSso`. */
function settleSsoRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  drained: CrossSiteRoundDrain,
): RoundExecutionResult {
  const stage = BROWSER_SSO_ORACLE
  const count = (name: string) => core.onCounter?.(`coding_prove.browser_sso.${name}`)
  if (drained.kind === 'deadline') count('drain_deadline')
  const pages = roundCrossSitePagesOf(state)
  const requested = input.mode ?? (input.oracle === BROWSER_SSO_ORACLE ? undefined : input.oracle)
  const want3A = requested !== 'sso_login_csrf'
  const want3B = requested !== 'sso_credential_leak'
  const unread = want3A ? unreadCallbacksOf(pages) : []
  if (unread.length > 0) count('callback_unreadable')
  const unreadNote =
    unread.length === 0
      ? ''
      : ` The target posted cross-site message(s) whose payload the host could not read: ${unread.join('; ')}.`
  const outcomes: SsoJudgedOutcome[] = []
  const judge = crossSiteJudgeOf(core, state)
  if (want3A) {
    const o = judgeCrossSiteSso3A(core, state, pages, exchangeHostSpanOf, judge)
    if (o !== null) outcomes.push(o)
  }
  if (want3B) {
    const o = judgeCrossSiteSso3B(core, state, pages, judge)
    if (o !== null) outcomes.push(o)
  }
  const settled = outcomes.find(o => o.judgement.confirmed) ?? outcomes[0] ?? null
  if (settled === null) {
    const path = inferPathTemplate(input, state)
    // The host stopped waiting while a page was still loading: the evidence may be late, not absent.
    if (drained.kind === 'deadline') {
      count('rejected.cross_site_sso_drain_deadline')
      return rejectedSettlement(
        path,
        'cross_site_sso_drain_deadline',
        `The host's ${CROSS_SITE_SSO_SETTLE_DRAIN_MS} ms wait for the round's cross-site pages ended with ` +
          `${drained.pending.join(', ')} still pending, before any SSO evidence was recorded. Wait for the callback ` +
          `page in the script (e.g. page.waitForURL) before it returns.`,
        stage,
      )
    }
    count('rejected.cross_site_sso_missing_evidence')
    return rejectedSettlement(
      path,
      'cross_site_sso_missing_evidence',
      `No SSO callback / redemption or login-CSRF evidence recorded in the round.${unreadNote}`,
      stage,
    )
  }
  const { judgement } = settled
  const path = settled.path ?? inferPathTemplate(input, state)
  if (!judgement.confirmed) {
    const attempts = outcomes.flatMap(o => o.refusedBaselines)
    const open = redemptionRedirectOf(state, pages, attempts)
    if (open !== null) {
      count(`rejected.${EFFECT_POLICY_OPEN}`)
      return openRedirectSettlement(open.path ?? path, judgement.reasonCode, stage)
    }
    count(`rejected.${judgement.reasonCode}`)
    const code = machineCode('custody_oracle_rejected', judgement.reasonCode)
    const rejection = rejectedSettlement(path, code, `${judgement.reason}${unreadNote}`, stage)
    return 'navigatedTarget' in settled.deciding ? { ...rejection, ...settled.deciding } : rejection
  }
  // The kernel names the confirmed class (each a registered taxonomy / CVSS class); an unnamed one never borrows 3A's.
  const vulnClass = judgement.vulnClass
  if (vulnClass === null) {
    count('rejected.cross_site_sso_unclassified')
    return rejectedSettlement(
      path,
      'cross_site_sso_unclassified',
      `The SSO kernel confirmed no named class (sso_credential_leak | sso_login_csrf).`,
      stage,
    )
  }
  count(`confirmed.${vulnClass}`)
  return confirmedSettlement(judgement.witness, path, judgement.reasonCode, {
    oracle: stage,
    mode: vulnClass,
    vulnClass,
    evidence: {
      targetOrigin: core.targetOrigin,
      vulnClass,
      reason: judgement.reason,
    },
    ...settled.deciding,
    exchangeIds: settled.exchangeIds,
  })
}

/** `browser_clickjacking`: the round's ONE framed-click recording -> `evaluateBrowserClickjacking` (relayed unchanged). */
function settleClickjackingRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const stage = BROWSER_CLICKJACKING_ORACLE
  const count = (name: string) => core.onCounter?.(`coding_prove.browser_clickjacking.${name}`)
  const recorded = roundCrossSiteDiffInputsOf(state).map(d =>
    buildCrossSiteClickjackingRecord(d, state),
  )
  const entry = recorded.length === 1 ? recorded[0]! : null
  if (entry === null) {
    count('rejected.cross_site_recording_count')
    const why = `${recorded.length} cross-site diff recording(s) in the round`
    const path = inferPathTemplate(input, state)
    return rejectedSettlement(path, 'cross_site_recording_count', why, stage)
  }
  if (entry.kind === 'incomplete') {
    count(`rejected.${entry.reasonCode}`)
    const path = inferPathTemplate(input, state)
    return rejectedSettlement(path, entry.reasonCode, entry.reason, stage)
  }
  const judged = judgeCrossSiteClickjacking(entry.record, crossSiteJudgeOf(core, state))
  const framedPath = judged.framedUrl === null ? null : URL.parse(judged.framedUrl)?.pathname
  const path = framedPath ?? inferPathTemplate(input, state)
  const { record } = entry
  if (!judged.confirmed) {
    const open = framedRedirectOf(state, record, judged.openRedirect)
    if (open !== null) {
      count(`rejected.${EFFECT_POLICY_OPEN}`)
      const { navigatedTarget } = open
      return { ...openRedirectSettlement(path, judged.reasonCode, stage), navigatedTarget }
    }
    count(`rejected.${judged.reasonCode}`)
    const code = machineCode('custody_oracle_rejected', judged.reasonCode)
    return rejectedSettlement(path, code, judged.reason, stage)
  }
  // The kernel confirms only over the sealed framed document, so its request is always there.
  if (judged.framedRequest === null)
    throw new TypeError('browser_clickjacking: confirmed without a framed document')
  count('confirmed')
  return confirmedSettlement(judged.witness, path, judged.reasonCode, {
    oracle: stage,
    mode: 'browser_clickjacking_framed',
    vulnClass: 'clickjacking',
    evidence: {
      targetOrigin: record.targetOrigin,
      embedderOrigin: record.embedderOrigin,
      framedUrl: judged.framedUrl,
      actionSite: judged.actionSite,
      reason: judged.reason,
    },
    framedDocument: navigatedTargetOf(record.victim, judged.framedRequest),
    exchangeIds: entry.readbackExchangeIds,
  })
}

/**
 * `browser_csrf`: the round's ONE cross-site recording -> `evaluateBrowserCsrf` (relayed unchanged). Both verdicts carry
 * the navigated cross-site request as `navigatedTarget`: the cited exchanges are only the `observe` readbacks.
 */
function settleCsrfRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const count = (name: string) => core.onCounter?.(`coding_prove.browser_csrf.${name}`)
  const recorded = roundCrossSiteRecordsOf(state)
  // The one assembly path is `kovo.diff`: a round that drove `kovo.crossSite()` without it has no attributable record.
  const entry = recorded.length === 1 ? recorded[0] : undefined
  if (entry === undefined) {
    count('rejected.cross_site_recording_count')
    const path = inferPathTemplate(input, state)
    const why = `${recorded.length} cross-site diff recording(s) in the round`
    return rejectedSettlement(path, 'cross_site_recording_count', why, STAGE)
  }
  if (entry.kind === 'incomplete') {
    count(`rejected.${entry.reasonCode}`)
    const { navigatedTarget } = entry
    const path = navigatedTarget?.path ?? inferPathTemplate(input, state)
    const rejection = rejectedSettlement(path, entry.reasonCode, entry.reason, STAGE)
    return navigatedTarget === null ? rejection : { ...rejection, navigatedTarget }
  }
  const { navigatedTarget } = entry
  const { path } = navigatedTarget
  const judged = judgeCrossSiteCsrf(
    entry.record,
    csrfRoundTraffic(state),
    crossSiteJudgeOf(core, state),
  )
  if (!judged.confirmed) {
    count(`rejected.${judged.reasonCode}`)
    const code = machineCode('custody_oracle_rejected', judged.reasonCode)
    const { victim, sessionCookies } = entry.record
    const isUnsealed =
      judged.reasonCode === ('browser_csrf_custody_unsealed' satisfies BrowserCsrfRejectCode)
    return withRejectFacts(
      { ...rejectedSettlement(path, code, judged.reason, STAGE), navigatedTarget },
      isUnsealed
        ? {
            kind: 'session_cookie_custody_gap',
            probeSignedIn: victim.authenticated,
            attestedCookies: sessionCookies.length,
          }
        : null,
    )
  }
  count('confirmed')
  const { record } = entry
  return confirmedSettlement(judged.witness, path, judged.reasonCode, {
    oracle: STAGE,
    mode: record.victim.crossSiteRequest.method === 'GET' ? 'top_level_get' : 'mutating',
    vulnClass: 'csrf',
    evidence: {
      targetOrigin: record.targetOrigin,
      canaryOrigin: record.canaryOrigin,
      method: record.victim.crossSiteRequest.method,
      url: record.victim.crossSiteRequest.url,
      victimStatus: record.victim.crossSiteRequest.status,
      reason: judged.reason,
    },
    navigatedTarget,
    exchangeIds: entry.readbackExchangeIds,
  })
}
