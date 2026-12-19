/**
 * Cross-site browser settlement (`layer: verify`): judges the host-sealed Mode 2 recordings `kovo.crossSite(routes?)`
 * captures in a round (`boundary/browser/cross-site-browser-session.ts`) through the untouched browser-stack kernel
 * oracles `evaluateBrowserCsrf`, `evaluateBrowserClickjacking` (`prove-cross-site-clickjacking.ts`), and
 * `evaluateBrowserSso` (`prove-cross-site-sso.ts`), and implements the `browser_csrf`, `browser_clickjacking`, and
 * `browser_sso` routes' round settlement (the terminal arm's per-oracle handler, never a new settlement arm).
 *
 * Kernel input: the recording's facts verbatim (victim custody + sealed CDP exchange + host-stamped readbacks, and the
 * credential-free twin as `unauthTwin`). The session cookie is never chosen by the script: each persona cookie whose
 * `SameSite` custody attested off its own `Set-Cookie` AND whose value Chromium attached to the victim request is judged
 * in custody order, and the first kernel confirmation stands; with none the first attested cookie is judged (the kernel
 * rejects `browser_csrf_ambient_cookie_unattested`), with no attested cookie at all an empty custody
 * (`browser_csrf_custody_unsealed`). Records live per round and are dropped with the round's deferred cleanups.
 */
import { createHash } from 'node:crypto'
import { evaluateBrowserCsrf } from '../../kernel/oracles/browser-csrf.ts'
import type {
  CrossSiteOriginPageSession,
  CrossSiteSessionCookie,
} from '../../boundary/browser/cross-site-browser-session.ts'
import type {
  CrossSiteHostSpan,
  CrossSiteWireExchange,
} from '../../boundary/browser/cross-site-wire-recorder.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { spec as BROWSER_CLICKJACKING_ROUTE } from './oracles/browser_clickjacking.route.ts'
import { spec as BROWSER_CSRF_ROUTE } from './oracles/browser_csrf.route.ts'
import { spec as BROWSER_SSO_ROUTE } from './oracles/browser_sso.route.ts'
import {
  judgeCrossSiteClickjacking,
  type CrossSiteClickjackingRecord,
} from './prove-cross-site-clickjacking.ts'
import {
  judgeCrossSiteSso3A,
  judgeCrossSiteSso3B,
  type SsoJudgedOutcome,
} from './prove-cross-site-sso.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { carriesBodyTruncatedMark } from './prove-web-response.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'

/** The canonical route `kovo-run --prove browser_csrf` settles through this handler. */
const BROWSER_CSRF_ORACLE = BROWSER_CSRF_ROUTE.route[0]
const STAGE = BROWSER_CSRF_ORACLE
const HINT =
  'Open one kovo.crossSite(routes?) origin and run kovo.diff({ observe, control, probe }) where control opens ' +
  'xs.newPage(anon), probe opens xs.newPage(owner), and observe reads the victim state.'
const BROWSER_CLICKJACKING_ORACLE = BROWSER_CLICKJACKING_ROUTE.route[0]
const CLICKJACKING_HINT =
  'Open one kovo.crossSite(routes?) origin framing the target in an <iframe> and run kovo.diff({ observe, control, ' +
  'probe }) where control opens xs.newPage(anon) and probe opens xs.newPage(owner), each going to the same embedder ' +
  'page and clicking the framed control once through the identical locator (the control must repeat the probe ' +
  'actions exactly), and observe reads the victim state.'
const BROWSER_SSO_ORACLE = BROWSER_SSO_ROUTE.route[0]
const SSO_HINT =
  'Open one kovo.crossSite(routes?) origin with real Chromium pages and host-minted victimCanary markers: for ' +
  'sso_credential_leak (3A) run the anonymous baseline before the cross-site callback and redeem anonymously after; ' +
  'for sso_login_csrf (3B) deliver the attacker callback cross-site to a fresh unauthenticated victim context ' +
  'bracketed by identical readbacks plus a third isolated tampered-callback control context.'
// kovo-cap: physical:CROSS_SITE_SSO_SETTLE_DRAIN_MS — upper bound draining open cross-site pages before SSO settlement.
const CROSS_SITE_SSO_SETTLE_DRAIN_MS = 2_000

export interface CrossSiteStateReadback {
  readonly lossless: boolean
  readonly stateDigest: string
  readonly hostSpan: CrossSiteHostSpan
}

export interface CrossSiteCsrfArm {
  readonly browserContextId: string
  readonly authenticated: boolean
  readonly beforeReadback: CrossSiteStateReadback
  readonly crossSiteRequest: CrossSiteWireExchange
  readonly afterReadback: CrossSiteStateReadback
}

export interface CrossSiteCsrfRecord {
  readonly targetOrigin: string
  readonly canaryOrigin: string
  readonly sessionCookies: readonly CrossSiteSessionCookie[]
  readonly victim: CrossSiteCsrfArm
  readonly twin: CrossSiteCsrfArm
}

/** One cross-site page opened in the round via `xs.newPage(...)`. */
export interface CrossSitePageRecord {
  readonly origin: string
  readonly targetOrigin: string
  readonly session: CrossSiteOriginPageSession
  /** The page's host-recorded canonical action transcript (`ActionSite` path + verb + args, in order). */
  readonly actions: () => readonly string[]
}

/** One `kovo.diff` cross-site recording (complete record or an explicit fail-closed gap). */
export type CrossSiteRoundRecord =
  | {
      readonly kind: 'recorded'
      readonly record: CrossSiteCsrfRecord
      readonly readbackExchangeIds: readonly string[]
    }
  | {
      readonly kind: 'incomplete'
      readonly reasonCode: string
      readonly reason: string
      readonly path: string | null
      readonly readbackExchangeIds: readonly string[]
    }

/** One `kovo.diff` framed-click recording (complete record or an explicit fail-closed gap). */
export type CrossSiteClickjackingRoundRecord =
  | {
      readonly kind: 'recorded'
      readonly record: CrossSiteClickjackingRecord
      readonly readbackExchangeIds: readonly string[]
    }
  | {
      readonly kind: 'incomplete'
      readonly reasonCode: string
      readonly reason: string
      readonly readbackExchangeIds: readonly string[]
    }

/** The host's judgement of one recording (the kernel's oracle / code / reason, relayed unchanged). */
export interface CrossSiteJudgement {
  readonly oracle: 'browser_csrf'
  readonly confirmed: boolean
  readonly reasonCode: string
  readonly reason: string
}

const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex')

const exchangeHostSpans = new WeakMap<RecordedProveExchange, CrossSiteHostSpan>()
const roundRecords = new WeakMap<RoundState, CrossSiteRoundRecord[]>()
const roundPages = new WeakMap<RoundState, CrossSitePageRecord[]>()
const roundClickjackingRecords = new WeakMap<RoundState, CrossSiteClickjackingRoundRecord[]>()

/** Stamp a brokered round exchange with its host-clock span (`crossSiteHostNow()`). */
export function recordExchangeHostSpan(
  exchange: RecordedProveExchange,
  span: CrossSiteHostSpan,
): void {
  exchangeHostSpans.set(exchange, span)
}

/** Read a brokered round exchange's host-clock span (`null` if unstamped). */
export function exchangeHostSpanOf(exchange: RecordedProveExchange): CrossSiteHostSpan | null {
  return exchangeHostSpans.get(exchange) ?? null
}

/** Record one `xs.newPage(...)` page opened in the round (dropped on round teardown). */
export function recordCrossSitePage(state: RoundState, page: CrossSitePageRecord): void {
  const known = roundPages.get(state)
  if (known !== undefined) return void known.push(page)
  roundPages.set(state, [page])
  state.deferred.push(() => roundPages.delete(state))
}

/** The round's `xs.newPage(...)` pages recorded so far (`[]` before the first). */
export function roundCrossSitePagesOf(state: RoundState): readonly CrossSitePageRecord[] {
  return roundPages.get(state) ?? []
}

/** Keep one `kovo.diff` cross-site recording for round settlement (dropped on round teardown). */
export function recordCrossSiteRound(state: RoundState, entry: CrossSiteRoundRecord): void {
  const known = roundRecords.get(state)
  if (known !== undefined) return void known.push(entry)
  roundRecords.set(state, [entry])
  state.deferred.push(() => roundRecords.delete(state))
}

/** Keep one `kovo.diff` cross-site call's framed-click recording for round settlement (dropped on round teardown). */
export function recordCrossSiteClickjackingRound(
  state: RoundState,
  input: Parameters<typeof buildCrossSiteClickjackingRecord>[0],
): void {
  const entry = buildCrossSiteClickjackingRecord(input)
  const known = roundClickjackingRecords.get(state)
  if (known !== undefined) return void known.push(entry)
  roundClickjackingRecords.set(state, [entry])
  state.deferred.push(() => roundClickjackingRecords.delete(state))
}

/** Assemble a framed-click record from one `kovo.diff` cross-site call (the kernel judges every fact it carries). */
function buildCrossSiteClickjackingRecord(input: {
  readonly twinBefore: RecordedProveExchange | null
  readonly twinPages: readonly CrossSitePageRecord[]
  readonly twinAfter: RecordedProveExchange | null
  readonly victimBefore: RecordedProveExchange | null
  readonly preClickStabilityReadback: RecordedProveExchange | null
  readonly victimPages: readonly CrossSitePageRecord[]
  readonly victimAfter: RecordedProveExchange | null
}): CrossSiteClickjackingRoundRecord {
  const readbackExchangeIds = [
    input.twinBefore,
    input.twinAfter,
    input.victimBefore,
    input.preClickStabilityReadback,
    input.victimAfter,
  ]
    .filter((e): e is RecordedProveExchange => e !== null)
    .map(e => e.exchangeId)
  const incomplete = (reasonCode: string, reason: string): CrossSiteClickjackingRoundRecord => ({
    kind: 'incomplete',
    reasonCode,
    reason,
    readbackExchangeIds,
  })
  const [victimPage, ...extraVictims] = input.victimPages
  if (victimPage === undefined || extraVictims.length > 0)
    return incomplete(
      'cross_site_page_count',
      `probe arm opened ${input.victimPages.length} cross-site page(s) (expected 1)`,
    )
  if (input.twinPages.length > 1)
    return incomplete(
      'cross_site_page_count',
      `control arm opened ${input.twinPages.length} cross-site page(s) (expected 1)`,
    )
  const twinPage = input.twinPages[0] ?? null
  if (twinPage !== null && twinPage.origin !== victimPage.origin)
    return incomplete(
      'cross_site_origin_mismatch',
      'control and probe must open pages from the same kovo.crossSite() origin',
    )
  const readback = (ex: RecordedProveExchange | null) => (ex === null ? null : readbackOf(ex))
  const [vb, va] = [readback(input.victimBefore), readback(input.victimAfter)]
  const [tb, ta] = [readback(input.twinBefore), readback(input.twinAfter)]
  if (vb === null || va === null || (twinPage !== null && (tb === null || ta === null)))
    return incomplete(
      'clickjacking_missing_readbacks',
      'cross-site framed-click diff requires observe: () => owner.fetch(...) readbacks around both arms',
    )
  return {
    kind: 'recorded',
    readbackExchangeIds,
    record: {
      targetOrigin: victimPage.targetOrigin,
      embedderOrigin: victimPage.origin,
      victim: {
        session: victimPage.session,
        actions: victimPage.actions,
        beforeReadback: vb,
        afterReadback: va,
      },
      preClickStabilityReadback: readback(input.preClickStabilityReadback),
      twin:
        twinPage === null || tb === null || ta === null
          ? null
          : {
              session: twinPage.session,
              actions: twinPage.actions,
              beforeReadback: tb,
              afterReadback: ta,
            },
    },
  }
}

function readbackOf(ex: RecordedProveExchange): CrossSiteStateReadback | null {
  const span = exchangeHostSpanOf(ex)
  if (span === null) return null
  return {
    lossless: !carriesBodyTruncatedMark(ex.responseHeaders),
    stateDigest: sha256(ex.responseBody),
    hostSpan: span,
  }
}

/**
 * Select the ONE target-origin request initiated by `canaryOrigin` on `session` (excluding redirect follow-ups and
 * CORS preflight `OPTIONS`). Zero or multiple distinct candidate requests return `null` (fail closed: never guess).
 */
export function selectCrossSiteRequest(
  session: CrossSiteOriginPageSession,
  targetOrigin: string,
  canaryOrigin: string,
): CrossSiteWireExchange | null {
  const candidates = session.exchanges().filter(entry => {
    if (entry.redirectFollowUp) return false
    const ex = entry.exchange
    if (ex.initiatorOrigin !== canaryOrigin) return false
    if (ex.method === 'OPTIONS') return false
    const parsed = URL.parse(ex.url)
    return parsed !== null && parsed.origin === targetOrigin
  })
  return candidates.length === 1 ? candidates[0]!.exchange : null
}

/** Assemble a `CrossSiteRoundRecord` from one `kovo.diff` cross-site call's pages and `observe` exchanges. */
export function buildCrossSiteDiffRecord(input: {
  readonly twinBefore: RecordedProveExchange | null
  readonly twinPages: readonly CrossSitePageRecord[]
  readonly twinAfter: RecordedProveExchange | null
  readonly victimBefore: RecordedProveExchange | null
  readonly victimPages: readonly CrossSitePageRecord[]
  readonly victimAfter: RecordedProveExchange | null
}): {
  readonly record: CrossSiteRoundRecord
  readonly twinExchange: CrossSiteWireExchange | null
  readonly victimExchange: CrossSiteWireExchange | null
} {
  const ids = [input.twinBefore, input.twinAfter, input.victimBefore, input.victimAfter]
    .filter((e): e is RecordedProveExchange => e !== null)
    .map(e => e.exchangeId)
  const incomplete = (
    reasonCode: string,
    reason: string,
    twinExchange: CrossSiteWireExchange | null = null,
    victimExchange: CrossSiteWireExchange | null = null,
  ) => ({
    record: {
      kind: 'incomplete' as const,
      reasonCode,
      reason,
      path: victimExchange !== null ? (URL.parse(victimExchange.url)?.pathname ?? null) : null,
      readbackExchangeIds: ids,
    },
    twinExchange,
    victimExchange,
  })
  if (input.victimPages.length !== 1)
    return incomplete(
      'cross_site_page_count',
      `probe arm opened ${input.victimPages.length} cross-site page(s) (expected 1)`,
    )
  const victimPage = input.victimPages[0]!
  const victimEx = selectCrossSiteRequest(
    victimPage.session,
    victimPage.targetOrigin,
    victimPage.origin,
  )
  if (input.twinPages.length === 0)
    return incomplete(
      'browser_csrf_missing_unauth_twin',
      'no unauthenticated cross-site negative control arm',
      null,
      victimEx,
    )
  if (input.twinPages.length !== 1)
    return incomplete(
      'cross_site_page_count',
      `control arm opened ${input.twinPages.length} cross-site page(s) (expected 1)`,
      null,
      victimEx,
    )
  const twinPage = input.twinPages[0]!
  const twinEx = selectCrossSiteRequest(twinPage.session, twinPage.targetOrigin, twinPage.origin)
  if (twinPage.origin !== victimPage.origin)
    return incomplete(
      'cross_site_origin_mismatch',
      'control and probe must open pages from the same kovo.crossSite() origin',
      twinEx,
      victimEx,
    )
  if (victimEx === null || twinEx === null)
    return incomplete(
      'cross_site_request_not_observed',
      victimEx === null
        ? 'no single cross-site target request observed on the victim page'
        : 'no single cross-site target request observed on the twin page',
      twinEx,
      victimEx,
    )
  const [tb, ta, vb, va] = [
    input.twinBefore ? readbackOf(input.twinBefore) : null,
    input.twinAfter ? readbackOf(input.twinAfter) : null,
    input.victimBefore ? readbackOf(input.victimBefore) : null,
    input.victimAfter ? readbackOf(input.victimAfter) : null,
  ]
  if (tb === null || ta === null || vb === null || va === null)
    return incomplete(
      'browser_csrf_missing_readbacks',
      'cross-site diff requires observe: () => owner.fetch(...) readbacks around both arms',
      twinEx,
      victimEx,
    )
  return {
    twinExchange: twinEx,
    victimExchange: victimEx,
    record: {
      kind: 'recorded',
      readbackExchangeIds: ids,
      record: {
        targetOrigin: victimPage.targetOrigin,
        canaryOrigin: victimPage.origin,
        sessionCookies: victimPage.session.sessionCookies,
        twin: {
          browserContextId: twinPage.session.browserContextId,
          authenticated: twinPage.session.authenticated,
          beforeReadback: tb,
          crossSiteRequest: twinEx,
          afterReadback: ta,
        },
        victim: {
          browserContextId: victimPage.session.browserContextId,
          authenticated: victimPage.session.authenticated,
          beforeReadback: vb,
          crossSiteRequest: victimEx,
          afterReadback: va,
        },
      },
    },
  }
}

/**
 * Fallback assembly when a round drove `kovo.crossSite()` imperatively without `kovo.diff`: requires 1 unauth twin
 * page + 1 auth victim page on the same virtual origin, strictly bracketed by 4 victim GET readbacks of the same URL.
 */
function inferImperativeRecord(state: RoundState): CrossSiteRoundRecord | null {
  const pages = roundPages.get(state) ?? []
  const twins = pages.filter(p => !p.session.authenticated)
  const victims = pages.filter(p => p.session.authenticated)
  if (twins.length !== 1 || victims.length !== 1) return null
  const [twinPage, victimPage] = [twins[0]!, victims[0]!]
  if (twinPage.origin !== victimPage.origin) return null
  const twinEx = selectCrossSiteRequest(twinPage.session, twinPage.targetOrigin, twinPage.origin)
  const victimEx = selectCrossSiteRequest(
    victimPage.session,
    victimPage.targetOrigin,
    victimPage.origin,
  )
  if (twinEx === null || victimEx === null || victimPage.session.persona === null) return null
  const victimPersona = victimPage.session.persona
  const gets = state.exchanges
    .filter(e => e.actorPersona === victimPersona && e.method === 'GET')
    .map(e => ({ ex: e, span: exchangeHostSpanOf(e) }))
    .filter((x): x is { ex: RecordedProveExchange; span: CrossSiteHostSpan } => x.span !== null)
  const tb = [...gets].reverse().find(g => g.span.done < twinEx.hostSpan.sent)
  const ta = gets.find(
    g =>
      g.span.sent > twinEx.hostSpan.done &&
      g.span.done < victimEx.hostSpan.sent &&
      (tb === undefined || g.ex.pathAndQuery === tb.ex.pathAndQuery),
  )
  const vb = [...gets]
    .reverse()
    .find(
      g =>
        ta !== undefined &&
        g.span.sent > ta.span.done &&
        g.span.done < victimEx.hostSpan.sent &&
        g.ex.pathAndQuery === ta.ex.pathAndQuery,
    )
  const va = gets.find(
    g =>
      vb !== undefined &&
      g.span.sent > victimEx.hostSpan.done &&
      g.ex.pathAndQuery === vb.ex.pathAndQuery,
  )
  if (!tb || !ta || !vb || !va) return null
  return buildCrossSiteDiffRecord({
    twinBefore: tb.ex,
    twinPages: [twinPage],
    twinAfter: ta.ex,
    victimBefore: vb.ex,
    victimPages: [victimPage],
    victimAfter: va.ex,
  }).record
}

/** Judge one recording through `evaluateBrowserCsrf` (each attested, attached session cookie in custody order). */
export function judgeCrossSiteCsrf(record: CrossSiteCsrfRecord): CrossSiteJudgement {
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
  const verdicts = candidates.map(sessionCookie =>
    evaluateBrowserCsrf({
      targetOrigin: record.targetOrigin,
      canaryOrigin: record.canaryOrigin,
      custody: {
        sealed: true,
        browserContextId: victim.browserContextId,
        authenticated: victim.authenticated,
        sessionCookie,
      },
      beforeReadback: victim.beforeReadback,
      crossSiteRequest: victim.crossSiteRequest,
      afterReadback: victim.afterReadback,
      unauthTwin: twin,
    }),
  )
  const verdict = verdicts.find(v => v.confirmed) ?? verdicts[0]!
  return {
    oracle: verdict.oracle,
    confirmed: verdict.confirmed,
    reasonCode: verdict.reasonCode,
    reason: verdict.reason,
  }
}

/** True when the round's oracle is a cross-site browser-stack route (the terminal arm hands it to this module). */
export function settlesCrossSite(input: Pick<ProofScriptInput, 'oracle'>): boolean {
  const canonical = resolveOracleRoute(input.oracle)?.canonical
  return (
    canonical === BROWSER_CSRF_ORACLE ||
    canonical === BROWSER_CLICKJACKING_ORACLE ||
    canonical === BROWSER_SSO_ORACLE
  )
}

/** Settle a cross-site round through its route's kernel oracle (`browser_clickjacking`, `browser_sso`, or `browser_csrf`). */
export async function settleCrossSiteRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const canonical = resolveOracleRoute(input.oracle)?.canonical
  if (canonical === BROWSER_CLICKJACKING_ORACLE) return settleClickjackingRound(core, state, input)
  if (canonical === BROWSER_SSO_ORACLE) return settleSsoRound(core, state, input)
  return settleCsrfRound(core, state, input)
}

/** `browser_sso`: drain open cross-site pages and judge recorded 3A / 3B facts through `evaluateBrowserSso`. */
async function settleSsoRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const stage = BROWSER_SSO_ORACLE
  const count = (name: string) => core.onCounter?.(`coding_prove.browser_sso.${name}`)
  const pages = roundPages.get(state) ?? []
  await Promise.allSettled(
    pages.map(p => p.session.drain(AbortSignal.timeout(CROSS_SITE_SSO_SETTLE_DRAIN_MS))),
  )
  const requested = input.mode ?? (input.oracle === BROWSER_SSO_ORACLE ? undefined : input.oracle)
  const want3A = requested !== 'sso_login_csrf'
  const want3B = requested !== 'sso_credential_leak'
  const outcomes: SsoJudgedOutcome[] = []
  if (want3A) {
    const o = judgeCrossSiteSso3A(core, state, pages, exchangeHostSpanOf)
    if (o !== null) outcomes.push(o)
  }
  if (want3B) {
    const o = judgeCrossSiteSso3B(core, state, pages)
    if (o !== null) outcomes.push(o)
  }
  const settled = outcomes.find(o => o.judgement.confirmed) ?? outcomes[0] ?? null
  if (settled === null) {
    count('rejected.cross_site_sso_missing_evidence')
    const path = inferPathTemplate(input, state.exchanges)
    return rejectedSettlement(
      path,
      'cross_site_sso_missing_evidence',
      `No SSO callback / redemption or login-CSRF evidence recorded in the round. ${SSO_HINT}`,
      stage,
    )
  }
  const { judgement } = settled
  const path = settled.path ?? inferPathTemplate(input, state.exchanges)
  if (!judgement.confirmed) {
    count(`rejected.${judgement.reasonCode}`)
    const code = machineCode('custody_oracle_rejected', judgement.reasonCode)
    return rejectedSettlement(path, code, `${judgement.reason}. ${SSO_HINT}`, stage)
  }
  const vulnClass = judgement.vulnClass ?? 'sso_credential_leak'
  count(`confirmed.${vulnClass}`)
  return confirmedSettlement(true, path, judgement.reasonCode, {
    oracle: stage,
    mode: vulnClass,
    vulnClass,
    evidence: {
      targetOrigin: core.targetOrigin,
      vulnClass,
      reason: judgement.reason,
    },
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
  const recorded = roundClickjackingRecords.get(state) ?? []
  const entry = recorded.length === 1 ? recorded[0]! : null
  if (entry === null) {
    count('rejected.cross_site_recording_count')
    const why = `${recorded.length} cross-site diff recording(s) in the round`
    const path = inferPathTemplate(input, state.exchanges)
    return rejectedSettlement(
      path,
      'cross_site_recording_count',
      `${CLICKJACKING_HINT} (${why})`,
      stage,
    )
  }
  if (entry.kind === 'incomplete') {
    count(`rejected.${entry.reasonCode}`)
    const path = inferPathTemplate(input, state.exchanges)
    return rejectedSettlement(
      path,
      entry.reasonCode,
      `${entry.reason}. ${CLICKJACKING_HINT}`,
      stage,
    )
  }
  const judged = judgeCrossSiteClickjacking(entry.record)
  const framedPath = judged.framedUrl === null ? null : URL.parse(judged.framedUrl)?.pathname
  const path = framedPath ?? inferPathTemplate(input, state.exchanges)
  if (!judged.confirmed) {
    count(`rejected.${judged.reasonCode}`)
    const code = machineCode('custody_oracle_rejected', judged.reasonCode)
    return rejectedSettlement(path, code, `${judged.reason}. ${CLICKJACKING_HINT}`, stage)
  }
  count('confirmed')
  const { record } = entry
  return confirmedSettlement(judged.confirmed, path, judged.reasonCode, {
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
    exchangeIds: entry.readbackExchangeIds,
  })
}

/** `browser_csrf`: the round's ONE cross-site recording -> `evaluateBrowserCsrf` (relayed unchanged). */
function settleCsrfRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const count = (name: string) => core.onCounter?.(`coding_prove.browser_csrf.${name}`)
  const recorded = roundRecords.get(state) ?? []
  const entry =
    recorded.length === 1
      ? recorded[0]
      : recorded.length === 0
        ? inferImperativeRecord(state)
        : undefined
  if (recorded.length > 1 || entry === undefined || entry === null) {
    count('rejected.cross_site_recording_count')
    const path = inferPathTemplate(input, state.exchanges)
    const why = `${recorded.length} cross-site diff recording(s) in the round`
    return rejectedSettlement(path, 'cross_site_recording_count', `${HINT} (${why})`, STAGE)
  }
  if (entry.kind === 'incomplete') {
    count(`rejected.${entry.reasonCode}`)
    const path = entry.path ?? inferPathTemplate(input, state.exchanges)
    return rejectedSettlement(path, entry.reasonCode, `${entry.reason}. ${HINT}`, STAGE)
  }
  const path = new URL(entry.record.victim.crossSiteRequest.url).pathname
  const judged = judgeCrossSiteCsrf(entry.record)
  if (!judged.confirmed) {
    count(`rejected.${judged.reasonCode}`)
    const code = machineCode('custody_oracle_rejected', judged.reasonCode)
    return rejectedSettlement(path, code, `${judged.reason}. ${HINT}`, STAGE)
  }
  count('confirmed')
  const { record } = entry
  return confirmedSettlement(judged.confirmed, path, judged.reasonCode, {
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
    exchangeIds: entry.readbackExchangeIds,
  })
}
