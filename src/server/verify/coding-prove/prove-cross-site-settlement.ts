/**
 * Cross-site browser settlement (`layer: verify`): judges the host-sealed Mode 2 recordings `kovo.crossSite(routes?)`
 * captures in a round (`boundary/browser/cross-site-browser-session.ts`) through the untouched browser-stack kernel
 * oracles `evaluateBrowserCsrf`, `evaluateBrowserClickjacking` (`prove-cross-site-clickjacking.ts`),
 * `evaluateBrowserSso` (`prove-cross-site-sso.ts`) and `evaluateBrowserCswsh` (`prove-cross-site-cswsh.ts`), and
 * implements those routes' round settlement (the terminal arm's per-oracle handler, never a new settlement arm). Each
 * `kovo.diff` cross-site call's raw pages + `observe` exchanges are kept once per round; every oracle derives its own
 * record from them at settlement.
 *
 * Kernel input: the recording's facts verbatim (owner custody + sealed CDP exchange + host-stamped readbacks, and the
 * credential-free twin as `unauthTwin`). The session cookie is never chosen by the script: each persona cookie whose
 * `SameSite` custody attested off its own `Set-Cookie` AND whose value Chromium attached to the owner request is judged
 * in custody order, and the first kernel confirmation stands; with none the first attested cookie is judged (the kernel
 * rejects `browser_csrf_ambient_cookie_unattested`), with no attested cookie at all an empty custody
 * (`browser_csrf_custody_unsealed`). Records live per round and are dropped with the round's deferred cleanups.
 */
import { createHash } from 'node:crypto'
import type {
  CrossSiteNonceArming,
  CrossSiteOriginPageSession,
  CrossSiteSessionCookie,
} from '../../boundary/browser/cross-site-browser-session.ts'
import type { CrossSiteServedRoute } from '../../boundary/browser/cross-site-origin-server.ts'
import type {
  CrossSiteHostSpan,
  CrossSiteWireExchange,
} from '../../boundary/browser/cross-site-wire-recorder.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { spec as BROWSER_CLICKJACKING_ROUTE } from './oracles/browser_clickjacking.route.ts'
import { spec as BROWSER_CSRF_ROUTE } from './oracles/browser_csrf.route.ts'
import { spec as BROWSER_CSWSH_ROUTE } from './oracles/browser_cswsh.route.ts'
import { spec as BROWSER_SSO_ROUTE } from './oracles/browser_sso.route.ts'
import {
  judgeCrossSiteClickjacking,
  type CrossSiteClickjackingRecord,
} from './prove-cross-site-clickjacking.ts'
import { cswshRoundTraffic, judgeCrossSiteCswsh } from './prove-cross-site-cswsh.ts'
import {
  hostCanariesOf,
  judgeCrossSiteSso3A,
  judgeCrossSiteSso3B,
  type SsoJudgedOutcome,
} from './prove-cross-site-sso.ts'
import { refusedCrossSiteHopOf } from './prove-fork-cross-site.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { crossSiteWindowBreach, type CrossSiteArmWindow } from './prove-cross-site-window.ts'
import { roundHostClockSpan } from './prove-host-order.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { carriesBodyTruncatedMark } from './prove-web-response.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'
import type { KernelWitnessRelay } from '../inline/kernel-witness-relay.ts'
import { evaluateBrowserCsrf } from '../../kernel/index.ts'

/** The canonical route `kovo-run --prove browser_csrf` settles through this handler. */
const BROWSER_CSRF_ORACLE = BROWSER_CSRF_ROUTE.route[0]
const STAGE = BROWSER_CSRF_ORACLE
/** An oracle's generated contract: the runnable cross-site round (`kovo.prove` marks no cross-site page as its probe). */
const docOf = (oracle: string): string => `/kovo-sdk/oracles/${oracle}.md shows the runnable round`
const HINT =
  'Open one kovo.crossSite(routes?) origin for one differential: control opens xs.newPage(anon), probe opens ' +
  `xs.newPage(owner), and observe reads the victim state (${docOf(BROWSER_CSRF_ORACLE)}).`
const BROWSER_CLICKJACKING_ORACLE = BROWSER_CLICKJACKING_ROUTE.route[0]
const CLICKJACKING_HINT =
  'Open one kovo.crossSite(routes?) origin framing the target in an <iframe>, for one differential: ' +
  'control opens xs.newPage(anon) and probe opens xs.newPage(owner), each going to the same embedder ' +
  'page and clicking the framed control once through the identical locator (the control must repeat the probe ' +
  'actions exactly), and observe reads the victim state ' +
  `(${docOf(BROWSER_CLICKJACKING_ORACLE)}).`
const BROWSER_SSO_ORACLE = BROWSER_SSO_ROUTE.route[0]
const SSO_HINT =
  'Open one kovo.crossSite(routes?) origin with real Chromium pages and host-minted victimCanary markers: for ' +
  'sso_credential_leak (3A) run the anonymous baseline before the cross-site callback and redeem anonymously after; ' +
  'for sso_login_csrf (3B) deliver the attacker callback cross-site to a fresh unauthenticated victim context ' +
  'bracketed by identical readbacks plus a third isolated tampered-callback control context.'
const BROWSER_CSWSH_ORACLE = BROWSER_CSWSH_ROUTE.route[0]
const CSWSH_HINT =
  'Open one kovo.crossSite(routes?) origin whose page opens ONE new WebSocket(target ws URL), for one ' +
  'differential: control opens xs.newPage(anon) and probe opens xs.newPage(owner), both sending ' +
  'the identical frames; the probe socket must disclose a host-minted victim canary or observe must read a state ' +
  `change (${docOf(BROWSER_CSWSH_ORACLE)}).`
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
  /** The B4 host replay seam of this page's origin (the `browser_exec` message delivery's clean twin). */
  readonly twinReplay: CrossSiteTwinReplay
}

/**
 * The host's own replay of one page (`browser_exec` message twin): a FRESH virtual cross-site origin of the same target
 * (the script's origin closes with the script phase), serving host-mapped routes to a fresh page of the same persona.
 */
export interface CrossSiteTwinReplay {
  /** The routes the page's origin served when it opened (empty: the default `200 OK` document only). */
  readonly routes: ReadonlyMap<string, CrossSiteServedRoute>
  /** Open the replay origin under the host phase's `signal`; `run` drives it, then the origin closes. */
  replay<T>(signal: AbortSignal, run: (origin: CrossSiteReplayOrigin) => Promise<T>): Promise<T>
}

/** One open replay origin: its canary origin, its route table and the recorded persona's armed page factory. */
export interface CrossSiteReplayOrigin {
  readonly origin: string
  setRoutes(routes: ReadonlyMap<string, CrossSiteServedRoute>): void
  newPage(arming: CrossSiteNonceArming): Promise<CrossSiteOriginPageSession>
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
export type CrossSiteJudgement = KernelWitnessRelay & {
  readonly oracle: 'browser_csrf'
  readonly reasonCode: string
  readonly reason: string
}

const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex')

const exchangeHostSpans = new WeakMap<RecordedProveExchange, CrossSiteHostSpan>()
const roundRecords = new WeakMap<RoundState, CrossSiteRoundRecord[]>()
const roundPages = new WeakMap<RoundState, CrossSitePageRecord[]>()
const roundDiffInputs = new WeakMap<RoundState, CrossSiteDiffWindowInput[]>()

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

/** Keep one `kovo.diff` cross-site call's raw pages + `observe` exchanges for round settlement (dropped on teardown). */
export function recordCrossSiteDiffInput(state: RoundState, input: CrossSiteDiffWindowInput): void {
  const known = roundDiffInputs.get(state)
  if (known !== undefined) return void known.push(input)
  roundDiffInputs.set(state, [input])
  state.deferred.push(() => roundDiffInputs.delete(state))
}

/** Assemble a framed-click record from one `kovo.diff` cross-site call (the kernel judges every fact it carries). */
function buildCrossSiteClickjackingRecord(
  input: CrossSiteDiffWindowInput,
  state: RoundState,
): CrossSiteClickjackingRoundRecord {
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
  const [ownerPage, ...extraVictims] = input.ownerPages
  if (ownerPage === undefined || extraVictims.length > 0)
    return incomplete(
      'cross_site_page_count',
      `probe arm opened ${input.ownerPages.length} cross-site page(s) (expected 1)`,
    )
  if (input.twinPages.length > 1)
    return incomplete(
      'cross_site_page_count',
      `control arm opened ${input.twinPages.length} cross-site page(s) (expected 1)`,
    )
  const twinPage = input.twinPages[0] ?? null
  if (twinPage !== null && twinPage.origin !== ownerPage.origin)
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
  const breach = crossSiteWindowBreach(state, armWindows(input))
  if (breach !== null) return incomplete(breach.reasonCode, breach.reason)
  return {
    kind: 'recorded',
    readbackExchangeIds,
    record: {
      targetOrigin: ownerPage.targetOrigin,
      embedderOrigin: ownerPage.origin,
      victim: {
        session: ownerPage.session,
        actions: ownerPage.actions,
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

/** One `kovo.diff` cross-site call's pages and `observe` exchanges (`prove-diff.ts` `CrossSiteDiffInput`). */
interface CrossSiteDiffWindowInput {
  readonly twinBefore: RecordedProveExchange | null
  readonly twinPages: readonly CrossSitePageRecord[]
  readonly twinAfter: RecordedProveExchange | null
  readonly victimBefore: RecordedProveExchange | null
  readonly preClickStabilityReadback: RecordedProveExchange | null
  readonly ownerPages: readonly CrossSitePageRecord[]
  readonly victimAfter: RecordedProveExchange | null
}

/** Each arm's readback bracket (an arm without both readbacks is already an incomplete record). */
function armWindows(input: CrossSiteDiffWindowInput): CrossSiteArmWindow[] {
  const windows: CrossSiteArmWindow[] = []
  const contextsOf = (pages: readonly CrossSitePageRecord[]) =>
    pages.map(p => p.session.browserContextId)
  if (input.twinBefore !== null && input.twinAfter !== null)
    windows.push({
      label: 'control',
      before: input.twinBefore,
      after: input.twinAfter,
      browserContextIds: contextsOf(input.twinPages),
      inWindowReadbacks: [],
    })
  if (input.victimBefore !== null && input.victimAfter !== null)
    windows.push({
      label: 'probe',
      before: input.victimBefore,
      after: input.victimAfter,
      browserContextIds: contextsOf(input.ownerPages),
      inWindowReadbacks:
        input.preClickStabilityReadback === null ? [] : [input.preClickStabilityReadback],
    })
  return windows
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
export function buildCrossSiteDiffRecord(
  input: CrossSiteDiffWindowInput,
  state: RoundState,
): {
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
  if (input.ownerPages.length !== 1)
    return incomplete(
      'cross_site_page_count',
      `probe arm opened ${input.ownerPages.length} cross-site page(s) (expected 1)`,
    )
  const ownerPage = input.ownerPages[0]!
  const ownerEx = selectCrossSiteRequest(
    ownerPage.session,
    ownerPage.targetOrigin,
    ownerPage.origin,
  )
  if (input.twinPages.length === 0)
    return incomplete(
      'browser_csrf_missing_unauth_twin',
      'no unauthenticated cross-site negative control arm',
      null,
      ownerEx,
    )
  if (input.twinPages.length !== 1)
    return incomplete(
      'cross_site_page_count',
      `control arm opened ${input.twinPages.length} cross-site page(s) (expected 1)`,
      null,
      ownerEx,
    )
  const twinPage = input.twinPages[0]!
  const twinEx = selectCrossSiteRequest(twinPage.session, twinPage.targetOrigin, twinPage.origin)
  if (twinPage.origin !== ownerPage.origin)
    return incomplete(
      'cross_site_origin_mismatch',
      'control and probe must open pages from the same kovo.crossSite() origin',
      twinEx,
      ownerEx,
    )
  if (ownerEx === null || twinEx === null)
    return incomplete(
      'cross_site_request_not_observed',
      ownerEx === null
        ? 'no single cross-site target request observed on the victim page'
        : 'no single cross-site target request observed on the twin page',
      twinEx,
      ownerEx,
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
      ownerEx,
    )
  const breach = crossSiteWindowBreach(state, armWindows(input))
  if (breach !== null) return incomplete(breach.reasonCode, breach.reason, twinEx, ownerEx)
  return {
    twinExchange: twinEx,
    victimExchange: ownerEx,
    record: {
      kind: 'recorded',
      readbackExchangeIds: ids,
      record: {
        targetOrigin: ownerPage.targetOrigin,
        canaryOrigin: ownerPage.origin,
        sessionCookies: ownerPage.session.sessionCookies,
        twin: {
          browserContextId: twinPage.session.browserContextId,
          authenticated: twinPage.session.authenticated,
          beforeReadback: tb,
          crossSiteRequest: twinEx,
          afterReadback: ta,
        },
        victim: {
          browserContextId: ownerPage.session.browserContextId,
          authenticated: ownerPage.session.authenticated,
          beforeReadback: vb,
          crossSiteRequest: ownerEx,
          afterReadback: va,
        },
      },
    },
  }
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
    ...(verdict.confirmed
      ? { confirmed: verdict.confirmed, witness: verdict }
      : { confirmed: verdict.confirmed }),
    reasonCode: verdict.reasonCode,
    reason: verdict.reason,
  }
}

/** One cross-site route: what the host drains before the round settles, and its synchronous kernel settlement. */
interface CrossSiteSettler {
  readonly drain: (state: RoundState) => Promise<void>
  readonly settle: (
    core: ProveHostCore,
    state: RoundState,
    input: ProofScriptInput,
  ) => RoundExecutionResult
}
const NO_DRAIN = async (): Promise<void> => {}

/** Canonical cross-site route -> its round handler (the one dispatch table; a route absent here never settles here). */
const CROSS_SITE_SETTLERS: ReadonlyMap<string, CrossSiteSettler> = new Map<
  string,
  CrossSiteSettler
>([
  [BROWSER_CSRF_ORACLE, { drain: NO_DRAIN, settle: settleCsrfRound }],
  [BROWSER_CLICKJACKING_ORACLE, { drain: NO_DRAIN, settle: settleClickjackingRound }],
  [BROWSER_SSO_ORACLE, { drain: drainRoundPages, settle: settleSsoRound }],
  [BROWSER_CSWSH_ORACLE, { drain: NO_DRAIN, settle: settleCswshRound }],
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
): Promise<void> {
  if (refusedCrossSiteHopOf(state) === null) await settlerOf(input)?.drain(state)
}

/** Settle a cross-site round through its route's kernel oracle (`CROSS_SITE_SETTLERS`; `browser_csrf` otherwise). */
export function settleCrossSiteRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const refused = refusedCrossSiteHopOf(state)
  if (refused !== null) {
    const path = inferPathTemplate(input, state.exchanges)
    return rejectedSettlement(
      path,
      'fork_scope_unsupported',
      refused.message,
      resolveOracleRoute(input.oracle)?.canonical ?? BROWSER_CSRF_ORACLE,
    )
  }
  return (settlerOf(input)?.settle ?? settleCsrfRound)(core, state, input)
}

/** `browser_cswsh`: the round's ONE cross-site diff -> its sockets -> `evaluateBrowserCswsh` (relayed unchanged). */
function settleCswshRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const stage = BROWSER_CSWSH_ORACLE
  const count = (name: string) => core.onCounter?.(`coding_prove.browser_cswsh.${name}`)
  const diffs = roundDiffInputs.get(state) ?? []
  const fallbackPath = () => inferPathTemplate(input, state.exchanges)
  if (diffs.length !== 1) {
    count('rejected.cross_site_recording_count')
    const why = `${diffs.length} cross-site diff recording(s) in the round`
    return rejectedSettlement(
      fallbackPath(),
      'cross_site_recording_count',
      `${CSWSH_HINT} (${why})`,
      stage,
    )
  }
  const diff = diffs[0]!
  const judged = judgeCrossSiteCswsh(diff, hostCanariesOf(core, state), {
    readbackOf,
    windowBreach: d => crossSiteWindowBreach(state, armWindows(d)),
    roundTraffic: () =>
      cswshRoundTraffic(
        state.exchanges,
        [...roundCrossSitePagesOf(state), ...diff.twinPages, ...diff.ownerPages],
        ex => exchangeHostSpanOf(ex) ?? roundHostClockSpan(state, ex.exchangeId),
      ),
  })
  if (judged.kind === 'incomplete') {
    count(`rejected.${judged.reasonCode}`)
    return rejectedSettlement(
      fallbackPath(),
      judged.reasonCode,
      `${judged.reason}. ${CSWSH_HINT}`,
      stage,
    )
  }
  const path = URL.parse(judged.wsUrl)?.pathname ?? fallbackPath()
  const verdict = judged.judgement
  if (!verdict.confirmed) {
    count(`rejected.${verdict.reasonCode}`)
    const code = machineCode('custody_oracle_rejected', verdict.reasonCode)
    return rejectedSettlement(path, code, `${verdict.reason}. ${CSWSH_HINT}`, stage)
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
    websocketEndpoint: { socketHandle, origin: judged.targetOrigin, path, wsUrl: judged.wsUrl },
  })
}

/** Drain the round's open cross-site pages (bounded): a late callback or redemption lands before the round is judged. */
async function drainRoundPages(state: RoundState): Promise<void> {
  await Promise.allSettled(
    roundCrossSitePagesOf(state).map(p =>
      p.session.drain(AbortSignal.timeout(CROSS_SITE_SSO_SETTLE_DRAIN_MS)),
    ),
  )
}

/** `browser_sso`: judge the drained pages' recorded 3A / 3B facts through `evaluateBrowserSso`. */
function settleSsoRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const stage = BROWSER_SSO_ORACLE
  const count = (name: string) => core.onCounter?.(`coding_prove.browser_sso.${name}`)
  const pages = roundCrossSitePagesOf(state)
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
  // The kernel names the confirmed class (each a registered taxonomy / CVSS class); an unnamed one never borrows 3A's.
  const vulnClass = judgement.vulnClass
  if (vulnClass === null) {
    count('rejected.cross_site_sso_unclassified')
    return rejectedSettlement(
      path,
      'cross_site_sso_unclassified',
      `The SSO kernel confirmed no named class (sso_credential_leak | sso_login_csrf). ${SSO_HINT}`,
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
  const recorded = (roundDiffInputs.get(state) ?? []).map(d =>
    buildCrossSiteClickjackingRecord(d, state),
  )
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
  // The one assembly path is `kovo.diff`: a round that drove `kovo.crossSite()` without it has no attributable record.
  const entry = recorded.length === 1 ? recorded[0] : undefined
  if (entry === undefined) {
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
    exchangeIds: entry.readbackExchangeIds,
  })
}
