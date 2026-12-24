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
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { spec as BROWSER_CLICKJACKING_ROUTE } from './oracles/browser_clickjacking.route.ts'
import { spec as BROWSER_CSRF_ROUTE } from './oracles/browser_csrf.route.ts'
import { spec as BROWSER_CSWSH_ROUTE } from './oracles/browser_cswsh.route.ts'
import { spec as BROWSER_SSO_ROUTE } from './oracles/browser_sso.route.ts'
import { judgeCrossSiteClickjacking } from './prove-cross-site-clickjacking.ts'
import { cswshRoundTraffic, judgeCrossSiteCswsh } from './prove-cross-site-cswsh.ts'
import {
  armWindows,
  buildCrossSiteClickjackingRecord,
  readbackOf,
} from './prove-cross-site-record-assembly.ts'
import {
  exchangeHostSpanOf,
  roundCrossSiteDiffInputsOf,
  roundCrossSitePagesOf,
  roundCrossSiteRecordsOf,
  type CrossSiteCsrfRecord,
} from './prove-cross-site-round-records.ts'
import {
  hostCanariesOf,
  judgeCrossSiteSso3A,
  judgeCrossSiteSso3B,
  type SsoJudgedOutcome,
} from './prove-cross-site-sso.ts'
import { refusedCrossSiteHopOf } from './prove-fork-cross-site.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { crossSiteWindowBreach } from './prove-cross-site-window.ts'
import { roundHostClockSpan } from './prove-host-order.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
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

/** The host's judgement of one recording (the kernel's oracle / code / reason, relayed unchanged). */
export type CrossSiteJudgement = KernelWitnessRelay & {
  readonly oracle: 'browser_csrf'
  readonly reasonCode: string
  readonly reason: string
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
  const diffs = roundCrossSiteDiffInputsOf(state)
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
  const recorded = roundCrossSiteDiffInputsOf(state).map(d =>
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
  const recorded = roundCrossSiteRecordsOf(state)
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
