/**
 * Cross-site browser settlement (`layer: verify`): the host-sealed Mode 2 recordings `kovo.crossSite()` takes in a round
 * (`boundary/browser/cross-site-csrf.ts`) judged by the untouched browser-stack kernel oracle `evaluateBrowserCsrf`, and
 * the `browser_csrf` route's round settlement (the terminal arm's per-oracle handler, never a new arm).
 *
 * Kernel input: the recording's facts verbatim (victim custody + sealed CDP exchange + host-stamped readbacks, and the
 * credential-free twin as `unauthTwin`). The session cookie is never chosen by the script: each persona cookie whose
 * `SameSite` custody attested off its own `Set-Cookie` AND whose value Chromium attached to the victim request is judged
 * in custody order, and the first kernel confirmation stands; with none the first attested cookie is judged (the kernel
 * rejects `browser_csrf_ambient_cookie_unattested`), with no attested cookie at all an empty custody
 * (`browser_csrf_custody_unsealed`). Records live per round and are
 * dropped with the round's deferred cleanups.
 */
import { evaluateBrowserCsrf } from '../../kernel/oracles/browser-csrf.ts'
import type { CrossSiteCsrfRecord } from '../../boundary/browser/cross-site-csrf.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { spec as BROWSER_CSRF_ROUTE } from './oracles/browser_csrf.route.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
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
  'Call kovo.crossSite({ victim, method, url, form?, read }) exactly once: the host forges the request from a real ' +
  'cross-site page as the victim and as a cookie-less twin, reading `read` as the victim before and after each.'

/** One `kovo.crossSite()` recording plus the round exchanges its readbacks rode. */
export interface CrossSiteRoundRecord {
  readonly record: CrossSiteCsrfRecord
  readonly readbackExchangeIds: readonly string[]
}

/** The host's judgement of one recording (the kernel's oracle / code / reason, relayed unchanged). */
export interface CrossSiteJudgement {
  readonly oracle: 'browser_csrf'
  readonly confirmed: boolean
  readonly reasonCode: string
  readonly reason: string
}

const roundRecords = new WeakMap<RoundState, CrossSiteRoundRecord[]>()

/** Keep one recording for the round's settlement; the round's deferred cleanups drop the ledger. */
export function recordCrossSiteRound(state: RoundState, entry: CrossSiteRoundRecord): void {
  const known = roundRecords.get(state)
  if (known !== undefined) return void known.push(entry)
  roundRecords.set(state, [entry])
  state.deferred.push(() => roundRecords.delete(state))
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
  // None rode: the first attested cookie is judged (the kernel names it unattested), else an empty custody.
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

/** True when the round's oracle is the `browser_csrf` route (the terminal arm hands it to this module). */
export function settlesCrossSite(input: Pick<ProofScriptInput, 'oracle'>): boolean {
  return resolveOracleRoute(input.oracle)?.canonical === BROWSER_CSRF_ORACLE
}

/** `browser_csrf`: the round's ONE `kovo.crossSite()` recording -> `evaluateBrowserCsrf` (relayed unchanged). */
export function settleCrossSiteRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const count = (name: string) => core.onCounter?.(`coding_prove.browser_csrf.${name}`)
  const records = roundRecords.get(state) ?? []
  const entry = records[0]
  const path =
    entry === undefined
      ? inferPathTemplate(input, state.exchanges)
      : new URL(entry.record.victim.crossSiteRequest.url).pathname
  if (entry === undefined || records.length !== 1) {
    count('rejected.cross_site_recording_count')
    const why = `${records.length} kovo.crossSite() recordings in the round`
    return rejectedSettlement(path, 'cross_site_recording_count', `${HINT} (${why})`, STAGE)
  }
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
