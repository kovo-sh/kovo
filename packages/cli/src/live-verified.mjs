// The findings Kovo saw on the running app and then judged (`Tier 2 — Live Verified`), as the server lists them for the
// dashboard. They are never part of the SARIF gate or the exit code, so whatever the server answers here, a scan keeps its result.
import { LEVEL_NAMES, LIVE_VERIFIED, LIVE_VERIFIED_MEANS } from './finding-levels.mjs'
import { redactText, redactUrl } from './fix-prompt.mjs'
import { rpcCall } from './rpc.mjs'
import { CliError } from './util.mjs'

/**
 * One finding, in the shape `findingDetail` gives a proved one. It has no severity: the dashboard gives it none either.
 * @typedef {{ id: string, runId: string, level: 'tier_2_live_verified', title: string, severity: null, status: 'live_verified',
 *   disposition: 'live_verified', category: string | null, cwe: string | null, origin: string, endpoint: string,
 *   reason: string | null, counterevidence: string | null, remediation: string | null,
 *   codeLocations: { file: string, startLine: number, endLine: number }[], curl: string | null,
 *   reproduction: import('./report-steps.mjs').ReproductionSteps | null, replayable: false }} LiveVerifiedFinding
 *   `reason`, `remediation`, `reproduction`: null when the server gave none (an older one)
 * @typedef {{ kind: 'given', findings: LiveVerifiedFinding[], sourceOnly: number }
 *   | { kind: 'not_given', reason: string, hint: string | null, count: number | null }} LiveVerifiedRead
 *   `sourceOnly`: how many findings rest on the source alone. `count`: how many there are, null when the server does not say.
 *   `hint`: what the failed request itself says to do about it.
 */

const whole = value => redactText(value, { max: Number.POSITIVE_INFINITY })
const orNull = value => (value ? whole(value) : null)

/** @returns {LiveVerifiedFinding} */
function findingOf(row, writeUp, runId) {
  // `*`: the lead names no method.
  const route = `${row.method === '*' ? '' : `${row.method} `}${row.origin}${row.pathTemplate}`
  const steps = writeUp?.reproduction ?? null
  return {
    id: String(row.assessmentId),
    runId,
    level: 'tier_2_live_verified',
    title: whole(writeUp?.title ?? `${row.vulnClass} on ${row.operationKey}`).replace(/\s+/g, ' '),
    severity: null,
    status: 'live_verified',
    disposition: 'live_verified',
    category: writeUp?.className ?? row.vulnClass ?? null,
    cwe: writeUp?.cwe ?? null,
    origin: redactUrl(row.origin),
    endpoint: redactUrl(route),
    reason: orNull(writeUp?.reason),
    counterevidence: orNull(row.steelmanDefense),
    remediation: orNull(writeUp?.fix),
    codeLocations: (Array.isArray(row.citedSpans) ? row.citedSpans : [])
      .map(({ path, startLine, endLine }) => ({ file: path, startLine, endLine })),
    curl: steps?.kind === 'steps' ? whole(steps.script) : null,
    reproduction: steps,
    replayable: false,
  }
}

/**
 * Never throws for what the server answers or does not: a caller has the proved findings by then and must still report them.
 * @param {any} runData the run's `runData`, which counts these findings also where the list fails
 * @returns {Promise<LiveVerifiedRead>}
 */
export async function readLiveVerified(ctx, conn, runId, runData) {
  const counted = runData?.reviewedLeads?.judged
  const notGiven = (reason, hint = null) => ({
    kind: /** @type {const} */ ('not_given'), reason, hint, count: Number.isSafeInteger(counted) && counted >= 0 ? counted : null,
  })
  try {
    const got = await rpcCall(ctx, conn, 'listVerificationLeadsAction', { runId, includeWriteUps: true })
    const sourceOnly = got?.tierCounts?.tier3SourceEvidenced
    if (!Array.isArray(got?.judgedAssessments) || !Number.isSafeInteger(sourceOnly)) return notGiven('The server gave no list.')
    const writeUps = new Map((got.judgedWriteUps ?? []).map(w => [w.assessmentId, w]))
    const findings = got.judgedAssessments.map(row => findingOf(row, writeUps.get(row.assessmentId), runId))
    return { kind: 'given', findings, sourceOnly }
  } catch (error) {
    if (!(error instanceof CliError)) throw error
    return notGiven(redactText(error.message), error.hint ?? null)
  }
}

/** How many there are, null when the server does not say. @param {LiveVerifiedRead} live */
export const liveVerifiedCount = live => (live.kind === 'given' ? live.findings.length : live.count)

/** What an answer to the agent holds of them: enough to tell the user; the report has the rest. @param {LiveVerifiedRead} live */
export function liveVerifiedSummary(live) {
  const head = { kind: live.kind, level: LIVE_VERIFIED, meaning: LIVE_VERIFIED_MEANS }
  if (live.kind === 'not_given') return { ...head, count: live.count, reason: live.reason }
  const findings = live.findings.map(({ id, title, category, cwe, endpoint, reason, codeLocations }) => ({
    id, title, category, cwe, endpoint, reason, source: codeLocations.map(({ file, startLine }) => `${file}:${startLine}`),
  }))
  return { ...head, count: findings.length, findings }
}

/** Findings that rest on the source alone: a number, and the dashboard has them. @param {LiveVerifiedRead} live */
export const sourceOnlySummary = live =>
  ({ level: LEVEL_NAMES.tier_3_source_evidenced, count: live.kind === 'given' ? live.sourceOnly : null })

/**
 * What the agent tells the user of them; `''` when the server says there are none.
 * @param {LiveVerifiedRead} live @param {string} where the field of the envelope that lists them
 */
export function liveVerifiedSentence(live, where) {
  const count = liveVerifiedCount(live)
  if (count === 0) return ''
  const seen = 'seen on the running app and judged a fault by a second look, but not proven'
  if (live.kind === 'given') {
    return `Kovo also has ${count} finding(s) of ${LIVE_VERIFIED} (${where}): ${seen}. `
      + 'Tell the user about each of them too, and do not call them proven.'
  }
  const unread = count === null
    ? `This Kovo server did not say whether it has findings of ${LIVE_VERIFIED} (${seen}).`
    : `Kovo also has ${count} finding(s) of ${LIVE_VERIFIED} (${seen}), but the server did not list them.`
  return `${unread} Do not tell the user that nothing was found: the dashboard shows them.`
}
