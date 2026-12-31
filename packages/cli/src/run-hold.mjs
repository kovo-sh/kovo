// What holds a run, from its `runData`: pending step approvals, a spent budget or an operator pause. Pure helpers shared
// by `kovo scan` (waits until a hold), `kovo runs inspect` and the `kovo runs approve|deny|budget|...` controls.
import { redactText } from './fix-prompt.mjs'
import { kovoCommand } from './user-command.mjs'
import { assertNever } from './util.mjs'

/** The server's `raise_budget` / `scope` schema ceiling for `budgetUsd` (src/domain/run.ts). */
export const MAX_BUDGET_USD = 500
const ENDED = Object.freeze(['complete', 'failed', 'stopped'])
/** The phases of a run before somebody has approved what it may scan. */
const BEFORE_SCOPE = Object.freeze(['consent', 'discovery', 'review'])

/**
 * A step the run asked the user to approve (an `approval_requests` row with status `pending`), secrets redacted.
 * @typedef {{ id: string, method: string, url: string, rationale: string, requestPreview: string,
 *   riskLevel: 'low' | 'medium' | 'high' | null, persona: string | null, expiresAt: string | null }} PendingApproval
 */

/**
 * @typedef {{ kind: 'none' }
 *   | { kind: 'awaiting_approval', approvals: PendingApproval[] }
 *   | { kind: 'budget_paused', budgetUsd: number, spentUsd: number }
 *   | { kind: 'paused' }} RunHold
 */

/** @typedef {{ text: string, command: string }} NextCommand */

/** @param {any} data `runData` @returns {PendingApproval[]} */
export function pendingApprovals(data) {
  const rows = Array.isArray(data?.approvals) ? data.approvals : []
  return rows.filter(a => a?.status === 'pending').map(a => ({
    id: String(a.id),
    method: String(a.method ?? ''),
    url: redactText(`${a.origin ?? ''}${a.pathAndQuery ?? ''}`, { max: 500 }),
    rationale: redactText(a.rationale ?? ''),
    requestPreview: redactText(a.requestPreview ?? ''),
    riskLevel: ['low', 'medium', 'high'].includes(a.riskLevel) ? a.riskLevel : null,
    persona: typeof a.personaHandle === 'string' ? a.personaHandle : null,
    expiresAt: Number.isFinite(a.expiresAt) ? new Date(a.expiresAt).toISOString() : null,
  }))
}

/**
 * A request Kovo approved without asking the user (`decidedBy` `auto-review:*` or `auto-yolo`), for review after the
 * run. Secrets redacted.
 * @typedef {{ id: string, method: string, url: string, decidedBy: string, riskLevel: 'low' | 'medium' | 'high' | null,
 *   reason: string, persona: string | null, decidedAt: string | null }} AutoApproval
 */

/** @param {any} data `runData` @returns {AutoApproval[]} */
export function autoApprovedRequests(data) {
  const rows = Array.isArray(data?.approvals) ? data.approvals : []
  return rows
    .filter(a => a?.status === 'approved' && typeof a.decidedBy === 'string' && a.decidedBy.startsWith('auto-'))
    .map(a => ({
      id: String(a.id),
      method: String(a.method ?? ''),
      url: redactText(`${a.origin ?? ''}${a.pathAndQuery ?? ''}`, { max: 500 }),
      decidedBy: a.decidedBy,
      riskLevel: ['low', 'medium', 'high'].includes(a.riskLevel) ? a.riskLevel : null,
      reason: redactText(a.policyNote ?? ''),
      persona: typeof a.personaHandle === 'string' ? a.personaHandle : null,
      decidedAt: Number.isFinite(a.decidedAt) ? new Date(a.decidedAt).toISOString() : null,
    }))
}

/**
 * The one thing that keeps a run from going on without the user. An ended run holds nothing; a spent budget or a pause
 * outranks pending approvals (deciding them would not resume the run).
 * @param {any} data `runData` @returns {RunHold}
 */
export function runHold(data) {
  const run = data?.run ?? {}
  if (ENDED.includes(run.status)) return { kind: 'none' }
  if (run.status === 'budget_paused') {
    return { kind: 'budget_paused', budgetUsd: Number(run.budgetUsd ?? 0), spentUsd: Number(run.spentUsd ?? run.costUsd ?? 0) }
  }
  if (run.status === 'paused') return { kind: 'paused' }
  const approvals = pendingApprovals(data)
  return approvals.length ? { kind: 'awaiting_approval', approvals } : { kind: 'none' }
}

/**
 * Whose turn it is with a run: the one answer for `kovo scan` and `kovo wait`. The judging of what a scan found is part of its run.
 * @typedef {{ kind: 'working', at: string, hasScope: boolean } | { kind: 'needs_user', hold: Exclude<RunHold, { kind: 'none' }> }
 *   | { kind: 'scope_open' } | { kind: 'over' }} RunTurn `at`: where it is; `hasScope`: what to scan is approved; `scope_open`: Kovo has looked at the app, and
 *   nobody has approved that
 * @param {any} data `runData` @returns {RunTurn}
 */
export function runTurn(data) {
  const run = data?.run ?? {}
  const hold = runHold(data)
  if (hold.kind !== 'none') return { kind: 'needs_user', hold }
  if (ENDED.includes(run.status)) return { kind: 'over' }
  if (run.phase === 'review' && run.status === 'waiting' && !data.subdomainDiscoveryPending) return { kind: 'scope_open' }
  return { kind: 'working', at: `${run.phase}/${run.status}`, hasScope: !BEFORE_SCOPE.includes(run.phase) }
}

/**
 * Tells one end or question of a run from another: the goal it had, what waits for approval, which budget is spent.
 * @param {any} data `runData` of a run that is not at work @returns {string}
 */
export function runMark(data) {
  const { status, goalRevision = 0, scopeRevision = 0 } = data.run
  const hold = runHold(data)
  switch (hold.kind) {
    case 'awaiting_approval':
      return [hold.kind, ...hold.approvals.map(({ id }) => id)].join(' ')
    case 'budget_paused':
      return `${hold.kind} ${hold.budgetUsd}`
    case 'paused':
      return hold.kind
    case 'none':
      return `${status} ${goalRevision} ${scopeRevision}`
    default:
      return assertNever(hold, 'hold of a run')
  }
}

/** A raised cap to offer the user: double the old one, within the server ceiling, or null when it cannot grow. */
export function suggestedBudgetUsd(hold) {
  const next = Math.min(MAX_BUDGET_USD, Math.ceil(Math.max(hold.budgetUsd * 2, hold.spentUsd + 1)))
  return next > hold.spentUsd ? next : null
}

/** `POST https://app.test/api/items (risk high): <rationale>` */
export function approvalLine(a) {
  const risk = a.riskLevel ? ` (risk ${a.riskLevel})` : ''
  return `${a.method} ${a.url}${risk}${a.rationale ? `: ${a.rationale}` : ''}`
}

/**
 * One sentence for the agent on what the user must decide, or null when nothing holds the run.
 * @param {string} runId @param {RunHold} hold @returns {string | null}
 */
export function holdQuestion(runId, hold) {
  switch (hold.kind) {
    case 'none':
      return null
    case 'awaiting_approval': {
      const steps = hold.approvals.map((a, i) => `(${i + 1}) [${a.id}] ${approvalLine(a)}`).join(' ')
      return `Run ${runId} is waiting for the user to approve ${hold.approvals.length} step(s) Kovo wants to send to their app. ` +
        `Ask the user word for word whether to allow or deny each, and wait for their own answer: ${steps} ` +
        'For a step they allow, they can also say "allow similar requests to the same route" so Kovo does not ask ' +
        'again for that route for a while.'

    }
    case 'budget_paused': {
      const next = suggestedBudgetUsd(hold)
      const offer = next === null ? '' : ` Ask the user whether to raise the cap to $${next} (or another amount) and wait for their answer.`
      return `Run ${runId} spent its $${hold.budgetUsd} budget ($${hold.spentUsd} used) and is paused.${offer}`
    }
    case 'paused':
      return `Run ${runId} is paused. Ask the user whether to resume or stop it.`
    default:
      throw new Error(`unknown run hold ${JSON.stringify(hold)}`)
  }
}

/**
 * The exact `kovo runs …` commands that move this run on, for the agent to run after the user answers.
 * @param {string} runId @param {string | undefined} status @param {RunHold} hold @returns {NextCommand[]}
 */
export function nextCommands(runId, status, hold) {
  const stop = { text: 'Stop the run (keeps its findings)', command: kovoCommand(['runs', 'stop', runId]) }
  switch (hold.kind) {
    case 'awaiting_approval': {
      const [first] = hold.approvals
      const out = [
        { text: `If the user allows step ${first.id}`, command: kovoCommand(['runs', 'approve', runId, first.id]) },
        {
          text: `If the user allows step ${first.id} and similar requests to the same route`,
          command: kovoCommand(['runs', 'approve', runId, first.id, '--scope', 'route']),
        },
        { text: `If the user denies step ${first.id}`, command: kovoCommand(['runs', 'deny', runId, first.id]) },
      ]
      if (hold.approvals.length > 1) {
        // By name: a step that comes later is none that the user saw.
        const ids = hold.approvals.map(({ id }) => id)
        out.push({ text: 'If the user allows every listed step', command: kovoCommand(['runs', 'approve', runId, ...ids]) })
        out.push({ text: 'If the user denies every listed step', command: kovoCommand(['runs', 'deny', runId, ...ids]) })
      }
      return out
    }
    case 'budget_paused': {
      const next = suggestedBudgetUsd(hold)
      const raise = {
        text: 'If the user agrees to the higher cap',
        command: kovoCommand(['runs', 'budget', runId, '--budget-usd', String(next), '--resume']),
      }
      return next === null ? [stop] : [raise, stop]
    }
    case 'paused':
      return [{ text: 'If the user wants it to go on', command: kovoCommand(['runs', 'resume', runId]) }, stop]
    case 'none':
      if (ENDED.includes(String(status))) {
        return [{ text: 'Write the readable report into the repo', command: kovoCommand(['runs', 'export', runId]) }]
      }
      return [{ text: 'Wait until the run is over or asks the user', command: kovoCommand(['wait', runId]) }, stop]
    default:
      throw new Error(`unknown run hold ${JSON.stringify(hold)}`)
  }
}
