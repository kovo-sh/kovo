// `kovo runs approvals|approve|deny|stop|pause|resume|budget`: steer a live run over the dashboard's own `commandRun`
// server function. Every command prints one `kovo.agent/v1` envelope with --json, naming the exact next commands.
import { randomUUID } from 'node:crypto'
import { agentExitCode } from './agent-envelope.mjs'
import { waitForRunText } from './agent-wait.mjs'
import { dashboardLink, openResults, openScan, viewLine } from './dashboard-link.mjs'
import { liveVerifiedSentence, readLiveVerified } from './live-verified.mjs'
import { approvalLine, holdQuestion, nextCommands, pendingApprovals, runHold, runTurn, suggestedBudgetUsd, MAX_BUDGET_USD } from './run-hold.mjs'
import { resolveHome, rpcCall, RpcServerError } from './rpc.mjs'
import { agentCommand, connect, requireRunId, summarizeRun } from './runs.mjs'
import { shownScans } from './scan-overview.mjs'
import { ask, confirm } from './setup-host.mjs'
import { inTerminal } from './terminal-jobs.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError, parseNumberOption, table } from './util.mjs'

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
/** Approval scopes the CLI offers (`approvalScopes` in src/domain/approval.ts, less the host-wide lease). */
const APPROVE_SCOPES = Object.freeze(['once', 'route', 'prefix'])
const usage = (message, hint) => new CliError(message, { exitCode: 8, hint })

/**
 * Report where the run stands after a command: status, hold, pending approvals and next commands.
 * @param {string} message what the command did @param {object} [extra] @param {any} [stopped] its `runData` after a stop: the
 *   answer about the end of a scan, with the link also while the server still ends it
 */
async function reportRun(ctx, conn, emit, runId, message, extra = {}, stopped = undefined) {
  const data = stopped ?? await rpcCall(ctx, conn, 'runData', { runId })
  const status = data?.run?.status
  const hold = runHold(data)
  const next = nextCommands(runId, status, hold)
  const question = holdQuestion(runId, hold)
  const text = `${message} Run ${runId} is ${status} (phase ${data?.run?.phase}).${question ? ` ${question}` : ''}`
  const turn = runTurn(data).kind
  const link = turn === 'over' || stopped !== undefined ? await dashboardLink(ctx, conn, runId) : null
  if (emit) {
    const waits = turn === 'working' ? ` ${waitForRunText(runId)}` : ''
    const opens = link === null ? '' : turn === 'over' ? openResults(link) : openScan(link)
    const payload = {
      runId, ...extra, status, phase: data?.run?.phase, hold, pendingApprovals: pendingApprovals(data), nextCommands: next,
      ...(link === null ? {} : { dashboardLink: link.dashboardLink }),
    }
    return emit('ok', `${text}${waits}${opens}`, payload, next)
  }
  ctx.out(text)
  for (const fix of next) ctx.out(`  ${fix.text}: ${fix.command}`)
  if (link !== null) ctx.out(viewLine(link))
  return 0
}

/** `commandRun` with a fresh request id. */
function command(ctx, conn, runId, body) {
  return rpcCall(ctx, conn, 'commandRun', { requestId: randomUUID(), runId, ...body })
}

/** `kovo runs approvals <run-id>`: the steps the run waits on, with the text to relay to the user. */
export function cmdRunsApprovals(ctx, flags, positionals) {
  return agentCommand(ctx, flags, 'runs approvals', async emit => {
    const runId = requireRunId(positionals[0])
    const data = await rpcCall(ctx, connect(ctx, flags), 'runData', { runId })
    const pending = pendingApprovals(data)
    const hold = runHold(data)
    const next = nextCommands(runId, data?.run?.status, hold)
    if (emit) {
      const message = pending.length
        ? holdQuestion(runId, { kind: 'awaiting_approval', approvals: pending })
        : `Run ${runId} has no steps waiting for approval (status ${data?.run?.status}).`
      return emit('ok', message, { runId, status: data?.run?.status, hold, pendingApprovals: pending, nextCommands: next }, next)
    }
    if (!pending.length) {
      ctx.out(`Run ${runId} has no steps waiting for approval.`)
      return 0
    }
    ctx.out(stepsTable(pending))
    return 0
  })
}

/** The steps as a table for a person. @param {ReturnType<typeof pendingApprovals>} pending */
const stepsTable = pending =>
  table(pending.map(a => [a.id, a.riskLevel ?? '', `${a.method} ${a.url}`, a.rationale]), ['APPROVAL', 'RISK', 'REQUEST', 'WHY'])

/**
 * Decide each of these steps. One that somebody else decided, or that expired, is left out, and the others go on.
 * @param {ReturnType<typeof pendingApprovals>} steps @param {object} decision of `decide_approval`
 * @returns {Promise<{ decided: ReturnType<typeof pendingApprovals>, late: string[] }>} `late`: no longer pending
 */
async function decideEach(ctx, conn, runId, steps, decision) {
  const decided = []
  const late = []
  for (const step of steps) {
    try {
      await command(ctx, conn, runId, { action: 'decide_approval', approvalId: step.id, ...decision })
      decided.push(step)
    } catch (error) {
      if (!(error instanceof RpcServerError)) throw error
      const pending = pendingApprovals(await rpcCall(ctx, conn, 'runData', { runId }))
      if (pending.some(({ id }) => id === step.id)) throw error
      late.push(step.id)
    }
  }
  return { decided, late }
}

/**
 * `--all` without a person who reads the list here: nothing is decided, and the answer names the steps for the user to see.
 * @param {ReturnType<typeof pendingApprovals>} pending
 */
function showSteps(ctx, emit, verb, runId, status, pending) {
  const hold = /** @type {const} */ ({ kind: 'awaiting_approval', approvals: pending })
  const next = nextCommands(runId, status, hold)
  const message = `Kovo decided nothing: \`--all\` is for a person in a terminal, who sees the list. ${holdQuestion(runId, hold)}`
  if (emit) return emit('needs_human', message, { runId, status, decided: [], pendingApprovals: pending, nextCommands: next }, next)
  ctx.err(message)
  for (const fix of next) ctx.err(`  ${fix.text}: ${fix.command}`)
  return agentExitCode(`runs ${verb}`, 'needs_human')
}

/**
 * `kovo runs approve|deny <run-id> <approval-id>... [--scope once|route|prefix]`. Only run it with the user's own
 * answer: approving lets Kovo send that request to their app. An approval is `once` unless the user asked for more.
 * `--all` shows a person in a terminal the list, asks, and decides the steps of that list only.
 * @param {'approved' | 'denied'} decision
 */
function decide(decision) {
  const verb = decision === 'approved' ? 'approve' : 'deny'
  const did = decision === 'approved' ? 'Approved' : 'Denied'
  /** @param {{ interactive?: boolean, ask?: typeof ask }} [overrides] for tests */
  return (ctx, flags, positionals, overrides = {}) => agentCommand(ctx, flags, `runs ${verb}`, async emit => {
    const runId = requireRunId(positionals[0])
    const ids = [...new Set(positionals.slice(1).map(id => id.toLowerCase()))]
    const listCmd = kovoCommand(['runs', 'approvals', runId])
    if (ids.length > 0 && flags.all) throw usage('Pass approval ids or --all, not both.', listCmd)
    if (ids.length === 0 && !flags.all) throw usage(`Name the approval ids to ${verb}.`, listCmd)
    const wrong = ids.find(id => !UUID_RE.test(id))
    if (wrong !== undefined) throw usage(`"${wrong}" is not an approval id (UUID).`, listCmd)
    if (flags.scope !== undefined && !APPROVE_SCOPES.includes(flags.scope)) {
      throw usage(`--scope must be one of ${APPROVE_SCOPES.join('|')} (got "${flags.scope}").`,
        kovoCommand(['runs', 'approve', runId, ...(flags.all ? ['--all'] : ids)]))
    }
    if (flags.scope !== undefined && ids.length !== 1)
      throw usage('--scope needs one approval id; several are approved once each.', listCmd)
    const conn = connect(ctx, flags)
    const data = await rpcCall(ctx, conn, 'runData', { runId })
    const pending = pendingApprovals(data)
    if (flags.all) {
      if (pending.length === 0) return reportRun(ctx, conn, emit, runId, 'No steps were waiting for approval.', { decided: [] })
      if (emit !== null || !inTerminal(overrides)) return showSteps(ctx, emit, verb, runId, data?.run?.status, pending)
      ctx.err(stepsTable(pending))
      const question = `${verb === 'approve' ? 'Approve' : 'Deny'} ${pending.length === 1 ? 'this step' : `these ${pending.length} steps`}?`
      if ((await confirm(overrides.ask ?? ask, question, 'no')) !== 'yes') {
        ctx.out('Kovo decided nothing.')
        return 0
      }
    }
    const chosen = flags.all ? pending : pending.filter(a => ids.includes(a.id))
    // An approval always names its scope: without one the server would also lease the whole route. Default once.
    const scope = decision === 'approved' ? { scope: flags.scope ?? 'once' } : {}
    const { decided, late } = await decideEach(ctx, conn, runId, chosen, { decision, ...scope })
    const notPending = [...ids.filter(id => !chosen.some(a => a.id === id)), ...late]
    if (decided.length === 0) throw new CliError(`Run ${runId} has no pending approval ${notPending.join(', ')}.`, { hint: listCmd })
    const similar = flags.scope && flags.scope !== 'once' ? ` (and similar ${flags.scope} requests)` : ''
    const left = notPending.length === 0 ? '' : ` No longer pending, so nothing was decided about ${notPending.join(', ')}.`
    const steps = decided.map(a => ({ id: a.id, decision, request: approvalLine(a) }))
    return reportRun(ctx, conn, emit, runId, `${did} ${decided.length} step(s)${similar}.${left}`, { decided: steps, notPending })
  })
}

export const cmdRunsApprove = decide('approved')
export const cmdRunsDeny = decide('denied')

/** After a stop: whether the scan still spends, and what it had until then. */
async function reportStopped(ctx, flags, conn, emit, runId) {
  const data = await rpcCall(ctx, conn, 'runData', { runId })
  const live = await readLiveVerified(ctx, conn, runId, data)
  const run = summarizeRun(data, live)
  const { findings: { verified }, spentUsd, status } = run
  const ends = status === 'stopped' ? 'The scan has ended and spends nothing more.' : 'Kovo has not ended the scan yet: look again.'
  const spent = typeof spentUsd === 'number' ? ` It spent $${spentUsd.toFixed(2)}.` : ''
  const seenLive = liveVerifiedSentence(live, 'data.run.liveVerified.findings')
  const found = ` Found until then, and kept: ${verified} verified finding(s).${seenLive ? ` ${seenLive}` : ''}`
  const shown = emit ? shownScans(resolveHome(ctx, flags.dir), [data]) : {}
  return reportRun(ctx, conn, emit, runId, `${ends}${spent}${found}`, { run, ...shown }, data)
}

/** @param {'stop' | 'pause' | 'resume'} action */
function lifecycle(action) {
  return (ctx, flags, positionals) => agentCommand(ctx, flags, `runs ${action}`, async emit => {
    const runId = requireRunId(positionals[0])
    const conn = connect(ctx, flags)
    if (action === 'resume') {
      const hold = runHold(await rpcCall(ctx, conn, 'runData', { runId }))
      const next = hold.kind === 'budget_paused' ? suggestedBudgetUsd(hold) : null
      if (hold.kind === 'budget_paused' && next !== null) {
        throw new CliError(`Run ${runId} spent its $${hold.budgetUsd} budget; raise it to resume (only with the user's OK).`, {
          hint: kovoCommand(['runs', 'budget', runId, '--budget-usd', String(next), '--resume']),
        })
      }
    }
    await command(ctx, conn, runId, { action })
    if (action === 'stop') return reportStopped(ctx, flags, conn, emit, runId)
    return reportRun(ctx, conn, emit, runId, action === 'pause' ? 'Paused the run.' : 'Resumed the run.')
  })
}

export const cmdRunsStop = lifecycle('stop')
export const cmdRunsPause = lifecycle('pause')
export const cmdRunsResume = lifecycle('resume')

/** `kovo runs budget <run-id> --budget-usd <n> [--resume]`: raise the spend cap (`raise_budget`), optionally resuming. */
export function cmdRunsBudget(ctx, flags, positionals) {
  return agentCommand(ctx, flags, 'runs budget', async emit => {
    const runId = requireRunId(positionals[0])
    const hint = kovoCommand(['runs', 'budget', runId, '--budget-usd', '50', '--resume'])
    if (flags['budget-usd'] === undefined) throw usage('Pass the new spend cap with --budget-usd <n>.', hint)
    const budgetUsd = parseNumberOption('budget-usd', flags['budget-usd'], { min: 0.1, max: MAX_BUDGET_USD })
    const conn = connect(ctx, flags)
    await command(ctx, conn, runId, { action: 'raise_budget', budgetUsd, resume: Boolean(flags.resume) })
    return reportRun(ctx, conn, emit, runId, `Set the run budget to $${budgetUsd}.`, { budgetUsd })
  })
}
