// `kovo runs approvals|approve|deny|stop|pause|resume|budget`: steer a live run over the dashboard's own `commandRun`
// server function. Every command prints one `kovo.agent/v1` envelope with --json, naming the exact next commands.
import { randomUUID } from 'node:crypto'
import { waitForRunText } from './agent-wait.mjs'
import { dashboardLink, openResults, openScan, viewLine } from './dashboard-link.mjs'
import { liveVerifiedSentence, readLiveVerified } from './live-verified.mjs'
import { approvalLine, holdQuestion, nextCommands, pendingApprovals, runHold, runTurn, suggestedBudgetUsd, MAX_BUDGET_USD } from './run-hold.mjs'
import { resolveHome, rpcCall } from './rpc.mjs'
import { agentCommand, connect, requireRunId, summarizeRun } from './runs.mjs'
import { shownScans } from './scan-overview.mjs'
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
    ctx.out(table(pending.map(a => [a.id, a.riskLevel ?? '', `${a.method} ${a.url}`, a.rationale]), ['APPROVAL', 'RISK', 'REQUEST', 'WHY']))
    return 0
  })
}

/**
 * `kovo runs approve|deny <run-id> <approval-id|--all> [--scope once|route|prefix]`. Only run it with the user's own
 * answer: approving lets Kovo send that request to their app. An approval is `once` unless the user asked for more.
 * @param {'approved' | 'denied'} decision
 */
function decide(decision) {
  const verb = decision === 'approved' ? 'approve' : 'deny'
  return (ctx, flags, positionals) => agentCommand(ctx, flags, `runs ${verb}`, async emit => {
    const runId = requireRunId(positionals[0])
    const approvalId = positionals[1]
    const listCmd = kovoCommand(['runs', 'approvals', runId])
    if (approvalId !== undefined && flags.all) throw usage('Pass one approval id or --all, not both.', listCmd)
    if (approvalId === undefined && !flags.all) throw usage(`Name the approval id to ${verb}, or pass --all.`, listCmd)
    if (approvalId !== undefined && !UUID_RE.test(approvalId)) throw usage(`"${approvalId}" is not an approval id (UUID).`, listCmd)
    if (flags.scope !== undefined && !APPROVE_SCOPES.includes(flags.scope)) {
      throw usage(`--scope must be one of ${APPROVE_SCOPES.join('|')} (got "${flags.scope}").`,
        kovoCommand(['runs', 'approve', runId, approvalId ?? '--all']))
    }
    if (flags.scope !== undefined && flags.all) throw usage('--scope needs one approval id; --all approves each step once.', listCmd)
    const conn = connect(ctx, flags)
    const pending = pendingApprovals(await rpcCall(ctx, conn, 'runData', { runId }))
    const chosen = flags.all ? pending : pending.filter(a => a.id === approvalId)
    if (!flags.all && !chosen.length) throw new CliError(`Run ${runId} has no pending approval ${approvalId}.`, { hint: listCmd })
    if (!chosen.length) return reportRun(ctx, conn, emit, runId, 'No steps were waiting for approval.', { decided: [] })
    // An approval always names its scope: without one the server would also lease the whole route. Default once.
    const scope = decision === 'approved' ? { scope: flags.scope ?? 'once' } : {}
    for (const a of chosen) await command(ctx, conn, runId, { action: 'decide_approval', approvalId: a.id, decision, ...scope })
    const decided = chosen.map(a => ({ id: a.id, decision, request: approvalLine(a) }))
    const similar = flags.scope && flags.scope !== 'once' ? ` (and similar ${flags.scope} requests)` : ''
    const done = `${decision === 'approved' ? 'Approved' : 'Denied'} ${chosen.length} step(s)${similar}.`
    return reportRun(ctx, conn, emit, runId, done, { decided })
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
