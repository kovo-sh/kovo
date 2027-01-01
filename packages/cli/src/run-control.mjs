// `kovo runs stop|pause|resume|budget`: steer a live run over the dashboard's own `commandRun`
// server function. Every command prints one `kovo.agent/v1` envelope with --json, naming the exact next commands.
import { randomUUID } from 'node:crypto'
import { waitForRunText } from './agent-wait.mjs'
import { dashboardLink, openResults, openScan, viewLine } from './dashboard-link.mjs'
import { liveVerifiedSentence, readLiveVerified } from './live-verified.mjs'
import { holdQuestion, nextCommands, pendingApprovals, runHold, runTurn, suggestedBudgetUsd, MAX_BUDGET_USD } from './run-hold.mjs'
import { resolveHome, rpcCall } from './rpc.mjs'
import { agentCommand, connect, requireRunId, summarizeRun } from './runs.mjs'
import { shownScans } from './scan-overview.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError, parseNumberOption } from './util.mjs'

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
