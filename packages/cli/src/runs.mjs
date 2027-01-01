// `kovo runs ...` and `kovo scan ...` — headless scans driven entirely over Kovo's Web-RPC.
// Never runs an in-process scanner: every step is a server function call on the running server.
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, writeFileSync } from 'node:fs'
import { agentExitCode } from './agent-envelope.mjs'
import { waitForRunText } from './agent-wait.mjs'
import { dashboardLink, openResults, openScan, viewLine } from './dashboard-link.mjs'
import { dirname, isAbsolute, resolve } from 'node:path'
import {
  SEVERITY_RANK, findReplaySpec, findingEndpoint, findingProjection, isListedFinding, isReportableFinding, redactText,
} from './fix-prompt.mjs'
import { LEVEL_NAMES, LIVE_VERIFIED } from './finding-levels.mjs'
import { bootedLabs } from './lab-record.mjs'
import { asksForBudget, budgetAnswer } from './run-first.mjs'
import { assertModelCredit, paidProvider, scanCreditBelowCap } from './model-credit.mjs'
import { refusedCalls } from './model-in-use.mjs'
import {
  LIVE_DEFAULT_BUDGET_PRESET, LIVE_DEFAULT_MAX_RPS, confirmationQuestion, confirmationRemediation, gateScanTarget,
  liveApprovalPolicy, unscannableLiveMessage,
} from './live-target.mjs'
import { liveVerifiedCount, liveVerifiedSentence, liveVerifiedSummary, readLiveVerified, sourceOnlySummary } from './live-verified.mjs'
import { personaViews, planScanPersonas } from './persona-scan.mjs'
import { labForCwd } from './project-resolve.mjs'
import { exportedRun, exportRunToRepo, routeSurface, sarifWithoutSource } from './run-export.mjs'
import { autoApprovedRequests, holdQuestion, nextCommands, pendingApprovals, runHold, runTurn } from './run-hold.mjs'
import { everyRun, findingReproductions, resolveConnection, resolveHome, rpcCall, RpcError, RpcServerError } from './rpc.mjs'
import { runProgress, scanBlock, shownNow, shownScans } from './scan-overview.mjs'
import { goneScan, hadFiles, isScanAtWork, readScan, recordScan, scanEnd, scanFiles, stoppedScan } from './scan-record.mjs'
import { coveredTarget, leftOutSentence, scanCoverage, scopeAssetIds } from './scan-scope.mjs'
import { BUDGET_PRESETS, LAB_DEFAULT_BUDGET_PRESET, normalizeOrigin } from './scan-target.mjs'
import { orTellCutOff, stopText, tellCutOff } from './run-stop.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { screenOf } from './terminal-progress.mjs'
import { answersWith, endsWith, keepTold, nameEnd } from './told.mjs'
import { isLeftOut, kovoCommand } from './user-command.mjs'
import { CliError, parseIntOption, parseNumberOption, readState, table } from './util.mjs'

export const FAIL_ON_LEVELS = Object.freeze(['critical', 'high', 'medium', 'low'])
export const DEFAULT_GOAL = 'Find, verify, and report exploitable security vulnerabilities in the approved origins.'
/** Named spend caps (USD); scan-target.mjs holds the table (setup's ready step reads it too). */
export { BUDGET_PRESETS }
const DEFAULT_BUDGET_PRESET = LAB_DEFAULT_BUDGET_PRESET

/**
 * Resolve `--budget <preset>` / `--budget-usd <n>` (mutually exclusive; usage exit 8) to the run's cap.
 * Neither flag means `defaultPreset`: `standard` (the server default), or `quick` for a live target.
 * @param {{ budget?: string, 'budget-usd'?: string }} flags
 * @param {'quick' | 'standard'} [defaultPreset]
 * @returns {{ kind: 'preset', preset: 'quick' | 'standard' | 'deep', usd: number } | { kind: 'custom', preset: null, usd: number }}
 */
export function resolveScanBudget(flags, defaultPreset = DEFAULT_BUDGET_PRESET) {
  const hint = 'kovo scan --budget standard'
  if (flags.budget !== undefined && flags['budget-usd'] !== undefined) {
    throw new CliError('Use either --budget <preset> or --budget-usd <n>, not both.', { exitCode: 8, hint })
  }
  if (flags['budget-usd'] !== undefined) {
    return { kind: 'custom', preset: null, usd: parseNumberOption('budget-usd', flags['budget-usd'], { min: 0.1, max: 500 }) }
  }
  const preset = flags.budget ?? defaultPreset
  if (!Object.hasOwn(BUDGET_PRESETS, preset)) {
    throw new CliError(`--budget must be one of ${Object.keys(BUDGET_PRESETS).join('|')} (got "${preset}").`, { exitCode: 8, hint })
  }
  return { kind: 'preset', preset, usd: BUDGET_PRESETS[preset] }
}

function budgetLabel(budget) {
  return `${budget.kind === 'preset' ? budget.preset : 'custom'} ($${budget.usd} cap)`
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/**
 * Reportable results of an emitted Kovo SARIF log (`tierSection` confirmed / static advisory, never
 * suppressed). BH1-02: `kovo scan` gates CI on exactly this set so the exit code always agrees with SARIF.
 */
export function sarifReportableFindings(sarifContent) {
  let log
  try {
    log = typeof sarifContent === 'string' ? JSON.parse(sarifContent) : sarifContent
  } catch {
    throw new CliError('The SARIF export is not valid JSON; cannot compute the scan result.')
  }
  const out = []
  for (const run of Array.isArray(log?.runs) ? log.runs : []) {
    for (const r of Array.isArray(run?.results) ? run.results : []) {
      const k = r?.properties?.kovo
      if (r?.suppressions?.length || (k?.tierSection !== 'confirmed' && k?.tierSection !== 'static_advisory')) continue
      const status = k.tierSection === 'confirmed' ? 'confirmed' : 'static_verified'
      out.push({ id: String(k.findingId ?? ''), severity: String(k.effectiveSeverity ?? k.severity ?? 'medium'), status })
    }
  }
  return out
}

/** Server `normalizeFindingSeverity`: lowercase, `info` alias, and a non-canonical value reads `medium`. */
function canonicalSeverity(sev) {
  const s = String(sev ?? '').trim().toLowerCase()
  return s === 'info' ? 'informational' : s in SEVERITY_RANK ? s : 'medium'
}
const severityRank = sev => SEVERITY_RANK[canonicalSeverity(sev)]

/**
 * 0 = complete & clean, 2 = a reportable finding >= threshold, 1 = incomplete run. `reportable` is the
 * SARIF headline set (`sarifReportableFindings`), whose `severity` is already the effective severity.
 */
export function determineExitCode(reportable, failOn, runStatus) {
  const threshold = SEVERITY_RANK[failOn] ?? SEVERITY_RANK.high
  if ((reportable ?? []).some(r => severityRank(r.severity) >= threshold)) return 2
  if (runStatus && runStatus !== 'complete') return 1
  return 0
}

function severityBreakdown(reportable) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, informational: 0 }
  for (const r of reportable) counts[canonicalSeverity(r.severity)] += 1
  return counts
}

const RUNS_LIST = 'kovo runs list --json'

/** A usage error (exit 8). `hint` is the exact `kovo …` command to run instead, or advice. */
const usage = (message, hint) => new CliError(message, { exitCode: 8, hint })

export function requireRunId(raw) {
  if (!raw || !UUID_RE.test(String(raw))) {
    throw usage(`A run id (UUID) is required (got "${raw ?? ''}"). List the runs and their ids with \`${RUNS_LIST}\`.`, RUNS_LIST)
  }
  return String(raw)
}

/**
 * What to do about a value Kovo left out of a printed command. On Windows no quoting is safe for it (`windowsQuote`): typed
 * there, part of it can run as a command, so the answer is another value, or stdin where the flag reads it.
 * @param {string} platform @param {string} flag
 */
function leftOutAdvice(platform, flag) {
  if (platform !== 'win32') {
    return `Replace the <placeholder> of --${flag} with the value in single quotes, and inside them write each ' as ` +
      "'\\'' and each \\ as '\\\\'."
  }
  const instead = flag === 'verify-body'
    ? 'Pipe the JSON to the command and pass --verify-body - instead.'
    : 'Use another path, URL or value, without ", % or invisible characters.'
  return `The value of --${flag} cannot be typed safely on Windows: part of it could run as a command, so do not type it. ${instead}`
}

/**
 * Refuse a placeholder of a printed command (`userShellQuote`) passed back as it is.
 * @param {{ platform: string }} ctx @param {Record<string, unknown>} flags
 */
function checkFilledIn(ctx, flags) {
  const left = Object.keys(flags).find(name => [flags[name]].flat().some(isLeftOut))
  if (left !== undefined) throw usage(leftOutAdvice(ctx.platform, left), 'Kovo prints a <placeholder> for a value a shell could misread.')
}

/**
 * Run an agent-facing command. With `--json` it prints exactly one `kovo.agent/v1` envelope, also on failure
 * (`usage` for exit-8 errors, else `error`); without it `body` prints for humans and errors reach the CLI's handler.
 * @param {{json?: boolean}} flags @param {string} command
 * @param {(emit: ((status: string, message: string, data?: object, fixes?: {text: string, command: string|null}[]) => number) | null)
 *   => Promise<number>} body
 */
export async function agentCommand(ctx, flags, command, body) {
  if (!flags.json) {
    checkFilledIn(ctx, flags)
    try {
      return await body(null)
    } catch (error) {
      // The CLI prints it next: an error can be the answer about the end of a scan.
      answersWith(ctx, error)
      throw error
    } finally {
      await keepTold(ctx)
    }
  }
  return onboardingCommand(ctx, flags, command, async emit => {
    try {
      checkFilledIn(ctx, flags)
      return await body(emit)
    } catch (error) {
      // A hint that is a `kovo …` command becomes the remediation command (onboardingCommand keeps hints as text).
      if (!(error instanceof CliError) || !String(error.hint ?? '').startsWith('kovo ')) throw error
      answersWith(ctx, error)
      const status = error.exitCode === 8 ? 'usage' : 'error'
      const own = error.remediation.map(({ message, command }) => ({ text: message, command }))
      return emit(status, redactText(error.message), {}, own.length > 0 ? own : [{ text: 'Run instead', command: error.hint }])
    }
  })
}

export function connect(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const state = readState(home)
  const fallback = state.port ? { url: `http://${state.bind && !['0.0.0.0', '::', 'localhost'].includes(state.bind) ? state.bind : '127.0.0.1'}:${state.port}`, origin: `http://127.0.0.1:${state.port}` } : undefined
  return resolveConnection(ctx, { url: flags.url, token: flags.token, home, fallback })
}

/**
 * Compact, stable summary of `runData` (no raw HTTP exchanges or evidence bodies). Counts follow the
 * server finding projection: report-excluded and operator-suppressed rows never count. `live`: the findings seen live and
 * judged, which stand beside the verified ones and never among them. `route` of a finding: method and address, null when nothing says it.
 * @param {any} data @param {import('./live-verified.mjs').LiveVerifiedRead} live
 * @param {{ id: string, severity: string, status: string }[]} [reportable]
 */
export function summarizeRun(data, live, reportable) {
  const run = data?.run ?? {}
  const findings = (Array.isArray(data?.findings) ? data.findings : []).filter(f => isListedFinding(f) && findingProjection(f).disposition !== 'suppressed')
  const byId = new Map(findings.map(f => [f?.id, f]))
  const routeOf = f => (f === undefined ? null : findingEndpoint(f, findReplaySpec(data, f), data))
  // `reportable` (from SARIF) wins; its severity is already effective and its status the reportable tier.
  const verified = reportable
    ? reportable.map(r => {
      const f = byId.get(r.id)
      return { id: r.id, severity: r.severity, status: r.status, title: f?.title, route: routeOf(f), origin: f?.origin, cwe: f?.cwe }
    })
    : findings.filter(isReportableFinding).map(f => ({
      ...{ id: f.id, severity: findingProjection(f).effectiveSeverity, status: f.status, title: f.title, route: routeOf(f) },
      ...{ origin: f.origin, cwe: f.cwe },
    }))
  const seenLive = liveVerifiedSummary(live)
  return {
    id: run.id,
    projectId: run.projectId,
    project: data?.project?.name,
    goal: run.goal,
    status: run.status,
    phase: run.phase,
    capabilityTier: run.capabilityTier,
    budgetUsd: run.budgetUsd,
    spentUsd: run.spentUsd ?? run.costUsd,
    judgingUsd: run.judgingUsd ?? null,
    totals: data?.projection?.totals,
    findings: {
      total: findings.length,
      verified: verified.length,
      bySeverity: severityBreakdown(verified),
      byStatus: findings.reduce((acc, f) => ({ ...acc, [f.status]: (acc[f.status] ?? 0) + 1 }), {}),
      liveVerified: liveVerifiedCount(live),
    },
    verifiedFindings: verified
      .sort((a, b) => severityRank(b.severity) - severityRank(a.severity))
      .map(({ cwe, ...f }) => ({ ...f, severity: canonicalSeverity(f.severity), title: shownTitle(f.title), cwe: cwe ?? null })),
    liveVerified: seenLive.kind === 'not_given'
      ? seenLive
      : { ...seenLive, findings: seenLive.findings.map(({ endpoint, ...f }) => ({ ...f, route: endpoint })) },
    sourceOnly: sourceOnlySummary(live),
    reports: (Array.isArray(data?.reports) ? data.reports : []).map(r => ({ id: r.id, version: r.version })),
  }
}

/** A title without secrets; the server stores it as the scan wrote it. @param {string | undefined} title */
const shownTitle = title => (title === undefined ? title : redactText(title, { max: Number.POSITIVE_INFINITY }))

function printSummary(ctx, s) {
  ctx.out(`Run       : ${s.id}`)
  if (s.project) ctx.out(`Project   : ${s.project}`)
  ctx.out(`Status    : ${s.status} (phase: ${s.phase})`)
  if (s.goal) ctx.out(`Goal      : ${String(s.goal).split('\n')[0].slice(0, 120)}`)
  const sev = s.findings.bySeverity
  ctx.out(`Findings  : ${s.findings.verified} verified of ${s.findings.total} (critical ${sev.critical}, high ${sev.high}, medium ${sev.medium}, low ${sev.low}, info ${sev.informational})`)
  if (s.verifiedFindings.length) {
    ctx.out('')
    ctx.out(table(s.verifiedFindings.map(f => [f.severity.toUpperCase(), f.status, f.origin ?? '', f.title ?? '']), ['SEVERITY', 'STATUS', 'ORIGIN', 'TITLE']))
  }
  const live = s.liveVerified
  if (live.count === 0) return
  ctx.out('')
  ctx.out(`${live.level}: ${live.count ?? 'this Kovo server did not say how many'}. ${live.meaning}`)
  if (live.kind === 'given') ctx.out(table(live.findings.map(f => [f.route, f.title]), ['ROUTE', 'TITLE']))
  else ctx.out(`Kovo could not read the list: ${live.reason}`)
}

function writeOutput(ctx, path, content) {
  const target = isAbsolute(path) ? path : resolve(ctx.cwd, path)
  mkdirSync(dirname(target), { recursive: true })
  writeFileSync(target, content, { mode: 0o600 })
  return target
}

export function cmdRunsList(ctx, flags) {
  return agentCommand(ctx, flags, 'runs list', emit => listRuns(ctx, flags, emit))
}

/**
 * The command of the first scan: for a lab's project with test accounts the scan that signs in as each, else one for any address.
 * @returns {Promise<string>}
 */
async function firstScan(ctx, conn, flags) {
  const anyAddress = 'kovo scan --origin <url>'
  const projectId = flags.project ?? labForCwd(resolveHome(ctx, flags.dir), ctx.cwd)?.projectId
  if (!UUID_RE.test(projectId ?? '')) return anyAddress
  let detail
  try {
    detail = await rpcCall(ctx, conn, 'projectData', { projectId })
  } catch (error) {
    // This server does not have the project: an empty list is still the answer.
    if (error instanceof RpcServerError) return anyAddress
    throw error
  }
  const accounts = personaViews(detail).flatMap(({ handle }) => ['--persona', handle])
  if (detail?.project?.environment !== 'local-lab' || accounts.length === 0) return anyAddress
  return kovoCommand(['scan', ...(flags.project ? ['--project', projectId] : []), ...accounts], ctx)
}

async function listRuns(ctx, flags, emit) {
  const limit = parseIntOption('limit', flags.limit ?? '20', { min: 1, max: 1000 })
  if (flags.project && !UUID_RE.test(flags.project)) throw usage('--project must be a project id (UUID).', RUNS_LIST)
  const conn = connect(ctx, flags)
  const workspace = await rpcCall(ctx, conn, 'workspaceData', undefined)
  let runs = await everyRun(ctx, conn, (workspace?.recentRuns ?? []).map(r => ({ ...r, createdAt: r.startedAt })))
  if (flags.project) runs = runs.filter(r => r.projectId === flags.project)
  runs = runs.slice(0, limit)
  if (emit) {
    const listed = runs.map(r => ({
      id: r.id, projectId: r.projectId, projectName: r.projectName, status: r.status, phase: r.phase, findings: r.findings,
      // Null: this server does not say.
      liveVerified: r.liveVerified ?? null, createdAt: r.createdAt, goal: r.goal,
    }))
    const message = listed.length
      ? `${listed.length} run(s), newest first.`
      : `No runs yet. Start one with \`${await firstScan(ctx, conn, flags)} --json\`.`
    return emit('ok', message, { runs: listed })
  }
  if (!runs.length) {
    ctx.out(`No runs yet. Start one with \`${await firstScan(ctx, conn, flags)}\`.`)
    return 0
  }
  const row = r => [r.id, r.status, r.phase, r.findings ?? '', r.liveVerified ?? '', r.projectName ?? '',
    r.createdAt ? new Date(r.createdAt).toISOString() : '']
  ctx.out(table(runs.map(row),
    ['RUN', 'STATUS', 'PHASE', 'FINDINGS', LIVE_VERIFIED.toUpperCase(), 'PROJECT', 'CREATED']))
  return 0
}

export function cmdRunsInspect(ctx, flags, positionals) {
  return agentCommand(ctx, flags, 'runs inspect', async emit => {
    const runId = requireRunId(positionals[0])
    const conn = connect(ctx, flags)
    const data = await rpcCall(ctx, conn, 'runData', { runId })
    const live = await readLiveVerified(ctx, conn, runId, data)
    const summary = summarizeRun(data, live)
    const hold = runHold(data)
    const next = nextCommands(runId, summary.status, hold)
    const question = holdQuestion(runId, hold)
    const autoApproved = autoApprovedRequests(data)
    const auto = autoApproved.length
      ? ` Kovo approved ${autoApproved.length} request(s) itself (data.autoApproved, with decidedBy and risk); ` +
        'list them for the user so they can review them.'
      : ''
    const seenLive = liveVerifiedSentence(live, 'data.run.liveVerified.findings')
    const turn = runTurn(data).kind
    const message = `Run ${runId} is ${summary.status} (phase ${summary.phase}).${question ? ` ${question}` : ''}${auto}`
      + `${seenLive ? ` ${seenLive}` : ''}${turn === 'working' ? ` ${waitForRunText(runId)}` : ''}`
    // A run that is still at work has no results to open.
    const link = turn === 'over' ? await dashboardLink(ctx, conn, runId) : null
    if (emit) {
      const shown = shownScans(resolveHome(ctx, flags.dir), [data])
      const payload = {
        runId, run: summary, hold, pendingApprovals: pendingApprovals(data), autoApproved, nextCommands: next, ...shown,
        ...(link === null ? {} : { dashboardLink: link.dashboardLink }),
      }
      return emit('ok', link === null ? message : message + openResults(link), payload, next)
    }
    ctx.out(`${scanBlock(resolveHome(ctx, flags.dir), [data], screenOf(process.stdout, ctx)).join('\n')}\n`)
    printSummary(ctx, summary)
    if (autoApproved.length) {
      ctx.out('\nApproved by Kovo itself:')
      ctx.out(table(autoApproved.map(a => [a.id, a.riskLevel ?? '', a.decidedBy, `${a.method} ${a.url}`]), ['APPROVAL', 'RISK', 'DECIDED BY', 'REQUEST']))
    }
    if (question) ctx.out(`\n${question}`)
    for (const fix of next) ctx.out(`Next      : ${fix.command}  (${fix.text})`)
    if (link !== null) ctx.out(viewLine(link))
    return 0
  })
}

async function exportReport(ctx, conn, runId, format, data) {
  if (format === 'json') {
    const run = data ?? await rpcCall(ctx, conn, 'runData', { runId })
    const summary = summarizeRun(run, await readLiveVerified(ctx, conn, runId, run))
    return { filename: `kovo-run-${runId.slice(0, 8)}.json`, content: `${JSON.stringify(summary, null, 2)}\n` }
  }
  if (format === 'sarif') {
    const latest = (data ?? await rpcCall(ctx, conn, 'runData', { runId }))?.reports?.[0]
    const res = await rpcCall(ctx, conn, 'exportSarifAction', latest?.id ? { runId, reportId: latest.id } : { runId })
    return { filename: res.filename, content: `${JSON.stringify(sarifWithoutSource(res.content), null, 2)}\n` }
  }
  if (format === 'markdown') {
    const latest = (data ?? await rpcCall(ctx, conn, 'runData', { runId }))?.reports?.[0]
    if (!latest?.id) throw new CliError(`Run ${runId} has no report yet; Markdown export needs a completed report.`)
    const res = await rpcCall(ctx, conn, 'downloadReportMarkdown', { runId, reportId: latest.id })
    return { filename: res.filename, content: res.content }
  }
  throw usage(`--format must be sarif, markdown, or json (got "${format}").`, kovoCommand(['runs', 'export', runId, '--format', 'sarif']))
}

/**
 * Write the readable copy of a run into its repo's `.kovo/runs/<run-id>/` (run-export.mjs). A write failure is
 * reported as `failed` so a scan still returns its gate exit code.
 * @returns {Promise<import('./run-export.mjs').RunExportResult | { kind: 'failed', reason: string }>}
 */
async function exportToRepo(ctx, flags, conn, data, live, sarifContent, endedAt) {
  return exportOrFailed(async () => {
    const reproductions = await findingReproductions(ctx, conn, { runId: data?.run?.id })
    return await exportRunToRepo({
      home: resolveHome(ctx, flags.dir),
      cwd: ctx.cwd,
      nowMs: ctx.now(),
      runData: data,
      sarifContent,
      reportable: sarifReportableFindings(sarifContent),
      repo: flags.repo === undefined ? { kind: 'auto' } : { kind: 'flag', repo: flags.repo },
      endedAt,
      // A file keeps the bare address: a link that signs in is for the answer alone.
      dashboardUrl: `${conn.origin}/runs/${data?.run?.id}`,
      reproductions,
      live,
    })
  })
}

/** @template T @param {() => Promise<T>} work @returns {Promise<T | { kind: 'failed', reason: string }>} */
async function exportOrFailed(work) {
  try {
    return await work()
  } catch (error) {
    return { kind: 'failed', reason: redactText(error?.message ?? error) }
  }
}

function exportLine(result) {
  if (result.kind === 'written') return `Report    : ${result.report}`
  return `Report    : not written to a repo (${result.kind === 'failed' ? `export failed: ${result.reason}` : result.reason})`
}

/**
 * `kovo runs export <run-id> [--repo <path>] [--json]` (re)writes the readable copy of a run into its repo;
 * `--format sarif|markdown|json [--out <path>]` instead prints one report (or writes it to --out).
 */
export function cmdRunsExport(ctx, flags, positionals) {
  return agentCommand(ctx, flags, 'runs export', async emit => {
    const runId = requireRunId(positionals[0])
    if (flags.format !== undefined || flags.out !== undefined) return exportOneReport(ctx, flags, emit, runId)
    const conn = connect(ctx, flags)
    const data = await rpcCall(ctx, conn, 'runData', { runId })
    const sarif = await exportReport(ctx, conn, runId, 'sarif', data)
    const live = await readLiveVerified(ctx, conn, runId, data)
    const result = await exportToRepo(ctx, flags, conn, data, live, sarif.content, null)
    if (!emit) {
      if (result.kind === 'failed') {
        throw new CliError(`Export of run ${runId} failed: ${result.reason}`, { hint: kovoCommand(['runs', 'export', runId]) })
      }
      ctx.out(result.kind === 'written'
        ? `Wrote run ${runId} to ${result.dir}. Report: ${result.report}`
        : `Run ${runId} was not written to a repo: ${result.reason}`)
      return 0
    }
    if (result.kind === 'written') {
      return emit('ok', `Wrote run ${runId} to ${result.dir}. Give the user the report path: ${result.report}`, { runId, export: result })
    }
    if (result.kind === 'skipped') return emit('ok', `Run ${runId} was not written to a repo: ${result.reason}`, { runId, export: result })
    return emit('error', `Export of run ${runId} failed: ${result.reason}`, { runId, export: result }, [
      { text: 'Retry the export', command: kovoCommand(['runs', 'export', runId]) },
    ])
  })
}

/** `runs export --format/--out`: one SARIF, Markdown or JSON summary report, on stdout or into --out. */
async function exportOneReport(ctx, flags, emit, runId) {
  const format = flags.format ?? 'sarif'
  const fix = kovoCommand(['runs', 'export', runId, '--format', 'sarif', '--out', `kovo-${runId.slice(0, 8)}.sarif`])
  if (!['sarif', 'markdown', 'json'].includes(format)) throw usage(`--format must be sarif, markdown, or json (got "${format}").`, fix)
  if (flags.repo !== undefined) {
    throw usage('--repo writes the readable copy into a repo; drop --format/--out to use it.',
      kovoCommand(['runs', 'export', runId, '--repo', flags.repo], ctx))
  }
  // With --json stdout carries the one envelope, so the report itself has to go to a file.
  if (emit && flags.out === undefined) throw usage('With --json, pass --out <path> for the report file.', fix)
  const report = await exportReport(ctx, connect(ctx, flags), runId, format)
  if (flags.out === undefined) {
    ctx.write(report.content.endsWith('\n') ? report.content : `${report.content}\n`)
    return 0
  }
  const path = writeOutput(ctx, flags.out, report.content)
  if (emit) return emit('ok', `Wrote the ${format} report of run ${runId} to ${path}.`, { runId, report: { format, path } })
  ctx.err(`[kovo] Wrote ${format} report to ${path}`)
  return 0
}

function hostLabel(origin) {
  try {
    return new URL(origin).host
  } catch {
    return origin
  }
}

/**
 * Stop before the first scan of a live app: `needs_human` (exit 3) whose `data.question` the agent relays verbatim,
 * then records the user's own answer with `kovo target confirm`.
 */
function needsConfirmation(ctx, emit, target, limits, provider) {
  const question = confirmationQuestion(target.origin, limits, provider)
  const remediation = confirmationRemediation(ctx, target.origin)
  const message =
    `${target.origin} is a live app, not Kovo's local lab. ` +
    'Ask the user this question word for word and wait for their own answer to every part (never pick review or auto ' +
    `yourself): ${question}`
  if (emit) {
    const gate = { kind: 'needs_confirmation', origin: target.origin, previousOrigin: target.previousOrigin }
    const data = { target: gate, question, limits }
    return emit('needs_human', message, data, remediation)
  }
  ctx.err(message)
  for (const fix of remediation) ctx.err(fix.command ? `  ${fix.text} ${fix.command}` : `  ${fix.text}`)
  return agentExitCode('scan', 'needs_human')
}

/** Scan status by gate exit code: 0 clean, 2 reportable findings >= --fail-on, 1 incomplete run. */
const SCAN_STATUS = Object.freeze({ 0: 'ok', 1: 'error', 2: 'findings_or_reproduced' })

/**
 * `kovo scan`: with `--json`, exactly one `kovo.agent/v1` envelope on stdout, also for usage and server errors.
 */
export const cmdScan = (ctx, flags) => agentCommand(ctx, flags, 'scan', emit => scan(ctx, flags, emit))

async function scan(ctx, typed, emit) {
  let flags = typed
  const example = 'kovo scan --origin https://staging.example.com --json'
  let origins = [...new Set((flags.origin ?? []).map(o => normalizeOrigin(o)))]
  if (!origins.length && !flags.project) {
    const lab = labForCwd(resolveHome(ctx, flags.dir), ctx.cwd)
    if (lab !== null && UUID_RE.test(lab.projectId)) flags = { ...flags, project: lab.projectId }
  }
  if (!origins.length && !flags.project) throw usage('Provide at least one --origin <url> (or --project <id>).', example)
  if (flags.project && !UUID_RE.test(flags.project)) throw usage('--project must be a project id (UUID).', example)
  const failOn = flags['fail-on'] ?? 'high'
  if (!FAIL_ON_LEVELS.includes(failOn)) throw usage(`--fail-on must be one of ${FAIL_ON_LEVELS.join('|')} (got "${failOn}").`, example)
  const tierRaw = parseIntOption('tier', flags.tier, { min: 0, max: 3 })
  resolveScanBudget(flags)
  const maxRpsFlag = parseIntOption('max-rps', flags['max-rps'], { min: 1, max: 1000 })
  const timeoutSec = parseIntOption('timeout', flags.timeout ?? '3600', { min: 10, max: 7 * 24 * 3600 })
  const pollMs = ctx.pollMs ?? 5_000
  const log = flags.json ? () => {} : ctx.err
  const home = resolveHome(ctx, flags.dir)
  const conn = connect(ctx, flags)

  // 0. Target: Kovo's own lab, or a live app that needs the user's recorded permission first (live-target.mjs).
  let given = flags.project ?? null
  let givenDetail = given ? await rpcCall(ctx, conn, 'projectData', { projectId: given }) : null
  const gate = () => {
    const projectAssets = (givenDetail?.assets ?? []).filter(a => !a.thirdParty).map(a => a.origin)
    return gateScanTarget(home, { origins, projectAssets, projectId: given })
  }
  let target = gate()
  if (target.kind === 'local_lab' && given === null) {
    // `--origin` said which lab. The scan covers that lab's whole project, so a live address in it needs the user's permission too.
    ;({ projectId: given, origins } = target)
    givenDetail = await rpcCall(ctx, conn, 'projectData', { projectId: given })
    target = gate()
  }
  if (target.kind === 'too_many_live') {
    throw usage(`Scan one live app at a time (got ${target.origins.join(', ')}).`,
      kovoCommand(['scan', '--origin', target.origins[0], '--json'], ctx))
  }
  if (target.kind === 'too_many_labs') {
    throw usage(`Scan one lab at a time (got ${target.origins.join(', ')}): each has a project of its own.`,
      kovoCommand(['scan', '--origin', target.origins[0], '--json'], ctx))
  }
  if (target.kind === 'unscannable_live') throw usage(unscannableLiveMessage(target.origin), 'kovo lab boot --json')
  const live = target.kind !== 'local_lab'
  const budget = resolveScanBudget(flags, live ? LIVE_DEFAULT_BUDGET_PRESET : DEFAULT_BUDGET_PRESET)
  const budgetUsd = budget.usd
  const maxRps = maxRpsFlag ?? (live ? LIVE_DEFAULT_MAX_RPS : undefined)
  if (target.kind === 'needs_confirmation') {
    return needsConfirmation(ctx, emit, target, { maxRps, budgetUsd }, paidProvider(ctx, home, conn))
  }
  const production = target.kind === 'live' && target.confirmation.kind === 'production'
  if (production && tierRaw === 3) {
    throw usage('Production scans run read-only, so --tier 3 (which changes data) is refused. Drop --tier 3, or test staging.', example)
  }
  // A lab scan targets the lab's own project and origins (a forwarded `127.0.0.1:<port>` reads as the lab origin).
  const scanOrigins = target.kind === 'local_lab' ? target.origins : origins
  let projectId = target.kind === 'local_lab' ? target.projectId : given
  const detail = projectId === given ? givenDetail : await rpcCall(ctx, conn, 'projectData', { projectId })
  if (target.kind === 'local_lab' && !flags.project) checkInProject(ctx, home, scanOrigins, detail)
  // Personas (test accounts) to sign in as: handles/ids of this project's personas; they raise an unset tier to 2.
  const personaPlan = planScanPersonas({ projectId: projectId ?? null, detail, refs: flags.persona ?? [], tier: tierRaw }, ctx)
  if (personaPlan.kind === 'usage') throw usage(personaPlan.message, personaPlan.hint)
  const tier = personaPlan.tier
  const personas = personaPlan.summary
  const approvedPersonas = personaPlan.approvedIds.length ? { approvedPersonaIds: personaPlan.approvedIds } : {}
  // A live app runs the approval policy the user picked at `kovo target confirm` (review -> strict, auto -> auto_review;
  // never yolo). The server derives its read-only `prod_readonly` mode for a public project below tier 3 without `yolo`.
  const policy = target.kind === 'live' ? { approvalPolicy: liveApprovalPolicy(target.confirmation) } : {}
  const targetSummary = target.kind === 'live'
    ? { kind: 'live', environment: target.confirmation.kind, origin: target.confirmation.origin, approvals: target.confirmation.approvals }
    : { kind: 'local_lab' }
  if (target.kind === 'live') log(`[kovo] Live target ${target.confirmation.origin} (${target.confirmation.kind}); ${maxRps} req/s max.`)
  await assertModelCredit(ctx, home, conn)
  // A known balance below this scan's cap: said once (envelope warning or one stderr line); the scan still starts.
  const capCredit = scanCreditBelowCap(ctx, home, conn, budgetUsd)
  const warnOnce = warning => {
    if (emit) {
      const plain = emit
      emit = (status, message, data, fixes, warnings = []) => plain(status, message, data, fixes, [...warnings, warning])
    } else ctx.err(`[kovo] ${warning.message}`)
  }
  if (capCredit.kind === 'below_cap') warnOnce(capCredit.warning)

  if (asksForBudget(ctx, typed, { isLive: live, project: detail })) {
    const { message, data, fixes } = budgetAnswer(ctx, typed, paidProvider(ctx, home, conn))
    return emit('needs_human', message, data, fixes)
  }

  // 1. Project: reuse --project or the lab's project (adding any new origin as a first-party asset), or create one.
  if (projectId) {
    const known = new Set((detail?.assets ?? []).map(a => a.origin))
    for (const origin of scanOrigins.filter(o => !known.has(o))) {
      await rpcCall(ctx, conn, 'addProjectAsset', { requestId: randomUUID(), projectId, origin, source: 'kovo CLI', thirdParty: false })
    }
  } else {
    const name = (flags.name ?? `CLI scan · ${scanOrigins.map(hostLabel).join(', ')}`).slice(0, 160)
    const project = await rpcCall(ctx, conn, 'createProject', { requestId: randomUUID(), name, seeds: scanOrigins, environment: 'public' })
    projectId = project?.id
    if (!projectId) throw new CliError('createProject returned no project id.')
    log(`[kovo] Created project ${projectId} (${name})`)
  }

  // 2. Run (createRun auto-starts discovery and moves to scope review).
  const goalParts = [flags.goal ?? DEFAULT_GOAL]
  if (flags.repo) goalParts.push(`Source repository for context: ${flags.repo}`)
  const runInput = {
    requestId: randomUUID(),
    projectId,
    goal: goalParts.join('\n\n').slice(0, 8000),
    sourceMode: 'public',
    ...(tier !== undefined ? { capabilityTier: tier } : {}),
    ...approvedPersonas,
    budgetUsd,
    ...(maxRps !== undefined ? { maxRpsPerOrigin: maxRps } : {}),
    ...policy,
  }
  const created = await rpcCall(ctx, conn, 'createRun', runInput)
  const runId = created?.id
  if (!runId) throw new CliError('createRun returned no run id.')
  if (created.reviewError) throw new CliError(`Run ${runId} did not reach scope review: ${created.reviewError}`)
  // The server's own estimate, before the scan has spent anything; the scan starts all the same.
  if (created.budgetWarning) warnOnce({ code: 'budget_too_small', message: created.budgetWarning })
  const inCwd = path => (path === undefined ? null : resolve(ctx.cwd, path))
  recordScan(home, runId, conn.url, {
    failOn, projectId, budget, target: targetSummary, personas, sarif: inCwd(flags.sarif), markdown: inCwd(flags.markdown),
  })
  log(`[kovo] Created run ${runId} with budget ${budgetLabel(budget)}; waiting for discovery to finish ...`)

  // 3. Approve scope once discovery lands in review (bounded wait). Somebody may do that in the dashboard first.
  const deadline = ctx.now() + timeoutSec * 1000
  let data = await rpcCall(ctx, conn, 'runData', { runId })
  let turn = runTurn(data)
  while (turn.kind === 'working' && !turn.hasScope) {
    if (ctx.now() >= deadline) throw new CliError(`Timed out waiting for run ${runId} discovery.`)
    await ctx.sleep(Math.min(pollMs, 2_000))
    data = await rpcCall(ctx, conn, 'runData', { runId })
    turn = runTurn(data)
  }
  if (turn.kind === 'needs_user' || turn.kind === 'over') {
    return answerRun(ctx, flags, emit, 'scan', conn, data, new Date(ctx.now()).toISOString())
  }
  if (turn.kind === 'scope_open') {
    // Only where the user named the live app itself is the scan of nothing else: the name of a lab stands for its project.
    const kind = target.kind === 'live' && scanOrigins.includes(target.confirmation.origin) ? 'live' : 'local_lab'
    const assetIds = scopeAssetIds(home, { kind, projectId, named: scanOrigins }, data)
    if (!assetIds.length) throw new CliError(`None of the requested origins are scannable candidates for run ${runId}.`)
    const approval = {
      requestId: randomUUID(),
      runId,
      action: 'scope',
      assetIds,
      expectedScopeRevision: Number(data.run.scopeRevision ?? 0),
      consent: true,
      ...(tier !== undefined ? { capabilityTier: tier } : {}),
      ...approvedPersonas,
      budgetUsd,
      ...(maxRps !== undefined ? { maxRpsPerOrigin: maxRps } : {}),
      ...policy,
    }
    try {
      await rpcCall(ctx, conn, 'commandRun', approval)
    } catch (error) {
      // The server refused the start: end the run this command made for it. Its answer is what the user needs.
      if (!(error instanceof RpcServerError)) throw error
      try {
        await rpcCall(ctx, conn, 'commandRun', { requestId: randomUUID(), runId, action: 'stop' })
      } catch (e) {
        log(`[kovo] Run ${runId} was not stopped: ${e.message}`)
        throw error
      }
      throw endsWith(ctx, home, stoppedScan(runId, data), error)
    }
    data = { ...data, run: { ...data.run, approved: assetIds } }
    log(`[kovo] Approved ${assetIds.length} origin(s); scan started.`)
  }

  if (flags.wait === false) {
    const coverage = scanCoverage(home, data)
    const leftOut = leftOutSentence(targetSummary, coverage)
    const shown = emit ? await shownNow(ctx, conn, home, runId) : {}
    const link = await dashboardLink(ctx, conn, runId)
    if (emit) {
      const message = `Started run ${runId}${personaNote(personas)}. `
        + `${waitForRunText(runId)} ${stopText(runId)}${leftOut && ` ${leftOut}`}${personaHint(personas)}${openScan(link)}`
      const { dashboardLink } = link
      const covered = coveredTarget(targetSummary, coverage)
      return emit('ok', message, { runId, projectId, budget, target: covered, personas, dashboardLink, ...shown })
    }
    if (leftOut) ctx.err(leftOut)
    // Scripts read the run id from stdout.
    ctx.out(runId)
    ctx.err(viewLine(link))
    return 0
  }

  // 4. Wait until it is over, or until the first hold only the user can lift (approval, budget, pause).
  const stopWhenLate = async latest => {
    if (ctx.now() < deadline) return
    try {
      await rpcCall(ctx, conn, 'commandRun', { requestId: randomUUID(), runId, action: 'stop' })
    } catch (error) {
      const reason = `stopping run ${runId} failed (${error.message}); it may still be running`
      throw new CliError(`Scan timed out after ${timeoutSec}s, but ${reason}.`, { hint: kovoCommand(['runs', 'stop', runId]) })
    }
    const hint = kovoCommand(['runs', 'inspect', runId, '--json'])
    const timedOut = new CliError(`Scan timed out after ${timeoutSec}s; run ${runId} was stopped.`, { hint })
    throw endsWith(ctx, home, stoppedScan(runId, latest), timedOut)
  }
  data = await orTellCutOff(
    () => tellCutOff(ctx, emit, [runId]),
    () => runUntilTurn(ctx, conn, home, runId, runProgress(ctx, flags, home), stopWhenLate),
  )
  return answerRun(ctx, flags, emit, 'scan', conn, data, new Date(ctx.now()).toISOString())
}

/**
 * Refuse a name of the lab that its project does not have: only `kovo lab address` can tell whether it is a part of the app.
 * @param {{ platform: string }} ctx @param {string} home @param {string[]} origins @param {any} detail `projectData()`
 */
function checkInProject(ctx, home, origins, detail) {
  const known = (detail?.assets ?? []).map(a => a.origin)
  const apps = bootedLabs(home).map(lab => lab.origin)
  const missing = origins.filter(origin => !known.includes(origin) && !apps.includes(origin))
  if (known.length === 0 || missing.length === 0) return
  throw usage(`${missing.join(', ')} is not in the project of this lab, so no scan covers it (the project has ${known.join(', ')}). ` +
    "If it is a container of the app's lab, run the command below in the app's folder, then scan again.",
  kovoCommand(['lab', 'address', ...missing, '--json'], ctx))
}

/** `RunNotFoundError` of the server, whose errors have no code. */
const RUN_NOT_FOUND = 'Run not found.'

/**
 * One look at a run. Only when the server does not know it (its project was deleted, say) is it over: any other error of a server that
 * answers says nothing about the run, and the next look may do.
 * @returns {Promise<{ kind: 'seen', data: any } | { kind: 'gone' | 'unknown', error: CliError }>} throws when the server gave no answer
 */
export async function lookAtRun(ctx, conn, runId) {
  try {
    return { kind: 'seen', data: await rpcCall(ctx, conn, 'runData', { runId }) }
  } catch (error) {
    if (!(error instanceof CliError) || error instanceof RpcError) throw error
    return { kind: error instanceof RpcServerError && error.message === RUN_NOT_FOUND ? 'gone' : 'unknown', error }
  }
}

/**
 * Look at a run until it is no longer at work.
 * @param {import('./scan-overview.mjs').RunProgressView} view
 * @param {(data: any) => Promise<void>} [onLook] runs after each look that found it at work, with its `runData`
 * @returns {Promise<any>} its `runData`
 */
export async function runUntilTurn(ctx, conn, home, runId, view, onLook = async () => {}) {
  let ended = null
  try {
    return (ended = await lookUntilTurn(ctx, conn, home, runId, view, onLook))
  } finally {
    view.end(ended)
  }
}

async function lookUntilTurn(ctx, conn, home, runId, view, onLook) {
  let hasLooked = false
  /** The last look got an error for an answer. */
  let isUnknown = false
  for (;;) {
    let look
    try {
      look = await lookAtRun(ctx, conn, runId)
    } catch (error) {
      // The first look: nothing was waited for yet.
      if (!hasLooked || !isServerGone(error)) throw error
      throw new RpcError(serverGoneText(runId, error), error.failure, error.hint)
    }
    if (look.kind === 'gone') throw endsWith(ctx, home, goneScan(runId), look.error)
    if (look.kind === 'unknown') {
      if (isUnknown) throw look.error
      isUnknown = true
      await ctx.sleep(ctx.pollMs ?? RUN_LOOK_MS)
      continue
    }
    isUnknown = false
    const { data } = look
    const turn = runTurn(data)
    if (turn.kind !== 'working' && !(turn.kind === 'scope_open' && isScanAtWork(home, runId))) return data
    view.show(data, turn.kind === 'working' ? turn.at : 'review/waiting')
    hasLooked = true
    await onLook(data)
    await ctx.sleep(ctx.pollMs ?? RUN_LOOK_MS)
  }
}

/** How often a wait looks at a run. */
export const RUN_LOOK_MS = 5_000
export const isServerGone = error => error instanceof RpcError && error.failure.kind === 'unreachable'
/** @param {string} runId @param {Error} error */
export const serverGoneText = (runId, error) =>
  `Kovo's server went away while run ${runId} was at work, so the wait is over. ${error.message} ` +
  `Once Kovo runs again, \`${kovoCommand(['wait', runId, '--json'])}\` goes on.`

/**
 * The answer about a run that waits for the user or is over, for `kovo scan` and `kovo wait`: what the scan was asked comes from its
 * record, or is what a scan does without options. Once an answer has written the files of that end, the next ones only name those that
 * are there.
 * @param {string} command who answers @param {any} data its `runData` @param {string | null} endedAt null: it may have ended before
 * @param {string} [more] what the message says besides, before the link that it ends with
 */
export async function answerRun(ctx, flags, emit, command, conn, data, endedAt, more = '') {
  const { id: runId } = data.run
  const home = resolveHome(ctx, flags.dir)
  const { failOn, sarif: sarifFile, markdown, ...call } = readScan(home, runId)?.asked ?? {
    failOn: 'high', projectId: data.run.projectId ?? null, budget: { kind: 'custom', preset: null, usd: data.run.budgetUsd },
    ...{ target: null, personas: null, sarif: null, markdown: null },
  }
  const coverage = scanCoverage(home, data)
  const asked = { ...call, target: call.target === null ? null : coveredTarget(call.target, coverage) }
  const { budget, personas } = asked
  const shown = emit ? shownScans(home, [data]) : {}
  const turn = runTurn(data)
  const end = scanEnd(runId, data)
  if (turn.kind !== 'over') {
    const link = await dashboardLink(ctx, conn, runId)
    const extra = { ...asked, dashboardLink: link.dashboardLink, ...shown }
    nameEnd(ctx, home, end)
    if (turn.kind === 'needs_user') return runHeld(ctx, emit, command, runId, data, turn.hold, extra, more, link)
    return scopeOpen(ctx, emit, home, runId, extra, more, link)
  }
  const repeats = endedAt === null && hadFiles(home, runId, data)
  const written = {}
  const sarif = await exportReport(ctx, conn, runId, 'sarif', data)
  if (repeats) {
    for (const [kind, path] of Object.entries({ sarif: sarifFile, markdown })) if (path !== null && existsSync(path)) written[kind] = path
  } else if (sarifFile !== null) written.sarif = writeOutput(ctx, sarifFile, sarif.content)
  if (markdown !== null && !repeats) {
    try {
      written.markdown = writeOutput(ctx, markdown, (await exportReport(ctx, conn, runId, 'markdown', data)).content)
    } catch (error) {
      if (!flags.json) ctx.err(`[kovo] Markdown export skipped: ${error.message}`)
    }
  }
  const reportable = sarifReportableFindings(sarif.content)
  const seenLive = await readLiveVerified(ctx, conn, runId, data)
  const summary = summarizeRun(data, seenLive, reportable)
  const exitCode = determineExitCode(reportable, failOn, data.run.status)
  const exported = repeats
    ? await exportOrFailed(() => exportedRun({ home, cwd: ctx.cwd, nowMs: ctx.now(), runData: data, repo: { kind: 'auto' } }))
    : await exportToRepo(ctx, { dir: flags.dir }, conn, data, seenLive, sarif.content, endedAt)
  const routes = routeSentence(routeSurface(data))
  const leftOut = leftOutSentence(call.target, coverage)
  const refused = await refusedCalls(ctx, conn)
  const link = await dashboardLink(ctx, conn, runId)
  nameEnd(ctx, home, end)
  if (!repeats) nameEnd(ctx, home, scanFiles(runId, data))
  if (emit) {
    const found = {
      ...summary, runId, budget, target: asked.target, personas, failOn, dashboardLink: link.dashboardLink, reports: written,
      export: exported, ...shown,
    }
    const reached = [routes, leftOut].filter(Boolean).join(' ')
    const result = scanResultMessage(summary, exitCode, failOn, seenLive, reached, exported)
    const message = refused === '' ? result : `${refused} ${result}`
    return emit(SCAN_STATUS[exitCode], `${message}${personas === null ? '' : personaHint(personas)}${more}${openResults(link)}`, found)
  }
  printSummary(ctx, summary)
  if (refused !== '') ctx.out(`AI model  : ${refused}`)
  if (routes) ctx.out(`Routes    : ${routes}`)
  if (leftOut) ctx.out(`Addresses : ${leftOut}`)
  ctx.out(`Budget    : ${budgetLabel(budget)}`)
  ctx.out('')
  for (const [kind, path] of Object.entries(written)) ctx.out(`${kind.padEnd(9)} : ${path}`)
  ctx.out(exportLine(exported))
  ctx.out(viewLine(link))
  const failedAt = exitCode === 2 ? `FAIL (verified findings >= ${failOn})` : `INCOMPLETE (run ${summary.status})`
  ctx.out(`Result    : ${exitCode === 0 ? 'PASS' : failedAt}`)
  return agentExitCode(command, SCAN_STATUS[exitCode])
}

/**
 * The run has not begun: nobody approved what it may scan, which `kovo scan` does itself unless it is cut off before.
 * @param {string} more @param {import('./dashboard-link.mjs').ShownLink} link
 */
function scopeOpen(ctx, emit, home, runId, extra, more, link) {
  const cutOff = readScan(home, runId) !== null
  const message = cutOff
    ? `Run ${runId} has not begun: the \`kovo scan\` that made it was cut off before that. Stop it, then run the same scan again.`
    : `Run ${runId} has not begun: somebody has to approve in the dashboard what it may scan.`
  const text = cutOff ? 'Stop the run, then run the same scan again' : 'Stop the run instead'
  const fixes = [{ text, command: kovoCommand(['runs', 'stop', runId]) }]
  if (emit) {
    const said = `${message}${more}${openScan(link)}`
    return emit(cutOff ? 'error' : 'needs_human', said, { runId, ...extra, status: 'waiting' }, fixes)
  }
  ctx.err(message)
  for (const fix of fixes) ctx.err(`  ${fix.text}: ${fix.command}`)
  ctx.err(viewLine(link))
  return 1
}

/** @param {{ approved: string[] }} personas */
function personaNote(personas) {
  return personas.approved.length ? ` signed in as ${personas.approved.join(', ')}` : ''
}

/**
 * Points the agent at the project's personas when the scan ran signed out, or at the pair a thin signed-in set misses.
 * @param {{ approved: string[], available: {handle: string}[],
 *   coverage: import('./persona-scan.mjs').PersonaCoverage }} p
 */
function personaHint(p) {
  // The coverage note is said once, in data.personas.coverage.hint.
  if (p.approved.length) return p.coverage.hint ? ` Coverage is ${p.coverage.kind}: read data.personas.coverage.hint.` : ''
  if (!p.available.length) return ''
  return ` This project has test accounts (${p.available.map(x => x.handle).join(', ')}) that this scan did not use; `
    + 'pass --persona <handle> (at least two, in different tenants) to test signed in.'
}

/**
 * The run is held, so the wait for it is over: `needs_human` (exit 3 of `kovo scan`) whose message carries the approval text or the
 * spent budget for the agent to relay, and whose remediation names the exact `kovo runs …` command for each answer.
 * @param {import('./run-hold.mjs').RunHold} hold a hold other than `none`
 * @param {string} more @param {import('./dashboard-link.mjs').ShownLink} link
 */
function runHeld(ctx, emit, command, runId, data, hold, extra, more, link) {
  const question = holdQuestion(runId, hold)
  const next = nextCommands(runId, data?.run?.status, hold)
  if (emit) {
    const pending = pendingApprovals(data)
    const payload = { runId, ...extra, status: data?.run?.status, hold, pendingApprovals: pending, nextCommands: next, question }
    return emit('needs_human', `${question}${more}${openScan(link)}`, payload, next)
  }
  ctx.err(question)
  for (const fix of next) ctx.err(`  ${fix.text}: ${fix.command}`)
  ctx.err(viewLine(link))
  return agentExitCode(command, 'needs_human')
}

/**
 * What the scan reached, for the agent to tell the user (`''`: the report does not record it).
 * @param {import('./run-export.mjs').RouteSurface} surface
 */
function routeSentence(surface) {
  if (surface.kind === 'not_recorded') return ''
  const { found, requested, proved, notRequested } = surface
  return `Kovo found ${found} route(s) (not a count of every route in the app), sent requests to ${requested}, `
    + `ran a proof on ${proved}, and never requested ${notRequested.length}.`
}

/** One line for the agent: the gate result, what the scan reached and where the readable report is. */
function scanResultMessage(summary, exitCode, failOn, live, routes, exported) {
  const seenLive = liveVerifiedSentence(live, 'data.liveVerified.findings')
  // "No verified findings" would read as nothing found where the other level holds some.
  const passed = `no ${seenLive ? `${LEVEL_NAMES.tier_1_proved} findings` : 'verified findings'} at or above ${failOn}`
  const result = exitCode === 0
    ? `Run ${summary.id} passed: ${passed}.`
    : exitCode === 2
      ? `Run ${summary.id} found ${summary.findings.verified} verified finding(s); at least one is at or above ${failOn}.`
      : `Run ${summary.id} did not complete (status ${summary.status}).`
  const reached = [result, seenLive, routes].filter(Boolean).join(' ')
  return exported.kind === 'written' ? `${reached} Give the user the report path: ${exported.report}` : reached
}
