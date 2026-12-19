// `kovo runs ...` and `kovo scan ...` — headless scans driven entirely over Kovo's Web-RPC.
// Never runs an in-process scanner: every step is a server function call on the running server.
import { randomUUID } from 'node:crypto'
import { AGENT_EXIT_CODES, AGENT_SCHEMA_VERSION, emitAgentEnvelope } from './agent-envelope.mjs'
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, isAbsolute, resolve } from 'node:path'
import { SEVERITY_RANK, findingProjection, isListedFinding, isReportableFinding, redactText } from './fix-prompt.mjs'
import { assertModelCredit } from './model-credit.mjs'
import {
  LIVE_DEFAULT_BUDGET_PRESET, LIVE_DEFAULT_MAX_RPS, confirmationQuestion, confirmationRemediation, gateScanTarget, normalizeOrigin,
} from './live-target.mjs'
import { exportRunToRepo } from './run-export.mjs'
import { resolveConnection, resolveHome, rpcCall } from './rpc.mjs'
import { readState } from './stack.mjs'
import { CliError, parseIntOption, parseNumberOption, table } from './util.mjs'

export const FAIL_ON_LEVELS = Object.freeze(['critical', 'high', 'medium', 'low'])
export const TERMINAL_STATUSES = Object.freeze(['complete', 'failed', 'stopped', 'paused', 'budget_paused'])
export const DEFAULT_GOAL = 'Find, verify, and report exploitable security vulnerabilities in the approved origins.'
/**
 * Named spend caps (USD). Mirrors `budgetPresets` in src/domain/primitives.ts (this zero-dependency
 * package cannot import src/); tests/budget-presets.test.ts pins the two tables equal.
 */
export const BUDGET_PRESETS = Object.freeze({ quick: 10, standard: 25, deep: 50 })
const DEFAULT_BUDGET_PRESET = 'standard'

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

function requireRunId(raw) {
  if (!raw || !UUID_RE.test(String(raw))) throw new CliError('A run id (UUID) is required, e.g. `kovo runs inspect <run-id>`.')
  return String(raw)
}

function connect(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const state = readState(home)
  const fallback = state.port ? { url: `http://${state.bind && !['0.0.0.0', '::', 'localhost'].includes(state.bind) ? state.bind : '127.0.0.1'}:${state.port}`, origin: `http://127.0.0.1:${state.port}` } : undefined
  return resolveConnection(ctx, { url: flags.url, token: flags.token, home, fallback })
}

/**
 * Compact, stable summary of `runData` (no raw HTTP exchanges or evidence bodies). Counts follow the
 * server finding projection: report-excluded and operator-suppressed rows never count.
 */
export function summarizeRun(data, reportable) {
  const run = data?.run ?? {}
  const findings = (Array.isArray(data?.findings) ? data.findings : []).filter(f => isListedFinding(f) && findingProjection(f).disposition !== 'suppressed')
  const byId = new Map(findings.map(f => [f?.id, f]))
  // `reportable` (from SARIF) wins; its severity is already effective and its status the reportable tier.
  const verified = reportable
    ? reportable.map(r => {
      const f = byId.get(r.id)
      return { id: r.id, severity: r.severity, status: r.status, title: f?.title, origin: f?.origin, cwe: f?.cwe }
    })
    : findings.filter(isReportableFinding).map(f => ({
      id: f.id, severity: findingProjection(f).effectiveSeverity, status: f.status, title: f.title, origin: f.origin, cwe: f.cwe,
    }))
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
    totals: data?.projection?.totals,
    findings: {
      total: findings.length,
      verified: verified.length,
      bySeverity: severityBreakdown(verified),
      byStatus: findings.reduce((acc, f) => ({ ...acc, [f.status]: (acc[f.status] ?? 0) + 1 }), {}),
    },
    verifiedFindings: verified
      .sort((a, b) => severityRank(b.severity) - severityRank(a.severity))
      .map(f => ({ id: f.id, severity: canonicalSeverity(f.severity), status: f.status, title: f.title, origin: f.origin, cwe: f.cwe ?? null })),
    reports: (Array.isArray(data?.reports) ? data.reports : []).map(r => ({ id: r.id, version: r.version })),
  }
}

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
}

function writeOutput(ctx, path, content) {
  const target = isAbsolute(path) ? path : resolve(ctx.cwd, path)
  mkdirSync(dirname(target), { recursive: true })
  writeFileSync(target, content, { mode: 0o600 })
  return target
}

export async function cmdRunsList(ctx, flags) {
  const conn = connect(ctx, flags)
  const limit = parseIntOption('limit', flags.limit ?? '20', { min: 1, max: 1000 })
  if (flags.project && !UUID_RE.test(flags.project)) throw new CliError('--project must be a project id (UUID).')
  const workspace = await rpcCall(ctx, conn, 'workspaceData', undefined)
  let runs = (workspace?.recentRuns ?? []).map(r => ({ ...r, createdAt: r.startedAt }))
  if (runs.length) {
    // The run-shell index lists every run in the workspace (newest first), not just the recent 15.
    const shell = await rpcCall(ctx, conn, 'runShellData', { runId: runs[0].id })
    if (Array.isArray(shell?.runs) && shell.runs.length) runs = shell.runs
  }
  if (flags.project) runs = runs.filter(r => r.projectId === flags.project)
  runs = runs.slice(0, limit)
  if (flags.json) {
    ctx.out(JSON.stringify(runs.map(r => ({ id: r.id, projectId: r.projectId, projectName: r.projectName, status: r.status, phase: r.phase, findings: r.findings, createdAt: r.createdAt, goal: r.goal })), null, 2))
    return 0
  }
  if (!runs.length) {
    ctx.out('No runs yet. Start one with `kovo scan --origin <url>`.')
    return 0
  }
  ctx.out(table(runs.map(r => [r.id, r.status, r.phase, r.findings ?? '', r.projectName ?? '', r.createdAt ? new Date(r.createdAt).toISOString() : '']),
    ['RUN', 'STATUS', 'PHASE', 'FINDINGS', 'PROJECT', 'CREATED']))
  return 0
}

export async function cmdRunsInspect(ctx, flags, positionals) {
  const runId = requireRunId(positionals[0])
  const conn = connect(ctx, flags)
  const summary = summarizeRun(await rpcCall(ctx, conn, 'runData', { runId }))
  if (flags.json) ctx.out(JSON.stringify(summary, null, 2))
  else printSummary(ctx, summary)
  return 0
}

async function exportReport(ctx, conn, runId, format, data) {
  if (format === 'json') {
    const summary = summarizeRun(data ?? await rpcCall(ctx, conn, 'runData', { runId }))
    return { filename: `kovo-run-${runId.slice(0, 8)}.json`, content: `${JSON.stringify(summary, null, 2)}\n` }
  }
  if (format === 'sarif') {
    const latest = (data ?? await rpcCall(ctx, conn, 'runData', { runId }))?.reports?.[0]
    const res = await rpcCall(ctx, conn, 'exportSarifAction', latest?.id ? { runId, reportId: latest.id } : { runId })
    return { filename: res.filename, content: res.content }
  }
  if (format === 'markdown') {
    const latest = (data ?? await rpcCall(ctx, conn, 'runData', { runId }))?.reports?.[0]
    if (!latest?.id) throw new CliError(`Run ${runId} has no report yet; Markdown export needs a completed report.`)
    const res = await rpcCall(ctx, conn, 'downloadReportMarkdown', { runId, reportId: latest.id })
    return { filename: res.filename, content: res.content }
  }
  throw new CliError(`--format must be sarif, markdown, or json (got "${format}").`)
}

export async function cmdRunsExport(ctx, flags, positionals) {
  const runId = requireRunId(positionals[0])
  const format = flags.format ?? 'sarif'
  if (!['sarif', 'markdown', 'json'].includes(format)) throw new CliError(`--format must be sarif, markdown, or json (got "${format}").`)
  const conn = connect(ctx, flags)
  const report = await exportReport(ctx, conn, runId, format)
  if (flags.out) {
    const path = writeOutput(ctx, flags.out, report.content)
    ctx.err(`[kovo] Wrote ${format} report to ${path}`)
  } else {
    ctx.write(report.content.endsWith('\n') ? report.content : `${report.content}\n`)
  }
  return 0
}

/**
 * Write the readable copy of a run into its repo's `.kovo/runs/<run-id>/` (run-export.mjs). A write failure is
 * reported as `failed` so a scan still returns its gate exit code.
 * @returns {Promise<import('./run-export.mjs').RunExportResult | { kind: 'failed', reason: string }>}
 */
async function exportToRepo(ctx, flags, conn, data, sarifContent, endedAt) {
  try {
    return await exportRunToRepo({
      home: resolveHome(ctx, flags.dir),
      cwd: ctx.cwd,
      nowMs: ctx.now(),
      runData: data,
      sarifContent,
      reportable: sarifReportableFindings(sarifContent),
      repo: flags.repo === undefined ? { kind: 'auto' } : { kind: 'flag', repo: flags.repo },
      endedAt,
      dashboardUrl: `${conn.origin}/runs/${data?.run?.id}`,
    })
  } catch (error) {
    return { kind: 'failed', reason: redactText(error?.message ?? error) }
  }
}

function exportLine(result) {
  if (result.kind === 'written') return `Report    : ${result.report}`
  return `Report    : not written to a repo (${result.kind === 'failed' ? `export failed: ${result.reason}` : result.reason})`
}

/** `kovo run export <run-id> [--repo <path>] [--json]`: (re)write the readable copy of any run into its repo. */
export async function cmdRunExportToRepo(ctx, flags, positionals) {
  const started = ctx.now()
  const emit = (status, data) => {
    if (!flags.json) {
      ;(status === 'ok' ? ctx.out : ctx.err)(data.message)
      return AGENT_EXIT_CODES[status]
    }
    return emitAgentEnvelope({
      schemaVersion: AGENT_SCHEMA_VERSION,
      command: 'run export',
      status,
      exitCode: AGENT_EXIT_CODES[status],
      data,
      warnings: [],
      remediation: [],
      telemetry: { durationMs: Math.max(0, Math.floor(ctx.now() - started)), runId: data.runId ?? null },
    }, { write: ctx.write })
  }
  let runId, conn, data, sarif
  try {
    runId = requireRunId(positionals[0])
    conn = connect(ctx, flags)
    data = await rpcCall(ctx, conn, 'runData', { runId })
    sarif = await exportReport(ctx, conn, runId, 'sarif', data)
  } catch (error) {
    if (!(error instanceof CliError) || !flags.json) throw error
    const hint = error.hint ? ` (${redactText(error.hint)})` : ''
    return emit('error', { runId: runId ?? null, message: `${redactText(error.message)}${hint}` })
  }
  const result = await exportToRepo(ctx, flags, conn, data, sarif.content, null)
  if (result.kind === 'written') {
    return emit('ok', { runId, export: result, message: `Wrote run ${runId} to ${result.dir}. Give the user the report path: ${result.report}` })
  }
  if (result.kind === 'skipped') return emit('ok', { runId, export: result, message: `Run ${runId} was not written to a repo: ${result.reason}` })
  return emit('error', { runId, export: result, message: `Export of run ${runId} failed: ${result.reason}` })
}

function hostLabel(origin) {
  try {
    return new URL(origin).host
  } catch {
    return origin
  }
}

/**
 * Stop before the first scan of a live app: one `needs_human` envelope (exit 3) whose `data.question` the agent
 * relays verbatim, then records the user's own answer with `kovo target confirm`.
 */
function emitNeedsConfirmation(ctx, flags, started, target, limits) {
  const question = confirmationQuestion(target.origin, limits)
  const remediation = confirmationRemediation(target.origin)
  const message =
    `${target.origin} is a live app, not Kovo's local lab. ` +
    `Ask the user this question word for word and wait for their own answer: ${question}`
  if (!flags.json) {
    ctx.err(message)
    for (const fix of remediation) ctx.err(fix.command ? `  ${fix.text} ${fix.command}` : `  ${fix.text}`)
    return AGENT_EXIT_CODES.needs_human
  }
  return emitAgentEnvelope({
    schemaVersion: AGENT_SCHEMA_VERSION,
    command: 'scan',
    status: 'needs_human',
    exitCode: AGENT_EXIT_CODES.needs_human,
    data: {
      target: { kind: 'needs_confirmation', origin: target.origin, previousOrigin: target.previous?.origin ?? null },
      question,
      limits,
      message,
    },
    warnings: [],
    remediation,
    telemetry: { durationMs: Math.max(0, Math.floor(ctx.now() - started)), runId: null },
  }, { write: ctx.write })
}

export async function cmdScan(ctx, flags) {
  const started = ctx.now()
  const origins = [...new Set((flags.origin ?? []).map(o => normalizeOrigin(o)))]
  if (!origins.length && !flags.project) throw new CliError('Provide at least one --origin <url> (or --project <id>).', { hint: 'kovo scan --origin https://staging.example.com' })
  if (flags.project && !UUID_RE.test(flags.project)) throw new CliError('--project must be a project id (UUID).')
  const failOn = flags['fail-on'] ?? 'high'
  if (!FAIL_ON_LEVELS.includes(failOn)) throw new CliError(`--fail-on must be one of ${FAIL_ON_LEVELS.join('|')} (got "${failOn}").`)
  const tierRaw = parseIntOption('tier', flags.tier, { min: 0, max: 3 })
  resolveScanBudget(flags)
  const maxRpsFlag = parseIntOption('max-rps', flags['max-rps'], { min: 1, max: 1000 })
  const timeoutSec = parseIntOption('timeout', flags.timeout ?? '3600', { min: 10, max: 7 * 24 * 3600 })
  const pollMs = ctx.pollMs ?? 5_000
  const log = flags.json ? () => {} : ctx.err
  const home = resolveHome(ctx, flags.dir)
  const conn = connect(ctx, flags)

  // 0. Target: Kovo's own lab, or a live app that needs the user's recorded permission first (live-target.mjs).
  let projectId = flags.project ?? null
  const detail = projectId ? await rpcCall(ctx, conn, 'projectData', { projectId }) : null
  const projectOrigins = (detail?.assets ?? []).filter(a => !a.thirdParty).map(a => a.origin)
  const target = gateScanTarget(home, { origins: [...origins, ...projectOrigins], projectId })
  const live = target.kind !== 'local_lab'
  const budget = resolveScanBudget(flags, live ? LIVE_DEFAULT_BUDGET_PRESET : DEFAULT_BUDGET_PRESET)
  const budgetUsd = budget.usd
  const maxRps = maxRpsFlag ?? (live ? LIVE_DEFAULT_MAX_RPS : undefined)
  if (target.kind === 'too_many_live') {
    const hint = `kovo scan --origin ${target.origins[0]}`
    throw new CliError(`Scan one live app at a time (got ${target.origins.join(', ')}).`, { exitCode: 8, hint })
  }
  if (target.kind === 'needs_confirmation') return emitNeedsConfirmation(ctx, flags, started, target, { maxRps, budgetUsd })
  const production = target.kind === 'live' && target.confirmation.kind === 'production'
  if (production && tierRaw === 3) {
    const hint = 'Drop --tier 3, or test staging.'
    throw new CliError('Production scans run read-only, so --tier 3 (which changes data) is refused.', { exitCode: 8, hint })
  }
  // The server derives its read-only `prod_readonly` mode for a public project below tier 3 without `yolo`.
  const policy = production ? { approvalPolicy: 'strict' } : {}
  const targetSummary = target.kind === 'live'
    ? { kind: 'live', environment: target.confirmation.kind, origin: target.confirmation.origin }
    : { kind: 'local_lab' }
  if (target.kind === 'live') log(`[kovo] Live target ${target.confirmation.origin} (${target.confirmation.kind}); ${maxRps} req/s max.`)
  await assertModelCredit(ctx, home, conn)

  // 1. Project: reuse --project (adding any new --origin as first-party assets) or create one.
  if (projectId) {
    const known = new Set((detail?.assets ?? []).map(a => a.origin))
    for (const origin of origins.filter(o => !known.has(o))) {
      await rpcCall(ctx, conn, 'addProjectAsset', { requestId: randomUUID(), projectId, origin, source: 'kovo CLI', thirdParty: false })
    }
  } else {
    const name = (flags.name ?? `CLI scan · ${origins.map(hostLabel).join(', ')}`).slice(0, 160)
    const project = await rpcCall(ctx, conn, 'createProject', { requestId: randomUUID(), name, seeds: origins, environment: 'public' })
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
    ...(tierRaw !== undefined ? { capabilityTier: tierRaw } : {}),
    budgetUsd,
    ...(maxRps !== undefined ? { maxRpsPerOrigin: maxRps } : {}),
    ...policy,
  }
  const created = await rpcCall(ctx, conn, 'createRun', runInput)
  const runId = created?.id
  if (!runId) throw new CliError('createRun returned no run id.')
  log(`[kovo] Created run ${runId} with budget ${budgetLabel(budget)}; waiting for discovery to finish ...`)

  // 3. Approve scope once discovery lands in review (bounded wait).
  const deadline = ctx.now() + timeoutSec * 1000
  let data = await rpcCall(ctx, conn, 'runData', { runId })
  while (!(data?.run?.phase === 'review' && data?.run?.status === 'waiting' && !data?.subdomainDiscoveryPending)) {
    if (data?.run && !['consent', 'discovery', 'review'].includes(data.run.phase)) break
    if (TERMINAL_STATUSES.includes(data?.run?.status) && data?.run?.phase !== 'review') break
    if (ctx.now() >= deadline) throw new CliError(`Timed out waiting for run ${runId} discovery.`)
    await ctx.sleep(Math.min(pollMs, 2_000))
    data = await rpcCall(ctx, conn, 'runData', { runId })
  }
  if (data?.run?.phase === 'review') {
    const candidates = Array.isArray(data.run.candidates) ? data.run.candidates : []
    const wanted = new Set(origins)
    let assetIds = candidates.filter(c => !c.thirdParty && wanted.has(c.origin)).map(c => c.id)
    if (!assetIds.length && !origins.length) {
      assetIds = Array.isArray(data.recommendedScopeAssetIds) && data.recommendedScopeAssetIds.length
        ? data.recommendedScopeAssetIds
        : candidates.filter(c => !c.thirdParty).map(c => c.id)
    }
    if (!assetIds.length) throw new CliError(`None of the requested origins are scannable candidates for run ${runId}.`)
    await rpcCall(ctx, conn, 'commandRun', {
      requestId: randomUUID(),
      runId,
      action: 'scope',
      assetIds,
      expectedScopeRevision: Number(data.run.scopeRevision ?? 0),
      consent: true,
      ...(tierRaw !== undefined ? { capabilityTier: tierRaw } : {}),
      budgetUsd,
      ...(maxRps !== undefined ? { maxRpsPerOrigin: maxRps } : {}),
      ...policy,
    })
    log(`[kovo] Approved ${assetIds.length} origin(s); scan started.`)
  }

  if (flags.wait === false) {
    const url = `${conn.origin}/runs/${runId}`
    if (flags.json) ctx.out(JSON.stringify({ runId, projectId, budget, target: targetSummary, url }, null, 2))
    else ctx.out(runId)
    return 0
  }

  // 4. Wait for a terminal status.
  let lastLine = ''
  data = await rpcCall(ctx, conn, 'runData', { runId })
  while (!TERMINAL_STATUSES.includes(data?.run?.status)) {
    const line = `${data?.run?.phase}/${data?.run?.status}`
    if (line !== lastLine) {
      log(`[kovo] ${runId.slice(0, 8)} ${line}`)
      lastLine = line
    }
    if (ctx.now() >= deadline) {
      await rpcCall(ctx, conn, 'commandRun', { requestId: randomUUID(), runId, action: 'stop' }).catch(() => {})
      throw new CliError(`Scan timed out after ${timeoutSec}s; run ${runId} was stopped.`, { hint: `Inspect it with \`kovo runs inspect ${runId}\`.` })
    }
    await ctx.sleep(pollMs)
    data = await rpcCall(ctx, conn, 'runData', { runId })
  }

  // 5. Reports + exit code.
  const endedAt = new Date(ctx.now()).toISOString()
  const written = {}
  const sarif = await exportReport(ctx, conn, runId, 'sarif', data)
  if (flags.sarif) written.sarif = writeOutput(ctx, flags.sarif, sarif.content)
  if (flags.markdown) {
    try {
      written.markdown = writeOutput(ctx, flags.markdown, (await exportReport(ctx, conn, runId, 'markdown', data)).content)
    } catch (error) {
      log(`[kovo] Markdown export skipped: ${error.message}`)
    }
  }
  const reportable = sarifReportableFindings(sarif.content)
  const summary = summarizeRun(data, reportable)
  const exitCode = determineExitCode(reportable, failOn, data?.run?.status)
  const exported = await exportToRepo(ctx, { dir: flags.dir }, conn, data, sarif.content, endedAt)
  if (flags.json) {
    const url = `${conn.origin}/runs/${runId}`
    const out = { ...summary, budget, target: targetSummary, failOn, exitCode, url, reports: written, export: exported }
    ctx.out(JSON.stringify(out, null, 2))
  } else {
    printSummary(ctx, summary)
    ctx.out(`Budget    : ${budgetLabel(budget)}`)
    ctx.out('')
    for (const [kind, path] of Object.entries(written)) ctx.out(`${kind.padEnd(9)} : ${path}`)
    ctx.out(exportLine(exported))
    ctx.out(`View      : ${conn.origin}/runs/${runId}`)
    ctx.out(`Result    : ${exitCode === 0 ? 'PASS' : exitCode === 2 ? `FAIL (verified findings >= ${failOn})` : `INCOMPLETE (run ${summary.status})`}`)
  }
  return exitCode
}
