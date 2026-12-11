#!/usr/bin/env -S node --disable-proto=delete --enable-experimental-regexp-engine-on-excessive-backtracks --regexp-backtracks-before-fallback=10000
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import { tmpdir } from 'node:os'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import type { CapabilityTier } from '../src/domain.ts'
import { formatUnverifiedLeadsJson, selectStoredLeads, selectUnverifiedLeads } from '../src/server/app/export/leads-export.ts'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { autoCertifyAdvisoriesForRun, runAdvisoryCli } from '../src/server/app/cli/advisory-cli.ts'
import { loadKnownAdvisoriesFile, type KnownAdvisoryRecord } from '../src/server/app/export/advisory-export.ts'
import { loadExportRedactionPolicy } from '../src/server/app/export/export-redaction-policy.ts'
import { armRunSeedSurface, disarmRunSeedSurface, parseSeedSurfaceLeads, type SeedSurfaceLead } from '../src/server/engine/seed-surface.ts'
import {
  inspectExternalReport, stampExternalReportIntake, type ExternalReportIntake,
} from '../src/server/discovery/external-report-intake.ts'
import { Execution, productionTurnTimeouts } from '../src/server/execution.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { assertLocalLabAllowed, getSharedLabRunner, LabRunner } from '../src/server/lab-runner.ts'
import { acquireScanFsSentinel, type ScanFsSentinel } from '../src/server/runtime/lab/lab-fs-sentinel-handoff.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { exportReportMarkdown } from '../src/server/report-export.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import { Store } from '../src/server/store.ts'
import { hydrateCliResumeRun, loadCliResumeRun } from './lib/cli-resume-run.ts'
import { armRunCodeAuditorBackend, disarmRunCodeAuditorBackend } from '../src/server/engine/code-auditor-backend.ts'
import {
  CLI_DEFAULT_BUDGET_REQUESTS, CLI_DEFAULT_LAB_HEALTH_PATH, CLI_DEFAULT_LAB_PORT, CLI_DEFAULT_LOCAL_LAB_BUDGET_REQUESTS,
  formatCliHelp, parseCliArgs, validateOriginForCli, type CliOptions,
} from './lib/cli-args.ts'
import { cliPersonaCreateInput, loadPersonaFile, type ParsedPersonaConfig } from './lib/cli-persona-file.ts'
import { determineExitCodeFromSarif, projectCliFindings, sarifReportableFindings } from './lib/cli-exit-code.ts'
import { computeGitDiffScope, mountLocalReposReadOnlyCopy } from './lib/cli-repo-mount.ts'
import { assertCliObjectPrototypeIntegrity, hardenCliProcess } from './lib/cli-process-hardening.ts'

export { formatCliHelp, parseCliArgs, type CliOptions, type FailOnSeverity } from './lib/cli-args.ts'
export { loadPersonaFile, type ParsedPersonaConfig } from './lib/cli-persona-file.ts'
export { determineExitCode, determineExitCodeFromSarif, projectCliFindings, sarifReportableFindings } from './lib/cli-exit-code.ts'
export { CLI_LOCAL_REPO_OWNER, cliLocalRepoName, computeGitDiffScope, mountLocalReposReadOnlyCopy } from './lib/cli-repo-mount.ts'
export { assertCliObjectPrototypeIntegrity, hardenCliProcess, type CliHardeningStatus } from './lib/cli-process-hardening.ts'

/** Max seed-surface file size (the ablation use case is 1-5 routes; `MAX_SEED_SURFACE_LEADS` bounds the parsed array). */
export const MAX_SEED_SURFACE_FILE_BYTES = 64 * 1024

/**
 * Load + strictly validate a `--seed-surface` file before any SQLite / engine work (missing, non-regular, oversized,
 * malformed JSON, or any invalid lead throws). Leads naming an `origin` must match an approved `--origin`.
 */
export function loadSeedSurfaceFile(path: string, approvedOrigins: readonly string[]): SeedSurfaceLead[] {
  let size: number
  try {
    const st = statSync(path)
    if (!st.isFile()) throw new Error('not a regular file')
    size = st.size
  } catch (err) {
    throw new Error(`Invalid --seed-surface "${path}": ${err instanceof Error ? err.message : String(err)}`)
  }
  if (size > MAX_SEED_SURFACE_FILE_BYTES) throw new Error(`Invalid --seed-surface "${path}": file exceeds ${MAX_SEED_SURFACE_FILE_BYTES} bytes.`)
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw new Error(`Invalid --seed-surface "${path}": malformed JSON (${err instanceof Error ? err.message : String(err)}).`)
  }
  let leads: SeedSurfaceLead[]
  try {
    leads = parseSeedSurfaceLeads(raw)
  } catch (err) {
    throw new Error(`Invalid --seed-surface "${path}": ${err instanceof Error ? err.message : String(err)}.`)
  }
  const approved = new Set(approvedOrigins.map(o => o.replace(/\/$/, '').toLowerCase()))
  const outside = leads.find(l => l.origin !== undefined && !approved.has(l.origin))
  if (outside) throw new Error(`Invalid --seed-surface "${path}": lead origin ${outside.origin} is not an approved --origin.`)
  return leads
}

/**
 * Operator-requested engine wall-clock budget for an explicit `--timeout-sec`: the timeout minus a finalize margin
 * (10%, capped at 2 minutes, never below 1 minute) so the engine winds down and writes its report before the CLI
 * deadline stops the run. `undefined` without an explicit `--timeout-sec` keeps the workload-scaled default.
 */
export function cliRequestedRunDurationMs(opts: Pick<CliOptions, 'timeoutSec' | 'timeoutExplicit'>): number | undefined {
  if (!opts.timeoutExplicit || !Number.isFinite(opts.timeoutSec) || opts.timeoutSec <= 0) return undefined
  const totalMs = Math.floor(opts.timeoutSec) * 1000
  return Math.max(60_000, totalMs - Math.min(120_000, Math.floor(totalMs * 0.1)))
}

/**
 * `Execution` wall-clock options for the CLI. An explicit `--timeout-sec` is the run's authoritative budget
 * (`maxDurationMs` → `resolveRunWallClockBudget`'s `explicitMs`), so it is honored both above AND below the
 * workload-scaled default; `requestedMaxDurationMs` is only a floor, which let a 300s CLI poll loop abort a run
 * still budgeted at the scaled ~630s. Without an explicit flag the scaled default is unchanged.
 */
export function cliExecutionDurationOptions(opts: Pick<CliOptions, 'timeoutSec' | 'timeoutExplicit'>): { maxDurationMs?: number } {
  const maxDurationMs = cliRequestedRunDurationMs(opts)
  return maxDurationMs !== undefined ? { maxDurationMs } : {}
}

/**
 * Capability tier when `--tier` is omitted: `--local-lab` runs Tier 3 (lab state changes), a `--persona` scan Tier 2
 * (authenticated HTTP / WS), an unauthenticated live-target scan Tier 1, and a source-only scan Tier 0.
 */
export function cliDefaultCapabilityTier(opts: Pick<CliOptions, 'tier' | 'localLab' | 'personas'>, hasLiveTarget: boolean): CapabilityTier {
  if (opts.tier !== undefined) return opts.tier
  if (opts.localLab) return 3
  if (opts.personas.length > 0) return 2
  return hasLiveTarget ? 1 : 0
}

/** CLI scan run profile (narrower than the domain defaults: one bounded headless scan per process). */
const CLI_WORKER_CONCURRENCY = 4
const CLI_WORKER_MAX_TURNS = 50
/** Ceiling on a CLI-booted lab's startup (also bounded by `--timeout-sec`). */
const CLI_LAB_BOOT_TIMEOUT_MS = 120_000

/**
 * The run's brokered-request budget: the operator's `--budget-requests` verbatim (the parser already bounds it to
 * `CLI_MAX_BUDGET_REQUESTS`), else the public / local-lab default. Never clamped silently below the accepted value.
 */
export function cliBudgetRequests(opts: Pick<CliOptions, 'budgetRequests' | 'localLab'>): number {
  return opts.budgetRequests ?? (opts.localLab ? CLI_DEFAULT_LOCAL_LAB_BUDGET_REQUESTS : CLI_DEFAULT_BUDGET_REQUESTS)
}

/** Best-effort startup recovery: a failure must not abort the scan, but it is reported (leaked lab containers). */
function warnRecoveryFailure(step: string): (err: unknown) => void {
  return err => console.error(`[kovo] ${step} failed; continuing: ${err instanceof Error ? err.message : String(err)}`)
}

/** `summary.json` spend: the run row's `spentUsd` when numeric and finite, else 0. */
export function cliSummarySpentUsd(run: { spentUsd?: unknown }): number {
  return typeof run.spentUsd === 'number' && Number.isFinite(run.spentUsd) ? run.spentUsd : 0
}

export async function runCli(argv: readonly string[]): Promise<0 | 1 | 2> {
  assertCliObjectPrototypeIntegrity()
  if (argv[0] === 'advisory') return runAdvisoryCli(argv.slice(1))
  let opts: CliOptions
  try {
    opts = parseCliArgs(argv)
  } catch (err) {
    console.error(`[kovo] ${err instanceof Error ? err.message : String(err)}`)
    return 1
  }

  if (opts.help || opts.command === 'help') {
    console.log(formatCliHelp())
    return 0
  }

  if (opts.localLab) {
    try {
      assertLocalLabAllowed('local-lab')
    } catch (err) {
      console.error(`[kovo] ${err instanceof Error ? err.message : String(err)}`)
      return 1
    }
  }

  if (opts.origins.length === 0 && opts.repos.length === 0) {
    console.error('[kovo] Provide at least one --origin <url> or --repo <path>. Run "kovo scan --help".')
    return 1
  }

  let validatedOrigins: string[]
  try {
    validatedOrigins = opts.origins.map(o => validateOriginForCli(o, opts.localLab))
  } catch (err) {
    console.error(`[kovo] ${err instanceof Error ? err.message : String(err)}`)
    return 1
  }

  // Compute offline PR-diff scoping before launching engine.
  const diffScopes: Array<{ repo: string; diffBase: string; changedFiles: string[] }> = []
  if (opts.diffBase) {
    if (opts.repos.length === 0) {
      console.error('[kovo] --diff-base requires at least one --repo <path>.')
      return 1
    }
    try {
      for (const repoPath of opts.repos) {
        const diff = computeGitDiffScope(repoPath, opts.diffBase)
        diffScopes.push({ repo: basename(repoPath), ...diff })
      }
    } catch (err) {
      console.error(`[kovo] Offline git diff scoping failed: ${err instanceof Error ? err.message : String(err)}`)
      return 1
    }
  }

  // Validate personas upfront (strict 0600 check before touching SQLite).
  let parsedPersonas: ParsedPersonaConfig[]
  try {
    parsedPersonas = opts.personas.map(p => loadPersonaFile(p, validatedOrigins, opts.localLab))
  } catch (err) {
    console.error(`[kovo] ${err instanceof Error ? err.message : String(err)}`)
    return 1
  }

  // Dev-only stage ablation: validate the seed surface fail-fast, before touching SQLite or booting anything.
  let seedLeads: SeedSurfaceLead[] | null = null
  if (opts.seedSurfacePath) {
    if (validatedOrigins.length === 0 && !opts.localLab) {
      console.error('[kovo] --seed-surface needs a live target to probe (--origin <url> or --local-lab).')
      return 1
    }
    try {
      seedLeads = loadSeedSurfaceFile(opts.seedSurfacePath, validatedOrigins)
    } catch (err) {
      console.error(`[kovo] ${err instanceof Error ? err.message : String(err)}`)
      return 1
    }
  }

  // Offline OSV/GHSA dedupe input: validate fail-fast before touching SQLite.
  let knownAdvisories: KnownAdvisoryRecord[] | undefined
  try {
    knownAdvisories = opts.knownAdvisoriesPath ? loadKnownAdvisoriesFile(opts.knownAdvisoriesPath) : undefined
  } catch (err) {
    console.error(`[kovo] --known-advisories: ${err instanceof Error ? err.message : String(err)}`)
    return 1
  }

  // External report intake: validate fail-fast before touching SQLite (stamped on the run once it exists).
  let externalReport: ExternalReportIntake | null = null
  try {
    externalReport = opts.reportPath ? inspectExternalReport(opts.reportPath) : null
  } catch (err) {
    console.error(`[kovo] ${err instanceof Error ? err.message : String(err)}`)
    return 1
  }

  mkdirSync(opts.outputDir, { recursive: true, mode: 0o700 })
  const dataDir = join(opts.outputDir, 'data')
  mkdirSync(dataDir, { recursive: true, mode: 0o700 })

  const labRunner = getSharedLabRunner()
  const storage = new Store(dataDir, { autoRecover: false })
  // One composition root for the whole CLI process: Execution reuses it (no second registry runtime owning
  // the OOB relay / canary broker), and the `finally` below disposes it so no listener or FD outlives the scan.
  const cliRuntime = getAppRuntime({ dataDir, store: storage, maintenance: false, autoStartMaintenance: false })
  await cliRuntime.startupRecover({ labRunner }).catch(warnRecoveryFailure('Startup recovery'))
  if (opts.localLab) {
    await labRunner.recoverAll(storage).catch(warnRecoveryFailure('Lab container recovery'))
  }
  const engine = new Execution(storage, {
    labRunner, deterministicOnly: opts.noLlm, runtime: cliRuntime, ...cliExecutionDurationOptions(opts),
    turnTimeouts: productionTurnTimeouts(),
  })
  let seededRunId: string | null = null
  let auditorRunId: string | null = null
  let scanSentinel: ScanFsSentinel | undefined

  try {
    const environment: 'public' | 'local-lab' = opts.localLab ? 'local-lab' : 'public'
    const budgetRequests = cliBudgetRequests(opts)
    const resume = opts.resumeRunId ? loadCliResumeRun(storage, opts.resumeRunId) : null // fail fast, before any boot

    // Boot multi-service --internal LabRunner stack when --local-lab + --repo is used without an external --origin
    // (or when --compose / --lab-seed / --iast explicitly requests managed container launch).
    const shouldBootLab = opts.localLab && opts.repos.length > 0 && (
      validatedOrigins.length === 0 || Boolean(opts.composeFile) || Boolean(opts.labSeedCommand) || opts.iast
    )
    const labBootId = randomUUID()
    // `ctx.prove.fileBoundary` sentinels: minted for a lab this CLI boots, else a matching 0600 descriptor hand-off.
    scanSentinel = acquireScanFsSentinel({
      bootLab: shouldBootLab, origins: validatedOrigins, baseDir: tmpdir(), env: process.env, runner: labRunner,
    })
    if (scanSentinel.refused) console.error(`[kovo] FS sentinel hand-off refused (${scanSentinel.refused}).`)
    const labPort = opts.labPort ?? CLI_DEFAULT_LAB_PORT
    const labConfig = {
      dockerComposeFile: opts.composeFile,
      internalPort: labPort,
      healthPath: opts.labHealthPath ?? CLI_DEFAULT_LAB_HEALTH_PATH,
      seedCommand: opts.labSeedCommand,
      iastEnabled: opts.iast,
      iastRuntime: 'node' as const,
    }
    let labHandle: Awaited<ReturnType<LabRunner['startLabTarget']>> | undefined
    if (shouldBootLab) {
      labHandle = await labRunner.startLabTarget({
        runId: labBootId,
        environment: 'local-lab',
        repoDir: opts.repos[0],
        storage,
        labConfig: { enabled: true, ...labConfig },
        signal: AbortSignal.timeout(Math.min(opts.timeoutSec * 1000, CLI_LAB_BOOT_TIMEOUT_MS)),
        ...(scanSentinel.mount ? { fsSentinelMount: scanSentinel.mount } : {}),
      })
    }

    const effectiveOrigins = validatedOrigins.length > 0
      ? (labHandle ? [...new Set([labHandle.origin, ...validatedOrigins])] : validatedOrigins)
      : (labHandle ? [labHandle.origin] : (opts.localLab ? [`http://127.0.0.1:${labPort}`] : ['https://static-audit.invalid']))

    const tier = cliDefaultCapabilityTier(opts, validatedOrigins.length > 0 || Boolean(labHandle))

    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: `CLI Scan (${basename(opts.outputDir)})`,
      seeds: effectiveOrigins,
      environment,
      // CLI already booted this stack via shared labRunner; enabled: false so Execution does not boot a duplicate (M-20).
      ...(labHandle ? { labConfig: { enabled: false, ...labConfig } } : {}),
    })

    const mountedRepos = opts.repos.length > 0
      ? mountLocalReposReadOnlyCopy(opts.repos, projectReposDir(dataDir, projectId))
      : []

    if (diffScopes.length > 0) {
      storage.upsertProjectSpecRaw(projectId, {
        name: `pr-diff-${opts.diffBase}`,
        kind: 'notes',
        content: diffScopes
          .map(d => `Repository: ${d.repo}\nDiff base: ${d.diffBase}...HEAD\nChanged files (${d.changedFiles.length}):\n${d.changedFiles.map(f => `- ${f}`).join('\n')}`)
          .join('\n\n'),
      })
    }

    const approvedPersonaIds: string[] = []
    for (const p of parsedPersonas) {
      const created = createProjectPersona(storage, cliPersonaCreateInput(p, projectId), p.headers)
      approvedPersonaIds.push(created.id)
    }

    const defaultGoalParts = [
      `Perform a Tier ${tier} defensive security assessment`,
      validatedOrigins.length ? `of ${validatedOrigins.join(', ')}` : 'over mounted source repositories',
      mountedRepos.length ? `with mounted repos: ${mountedRepos.join(', ')}.` : '.',
      diffScopes.length
        ? `PR-diff mode (${opts.diffBase}...HEAD): prioritize changed files and their callers: ${diffScopes.flatMap(d => d.changedFiles).slice(0, 40).join(', ')}.`
        : '',
    ]
    const goal = opts.goal || defaultGoalParts.filter(Boolean).join(' ')

    const { id: runId } = storage.createRun({
      requestId: randomUUID(),
      projectId,
      goal,
      sourceMode: 'public',
      capabilityTier: tier,
      budgetUsd: opts.budgetUsd,
      budgetRequests,
      maxRpsPerOrigin: opts.maxRps,
      workerConcurrency: CLI_WORKER_CONCURRENCY,
      workerMaxTurns: CLI_WORKER_MAX_TURNS,
    })
    scanSentinel.attach(runId)
    if (externalReport) stampExternalReportIntake(storage, runId, externalReport) // durable: never benchmark-eligible
    if (resume) console.error(`[kovo] --resume-run ${resume.priorRunId}: ${JSON.stringify(hydrateCliResumeRun(storage, runId, resume))}`)
    if (opts.auditorBackend) armRunCodeAuditorBackend((auditorRunId = runId), opts.auditorBackend)

    if (seedLeads) {
      armRunSeedSurface(runId, { leads: seedLeads, only: opts.seedSurfaceOnly })
      seededRunId = runId
    }

    storage.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
    const allAssetIds = storage.run(runId).candidates.map(c => c.id)

    storage.command({
      requestId: randomUUID(),
      runId,
      action: 'scope',
      expectedScopeRevision: 0,
      assetIds: allAssetIds,
      consent: true,
      capabilityTier: tier,
      approvedPersonaIds,
      budgetUsd: opts.budgetUsd,
      budgetRequests,
      maxRpsPerOrigin: opts.maxRps,
    })

    await engine.start() // local-lab: the OOB canary listener is bound before the first wake
    engine.wake()

    const deadline = Date.now() + opts.timeoutSec * 1000
    while (Date.now() < deadline) {
      const current = storage.run(runId)
      if (['complete', 'failed', 'stopped', 'paused', 'budget_paused'].includes(current.status)) {
        break
      }
      await delay(1_000)
    }

    let finalRun = storage.run(runId)
    if (finalRun.status === 'running') {
      storage.command({ requestId: randomUUID(), runId, action: 'stop' })
      finalRun = storage.run(runId)
    }

    // Gate-6 auto-certification runs before engine.stop() so the patch workflow still has its backend + lab.
    const advisory = opts.advisoryOut ? await autoCertifyAdvisoriesForRun({
      engine, storage, runId, outDir: opts.advisoryOut, ...(knownAdvisories ? { knownAdvisories } : {}),
    }) : null

    await engine.stop()

    const detail = storage.runDetail(runId)
    const latestReport = detail.reports[0]
    if (latestReport) {
      const md = exportReportMarkdown(storage, runId, latestReport.id)
      writeFileSync(join(opts.outputDir, md.filename), md.content, { mode: 0o600 })
    }

    const sarif = exportReportSarif(storage, runId, latestReport?.id)
    const sarifOut = opts.sarifPath ?? join(opts.outputDir, sarif.filename)
    mkdirSync(resolve(sarifOut, '..'), { recursive: true })
    writeFileSync(sarifOut, sarif.content, { mode: 0o600 })

    // Same scope SARIF uses; an empty approval set (never expected) falls back to unscoped so CI fails closed.
    const scopedOrigins = finalRun.candidates.filter(c => finalRun.approved.includes(c.id)).map(c => c.origin)
    const approvedOrigins = scopedOrigins.length ? scopedOrigins : undefined
    const findingsView = projectCliFindings(detail.findings, approvedOrigins)
    const exitCode = determineExitCodeFromSarif(sarif.log, opts.failOn, finalRun.status)
    const sarifReportable = sarifReportableFindings(sarif.log)
    const unverifiedLeads = selectUnverifiedLeads(findingsView.unverified)
    // C19: kernel-rejected verification leads (finding-free store) join the same leads file.
    const storedLeads = selectStoredLeads(storage.listVerificationLeadsForRun(runId))
    // Leads live in their own file, never in the SARIF failing results or the confirmed counts.
    const leadsPath = join(opts.outputDir, 'leads.json')
    // Same fail-closed export policy (KOVO_ZDR_MODE + persona / model-key keyring) as the Markdown report and SARIF.
    const leadsPolicy = loadExportRedactionPolicy(storage, finalRun, { zdr: undefined, extraSecrets: [], context: 'leads.json export' })
    writeFileSync(leadsPath, formatUnverifiedLeadsJson(runId, unverifiedLeads, storedLeads, leadsPolicy), { mode: 0o600 })
    const summary = {
      runId,
      status: finalRun.status,
      phase: finalRun.phase,
      failOn: opts.failOn,
      exitCode,
      // Reportable = runtime-confirmed + static-verified; unverified leads are counted separately.
      findingsTotal: sarifReportable.length,
      confirmedCount: sarifReportable.filter(f => f.runtimeConfirmed).length,
      unverifiedLeadsCount: unverifiedLeads.length + storedLeads.length,
      leadsPath,
      spentUsd: cliSummarySpentUsd(finalRun),
      sarifPath: sarifOut,
      diffScopes,
      // Stage-ablation runs are NOT full scans; the summary says so explicitly.
      ...(advisory ? { advisory } : {}),
      ...(seedLeads ? { seedSurface: { leads: seedLeads.length, only: opts.seedSurfaceOnly } } : {}),
    }
    writeFileSync(join(opts.outputDir, 'summary.json'), JSON.stringify(summary, null, 2) + '\n', { mode: 0o600 })
    console.log(JSON.stringify(summary))
    return exitCode
  } catch (err) {
    console.error(`[kovo] Scan failed: ${err instanceof Error ? err.message : String(err)}`)
    return 1
  } finally {
    if (seededRunId) disarmRunSeedSurface(seededRunId)
    if (auditorRunId) disarmRunCodeAuditorBackend(auditorRunId)
    await engine.stop().catch(() => undefined)
    await labRunner.stopAll().catch(() => undefined)
    scanSentinel?.release()
    // Closes the OOB relay + canary broker (listen socket, oob-relay.sqlite FD) and the owned store.
    await cliRuntime.dispose().catch(() => undefined)
    storage.close()
  }
}

const isMain = Boolean(
  process.argv[1] &&
  (import.meta.url === pathToFileURL(process.argv[1]).href
    || (existsSync(process.argv[1]) && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href)),
)

if (isMain) {
  try {
    hardenCliProcess()
  } catch (err) {
    console.error(`[kovo] ${err instanceof Error ? err.message : String(err)}`)
    process.exitCode = 1
    process.exit(1)
  }
  runCli(process.argv.slice(2))
    .then(code => {
      process.exitCode = code
    })
    .catch(err => {
      console.error(`[kovo] Fatal CLI error: ${err instanceof Error ? err.message : String(err)}`)
      process.exitCode = 1
    })
    .finally(() => scheduleCliExitSafetyNet())
}

/**
 * Bounded entrypoint-only safety net: every scan resource is closed in `runCli`'s `finally`, so the process should
 * exit on its own. If a stray handle still holds the event loop after a grace period, name the handle types on
 * stderr (no values) and exit with the already-computed `process.exitCode` instead of hanging until killed.
 * The timer is `unref()`ed, so it never delays a clean natural exit.
 */
function scheduleCliExitSafetyNet(graceMs = 5_000): void {
  setTimeout(() => {
    const handles = process.getActiveResourcesInfo().filter(kind => kind !== 'Timeout')
    console.error(`[kovo] Open handles kept the CLI alive ${graceMs}ms after the scan finished (${handles.join(', ') || 'unknown'}); exiting.`)
    process.exit(process.exitCode ?? 1)
  }, graceMs).unref()
}
