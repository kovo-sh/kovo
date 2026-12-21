#!/usr/bin/env -S node --disable-proto=delete --enable-experimental-regexp-engine-on-excessive-backtracks --regexp-backtracks-before-fallback=10000
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, realpathSync, writeFileSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import { tmpdir } from 'node:os'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { defaultWorkerConcurrency, defaultWorkerMaxTurns, type CapabilityTier } from '../src/domain.ts'
import { formatUnverifiedLeadsJson, selectStoredLeads, selectUnverifiedLeads } from '../src/server/app/export/leads-export.ts'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { autoCertifyAdvisoriesForRun, runAdvisoryCli } from '../src/server/app/cli/advisory-cli.ts'
import { runSeedCli } from '../src/server/app/cli/seed-cli.ts'
import { dispatchAgentCli } from '../src/server/app/cli/cli-dispatch.ts'
import type { AgentExitCode } from '../src/shared/agent-contract/index.ts'
import {
  createSeedCliDeps, createSeedDockerCli, createSeedLabPort, observeSeedOriginBootGeneration, type SeedDockerCli,
} from '../src/server/app/cli/seed-cli-ports.ts'
import { stampSeedManifestIntake } from '../src/server/engine/coding-swarm/seed-manifest-intake.ts'
import { forgetLabProvisioning, provisionLabPersonasAndCustody } from '../src/server/runtime/lab/lab-persona-provisioner.ts'
import { loadKnownAdvisoriesFile, type KnownAdvisoryRecord } from '../src/server/app/export/advisory-export.ts'
import { loadExportRedactionPolicy } from '../src/server/app/export/export-redaction-policy.ts'
import {
  inspectExternalReport, stampExternalReportIntake, type ExternalReportIntake,
} from '../src/server/discovery/external-report-intake.ts'
import { stampFocusEndpointsIntake } from '../src/server/discovery/focus-endpoints-intake.ts'
import { Execution, productionTurnTimeouts } from '../src/server/execution.ts'
import { computeV9RunHardStop } from '../src/server/engine/live-adapters.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { assertLocalLabAllowed, getSharedLabRunner, LabRunner } from '../src/server/lab-runner.ts'
import { labRunAttachScope } from '../src/server/runtime/lab/lab-attach-fork.ts'
import { acquireScanFsSentinel, type ScanFsSentinel } from '../src/server/runtime/lab/lab-fs-sentinel-handoff.ts'
import { LAB_SENSORS_FILE_ENV, openLabSensorsHandoff, type LabSensorsHandoff } from '../src/server/runtime/lab/lab-sensors-handoff.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { exportReportMarkdown } from '../src/server/report-export.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import { store as operatorStore, Store } from '../src/server/store.ts'
import { resolveLabColdBootDiscoveryMs } from '../src/server/run-safety-budgets.ts'
import { hydrateCliResumeRun, loadCliResumeRun } from './lib/cli-resume-run.ts'
import { engineRunDurationMs } from './lib/engine-run-duration.ts'
import { createTier2PollDeadline } from './lib/tier2-poll-deadline.ts'
import { armRunCodeAuditorBackend, disarmRunCodeAuditorBackend } from '../src/server/engine/code-auditor-backend.ts'
import type { SwarmStopReason } from '../src/server/engine/coding-swarm/types.ts'
import { assertNever } from '../src/shared/run-status.ts'
import type { SwarmRunFailureSettlement } from '../src/server/engine/coding-swarm/run-failure-settlement.ts'
import {
  CLI_DEFAULT_BUDGET_REQUESTS, CLI_DEFAULT_LAB_HEALTH_PATH, CLI_DEFAULT_LAB_PORT, CLI_DEFAULT_LOCAL_LAB_BUDGET_REQUESTS,
  formatCliHelp, parseCliArgs, validateOriginForCli, type CliOptions,
} from './lib/cli-args.ts'
import { cliPersonaCreateInput, loadPersonaSpecs, type ParsedPersonaConfig } from './lib/cli-persona-file.ts'
import {
  assertCliReposNotFrozenBlind, ensureCliRuntimeModelProfiles, openCliLabSeed, type CliLabSeed,
  resolveOperatorLabBoot, type CliLabSeedReport, type CliModelProfileSource,
} from './lib/cli-lab-seed.ts'
import { admitCliSeedPersonas } from '../src/server/app/cli/seed-persona-admit.ts'
import { determineExitCodeFromSarif, projectCliFindings, sarifReportableFindings } from './lib/cli-exit-code.ts'
import { computeGitDiffScope, mountLocalReposReadOnlyCopy } from './lib/cli-repo-mount.ts'
import { assertCliObjectPrototypeIntegrity, hardenCliProcess } from './lib/cli-process-hardening.ts'
import { installCliSignalReport, type CliDiagnosticState } from './lib/cli-signal-report.ts'

export { formatCliHelp, parseCliArgs, type CliOptions, type FailOnSeverity } from './lib/cli-args.ts'
export { loadPersonaFile, type ParsedPersonaConfig } from './lib/cli-persona-file.ts'
export { determineExitCode, determineExitCodeFromSarif, projectCliFindings, sarifReportableFindings } from './lib/cli-exit-code.ts'
export { CLI_LOCAL_REPO_OWNER, cliLocalRepoName, computeGitDiffScope, mountLocalReposReadOnlyCopy } from './lib/cli-repo-mount.ts'
export { assertCliObjectPrototypeIntegrity, hardenCliProcess, type CliHardeningStatus } from './lib/cli-process-hardening.ts'

/**
 * Operator-requested engine wall-clock budget for an explicit `--timeout-sec`: the timeout minus a finalize margin
 * (10%, capped at 2 minutes, never below 1 minute) so the engine winds down and writes its report before the CLI
 * deadline stops the run. `undefined` without an explicit `--timeout-sec` keeps the workload-scaled default.
 */
export function cliRequestedRunDurationMs(opts: Pick<CliOptions, 'timeoutSec' | 'timeoutExplicit'>): number | undefined {
  if (!opts.timeoutExplicit || !Number.isFinite(opts.timeoutSec) || opts.timeoutSec <= 0) return undefined
  return engineRunDurationMs(Math.floor(opts.timeoutSec) * 1000)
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

/** `Execution` worker-concurrency option: an explicit `--worker-concurrency` pins the Root topology, else budget-scaled. */
export function cliExecutionConcurrencyOptions(
  opts: Pick<CliOptions, 'workerConcurrencyOverride'>,
): { workerConcurrencyOverride?: number } {
  return opts.workerConcurrencyOverride !== null ? { workerConcurrencyOverride: opts.workerConcurrencyOverride } : {}
}

/**
 * Capability tier when `--tier` is omitted: `--local-lab` runs Tier 3 (lab state changes), a `--persona` or
 * `--seed-manifest` scan Tier 2
 * (authenticated HTTP / WS), an unauthenticated live-target scan Tier 1, and a source-only scan Tier 0.
 */
export function cliDefaultCapabilityTier(
  opts: Pick<CliOptions, 'tier' | 'localLab' | 'personas' | 'seedManifestDir'>, hasLiveTarget: boolean,
): CapabilityTier {
  if (opts.tier !== undefined) return opts.tier
  if (opts.localLab) return 3
  if (opts.personas.length > 0 || opts.seedManifestDir) return 2
  return hasLiveTarget ? 1 : 0
}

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

/** `summary.json` spend: the run row's `spentUsd` when numeric and finite, else `null` (unknown, never a fake 0). */
export function cliSummarySpentUsd(run: { spentUsd?: unknown }): number | null {
  return typeof run.spentUsd === 'number' && Number.isFinite(run.spentUsd) ? run.spentUsd : null
}

/** The engine's terminal report events (`runCodingSwarmOnSeam`), by the outcome each one reports. */
const CLI_ENGINE_TERMINAL_EVENTS: Readonly<Record<string, 'completed' | 'failed'>> = {
  'v9.option7.completed': 'completed',
  'v9.option7.failed': 'failed',
}

/**
 * How each recorded `SwarmStopReason` ends a scan, exhaustive over the closed union (a new reason fails `tsc` here until
 * it is classified). `concluded`: the engine finished, ran its `--no-llm` floor, or spent an operator budget (USD,
 * deadline, turns). `abnormal`: it stopped without concluding (every target origin lost, a failed persona-auth preflight,
 * a failed worker / Root / engine, an upstream abort, or a Root that stopped on empty responses).
 */
const CLI_STOP_REASON_ENDING: Readonly<Record<SwarmStopReason, 'concluded' | 'abnormal'>> = {
  finished: 'concluded',
  floor_complete: 'concluded',
  usd_budget: 'concluded',
  deadline: 'concluded',
  turn_budget: 'concluded',
  origin_liveness_lost: 'abnormal',
  persona_auth_unhealthy_preflight: 'abnormal',
  worker_failed: 'abnormal',
  root_failed: 'abnormal',
  engine_error: 'abnormal',
  upstream_aborted: 'abnormal',
  root_empty_response: 'abnormal',
}

/**
 * The terminal event's `stopReason`, decoded against the closed `SwarmStopReason` union: `absent` when the engine
 * reported none, `unrecognized` (verbatim) when the string is not a member, i.e. producer / consumer drift.
 */
type CliStopReason =
  | { readonly kind: 'absent' }
  | { readonly kind: 'reported'; readonly reason: SwarmStopReason }
  | { readonly kind: 'unrecognized'; readonly raw: string }

const isSwarmStopReason = (raw: string): raw is SwarmStopReason => Object.hasOwn(CLI_STOP_REASON_ENDING, raw)

function decodeCliStopReason(raw: unknown): CliStopReason {
  if (typeof raw !== 'string') return { kind: 'absent' }
  return isSwarmStopReason(raw) ? { kind: 'reported', reason: raw } : { kind: 'unrecognized', raw }
}

/** The stop reason as `summary.json` / stderr name it: the member or the verbatim unrecognized string, else `null`. */
function cliStopReasonName(stop: CliStopReason): string | null {
  switch (stop.kind) {
    case 'absent':
      return null
    case 'reported':
      return stop.reason
    case 'unrecognized':
      return stop.raw
    default:
      return assertNever(stop, 'CliStopReason')
  }
}

/** An abnormal member or an unrecognized reason (fail closed) stops the scan abnormally; an absent one does not. */
function cliStopIsAbnormal(stop: CliStopReason): boolean {
  switch (stop.kind) {
    case 'absent':
      return false
    case 'reported':
      return CLI_STOP_REASON_ENDING[stop.reason] === 'abnormal'
    case 'unrecognized':
      return true
    default:
      return assertNever(stop, 'CliStopReason')
  }
}

/**
 * How the scan's engine ended, from the run's LATEST terminal event: `outcome` is the event kind (`unreported` when the
 * engine never reported one), `stop` its measured `coding_swarm.stop.<reason>` decoded against `SwarmStopReason`,
 * `settlement` the failed run's typed `SwarmRunFailureSettlement` (`null` when the engine reported none). The run row
 * alone cannot tell: a failed engine with partial progress (e.g. `origin_liveness_lost`) still settles the run
 * `complete`.
 */
interface CliScanTermination {
  readonly outcome: 'completed' | 'failed' | 'unreported'
  readonly stop: CliStopReason
  readonly settlement: SwarmRunFailureSettlement | null
}

/** Every settlement kind, exhaustive at compile time (a new kind must be decoded here, never read as `null`). */
const SWARM_RUN_FAILURE_KINDS: Readonly<Record<SwarmRunFailureSettlement['kind'], true>> = {
  engine_failure: true,
  provider_outage_no_progress: true,
  sandbox_unavailable: true,
  sandbox_dead_shell_mid_run: true,
  infra_dead_shell: true,
}

function isSwarmRunFailureSettlement(v: unknown): v is SwarmRunFailureSettlement {
  const kind = v && typeof v === 'object' ? (v as { kind?: unknown }).kind : undefined
  return typeof kind === 'string' && Object.hasOwn(SWARM_RUN_FAILURE_KINDS, kind)
}

function readCliScanTermination(storage: Store, runId: string): CliScanTermination {
  let last: { outcome: 'completed' | 'failed'; detail: unknown } | null = null
  for (let after = 0; ;) {
    const page = storage.eventsAfter(runId, after)
    if (page.length === 0) break
    for (const ev of page) {
      const outcome = CLI_ENGINE_TERMINAL_EVENTS[ev.kind]
      if (outcome) last = { outcome, detail: ev.detail }
    }
    after = page[page.length - 1]!.id
  }
  if (last === null) return { outcome: 'unreported', stop: { kind: 'absent' }, settlement: null }
  const detail = (last.detail && typeof last.detail === 'object' ? last.detail : {}) as Record<string, unknown>
  return {
    outcome: last.outcome,
    stop: decodeCliStopReason(detail.stopReason),
    settlement: isSwarmRunFailureSettlement(detail.settlement) ? detail.settlement : null,
  }
}

/**
 * The scan stopped abnormally: its engine reported a failure (any failure settlement) or an abnormal / unrecognized
 * stop reason (`CLI_STOP_REASON_ENDING`). Such a scan never exits `0`; a concluded scan keeps the `--fail-on` `0` / `2`
 * contract and reportable findings keep exit `2` either way. `unreported` (no terminal event) is surfaced in
 * `summary.json` but judged on the run row alone.
 */
function cliScanExitCode(findingsExit: 0 | 1 | 2, termination: CliScanTermination): 0 | 1 | 2 {
  const abnormal = termination.outcome === 'failed' || cliStopIsAbnormal(termination.stop)
  return findingsExit === 0 && abnormal ? 1 : findingsExit
}

/** The shared lab runner's Docker CLI (same DooD host as every lab boot). */
function cliLabDocker(labRunner: LabRunner): SeedDockerCli {
  return createSeedDockerCli((args, signal) => labRunner.supervisor.docker(args, signal))
}

/** `kovo seed ...`: dispatched ahead of `parseCliArgs`, with SIGINT / SIGTERM aborting the seed run. */
async function runCliSeed(argv: readonly string[]): Promise<0 | 1 | 2> {
  const operator = new AbortController()
  const abort = () => operator.abort(new Error('kovo seed interrupted by the operator'))
  process.once('SIGINT', abort)
  process.once('SIGTERM', abort)
  try {
    const labRunner = getSharedLabRunner()
    const lab = createSeedLabPort({ runner: labRunner, docker: cliLabDocker(labRunner) })
    return await runSeedCli(argv, createSeedCliDeps({
      lab, signal: operator.signal, stdout: line => console.log(line), stderr: line => console.error(line),
    }))
  } finally {
    process.off('SIGINT', abort)
    process.off('SIGTERM', abort)
  }
}

/** `kovo doctor | agent-help`: one agent envelope; SIGINT / SIGTERM abort the command. */
async function runCliAgentCommand(argv: readonly string[]): Promise<AgentExitCode | null> {
  const operator = new AbortController()
  const abort = () => operator.abort(new Error('kovo command interrupted by the operator'))
  process.once('SIGINT', abort)
  process.once('SIGTERM', abort)
  try {
    return await dispatchAgentCli(argv, { stdout: process.stdout, signal: operator.signal })
  } finally {
    process.off('SIGINT', abort)
    process.off('SIGTERM', abort)
  }
}

export async function runCli(argv: readonly string[]): Promise<AgentExitCode> {
  assertCliObjectPrototypeIntegrity()
  if (argv[0] === 'advisory') return runAdvisoryCli(argv.slice(1))
  if (argv[0] === 'seed') return runCliSeed(argv.slice(1))
  if (argv[0] === 'inspect') return (await import('./lib/inspect-cli.ts')).runInspectCli(argv.slice(1))
  const agentExit = await runCliAgentCommand(argv)
  if (agentExit !== null) return agentExit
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
    parsedPersonas = opts.personas.flatMap(p => loadPersonaSpecs(p, validatedOrigins, opts.localLab))
  } catch (err) {
    console.error(`[kovo] ${err instanceof Error ? err.message : String(err)}`)
    return 1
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
    externalReport = opts.reportPath ? inspectExternalReport(opts.reportPath, opts.focusReport ? 'focus' : 'full') : null
  } catch (err) {
    console.error(`[kovo] ${err instanceof Error ? err.message : String(err)}`)
    return 1
  }

  // Boot multi-service --internal LabRunner stack when --local-lab + --repo is used without an external --origin
  // (or when --compose / --iast explicitly requests managed container launch).
  const shouldBootLab = opts.localLab && opts.repos.length > 0 && (
    validatedOrigins.length === 0 || Boolean(opts.composeFile) || opts.iast
  )
  // A lab this scan boots is fresh: no published generation can be bound to it (seed the running lab instead).
  if (opts.seedManifestDir && shouldBootLab) {
    console.error('[kovo] SEED_MANIFEST_FRESH_LAB_BOOT: --seed-manifest needs the running lab it was seeded on; ' +
      'pass that lab as --origin (kovo seed apply --origin <url>) instead of booting a fresh --local-lab stack.')
    return 1
  }

  // Seeded personas: snapshot + verify the published generation and rehydrate its ext host before SQLite / Docker.
  const discoveryMs = resolveLabColdBootDiscoveryMs(opts.timeoutSec * 1000)
  let labSeed: CliLabSeed | null = null
  try {
    // External blind firewall: lab-lane repo identities are admitted before any Docker / LLM startup.
    if (opts.localLab && opts.repos.length > 0) assertCliReposNotFrozenBlind(opts.repos)
    const seedDocker = cliLabDocker(getSharedLabRunner())
    labSeed = opts.seedManifestDir ? await openCliLabSeed({
      dir: opts.seedManifestDir,
      ...(opts.seedRecipePath ? { recipePath: opts.seedRecipePath } : {}),
      observeBoot: async origin => (await observeSeedOriginBootGeneration(
        seedDocker, origin, AbortSignal.timeout(discoveryMs),
      )).bootGenerationId,
      origins: validatedOrigins,
      localLab: opts.localLab,
      token: randomUUID().slice(0, 12),
      signal: AbortSignal.timeout(discoveryMs),
    }) : null
  } catch (err) {
    console.error(`[kovo] ${err instanceof Error ? err.message : String(err)}`)
    return 1
  }
  const seedGeneration = labSeed?.generation ?? null
  const closeLabSeed = async (): Promise<CliLabSeedReport | null> => {
    const opened = labSeed
    labSeed = null
    return opened ? opened.close() : null
  }

  mkdirSync(opts.outputDir, { recursive: true, mode: 0o700 })
  const dataDir = join(opts.outputDir, 'data')
  mkdirSync(dataDir, { recursive: true, mode: 0o700 })

  const labRunner = getSharedLabRunner()
  const storage = new Store(dataDir, { autoRecover: false })
  let modelProfiles: CliModelProfileSource | null = null
  try {
    // A fresh --output-dir store holds no profile: mirror the operator store's before any Docker / LLM startup.
    modelProfiles = opts.noLlm ? null : await ensureCliRuntimeModelProfiles(storage, operatorStore)
    if (modelProfiles?.kind === 'unresolved') console.error(`[kovo] No runtime model profile: ${modelProfiles.reason}.`)
  } catch (err) {
    console.error(`[kovo] ${err instanceof Error ? err.message : String(err)}`)
    await closeLabSeed().catch(warnRecoveryFailure('Seed fixture close'))
    storage.close()
    return 1
  }
  // One composition root for the whole CLI process: Execution reuses it (no second registry runtime owning
  // the OOB relay / canary broker), and the `finally` below disposes it so no listener or FD outlives the scan.
  const cliRuntime = getAppRuntime({ dataDir, store: storage, maintenance: false, autoStartMaintenance: false })
  await cliRuntime.startupRecover({ labRunner }).catch(warnRecoveryFailure('Startup recovery'))
  if (opts.localLab) {
    await labRunner.recoverAll(storage).catch(warnRecoveryFailure('Lab container recovery'))
  }
  const engine = new Execution(storage, {
    labRunner, deterministicOnly: opts.noLlm, runtime: cliRuntime, ...cliExecutionDurationOptions(opts),
    ...cliExecutionConcurrencyOptions(opts), turnTimeouts: productionTurnTimeouts(),
  })
  let auditorRunId: string | null = null
  let provisionedRunId: string | null = null
  let scanSentinel: ScanFsSentinel | undefined
  let sensorsHandoff: LabSensorsHandoff = { kind: 'unset' }
  // `kill -USR2 <pid>`: one structured stderr diagnostic (run id, stage, phase, handles, JS stack); never exits.
  const diag: CliDiagnosticState = { runId: null, stage: 'setup', runPhase: null, runStatus: null }
  const uninstallSignalReport = installCliSignalReport(diag)

  try {
    const environment: 'public' | 'local-lab' = opts.localLab ? 'local-lab' : 'public'
    const budgetRequests = cliBudgetRequests(opts)
    const resume = opts.resumeRunId ? loadCliResumeRun(storage, opts.resumeRunId) : null // fail fast, before any boot

    // `ctx.prove.fileBoundary` sentinels: minted for a lab this CLI boots, else a matching 0600 descriptor hand-off.
    scanSentinel = acquireScanFsSentinel({
      bootLab: shouldBootLab, origins: validatedOrigins, baseDir: tmpdir(), env: process.env, runner: labRunner,
    })
    if (scanSentinel.refused) console.error(`[kovo] FS sentinel hand-off refused (${scanSentinel.refused}).`)
    // External `--local-lab --origin` stack: its SMTP / webhook sinks bind host-side from a 0600 descriptor hand-off.
    const attachOrigin = opts.localLab && validatedOrigins.length > 0 && !shouldBootLab && !opts.seedManifestDir
    if (!attachOrigin && process.env[LAB_SENSORS_FILE_ENV]?.trim())
      throw new Error(`${LAB_SENSORS_FILE_ENV} needs --local-lab --origin <url> without --seed-manifest or a booted lab.`)
    sensorsHandoff = await openLabSensorsHandoff({
      origins: validatedOrigins, env: process.env, workBaseDir: dataDir, signal: AbortSignal.timeout(discoveryMs),
    })
    const labPort = opts.labPort ?? CLI_DEFAULT_LAB_PORT
    const labBoot = resolveOperatorLabBoot({}, opts.timeoutSec * 1000)
    const labConfig = {
      dockerComposeFile: opts.composeFile,
      internalPort: labPort,
      healthPath: opts.labHealthPath ?? CLI_DEFAULT_LAB_HEALTH_PATH,
      healthTimeoutMs: labBoot.healthTimeoutMs,
      iastEnabled: opts.iast,
      iastRuntime: 'node' as const,
    }
    let labHandle: Awaited<ReturnType<LabRunner['startLabTarget']>> | undefined
    if (shouldBootLab) {
      labHandle = await labRunner.startLabTarget({
        runId: randomUUID(),
        environment: 'local-lab',
        repoDir: opts.repos[0],
        storage,
        labConfig: { enabled: true, ...labConfig },
        signal: AbortSignal.timeout(labBoot.bootTimeoutMs),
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
      const created = createProjectPersona(
        storage,
        cliPersonaCreateInput(p, projectId),
        p.headers,
        p.routingHeaders,
        p.plantedRows,
      )
      approvedPersonaIds.push(created.id)
    }
    const seededPersonas = seedGeneration ? admitCliSeedPersonas(storage, projectId, seedGeneration) : []
    approvedPersonaIds.push(...seededPersonas.flatMap(p => (p.personaId ? [p.personaId] : [])))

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
      workerConcurrency: defaultWorkerConcurrency,
      workerMaxTurns: defaultWorkerMaxTurns,
    })
    scanSentinel.attach(runId)
    const runScope = labRunAttachScope(labHandle !== undefined, validatedOrigins[0] ?? '') // booted lab, else attached origin
    if (sensorsHandoff.kind === 'opened') await labRunner.bindExternalServices(runId, sensorsHandoff.binding, runScope)
    if (labHandle) labRunner.adoptLabTarget(runId, labHandle.runId) // `kovo.targetLogs` reads the CLI-booted lab directly
    diag.runId = runId
    diag.stage = 'scan'
    if (seedGeneration) {
      provisionedRunId = runId
      provisionLabPersonasAndCustody({
        runId,
        seeded: seededPersonas,
        ...(scanSentinel.mount ? { fsSentinel: scanSentinel.mount } : {}),
        emit: (kind, message, detail) => storage.event(runId, kind, message, detail),
      })
      stampSeedManifestIntake(storage, runId, seedGeneration.manifest) // durable: /kovo-shared/seed-manifest.json
      // split-horizon: the IdP alias reaches the run's cross-site browser; sensors watch the booted / attached stack
      await labSeed?.bindRun(runId, labRunner, runScope)
    }
    if (externalReport) stampExternalReportIntake(storage, runId, externalReport) // durable: never benchmark-eligible
    stampFocusEndpointsIntake(storage, runId, opts.focusEndpoints) // dev-only focus: never benchmark-eligible
    if (resume) console.error(`[kovo] --resume-run ${resume.priorRunId}: ${JSON.stringify(hydrateCliResumeRun(storage, runId, resume))}`)
    if (opts.auditorBackend) armRunCodeAuditorBackend((auditorRunId = runId), opts.auditorBackend)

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
    // The poll loop below is the run's outer abort timer: arm its wake-time hard stop on the engine before the wake,
    // so a slow setup or provider-stall credits never push the engine deadline past it (drains inside the reserve).
    const hardStop = computeV9RunHardStop(Date.now(), opts.timeoutSec * 1000)
    engine.armRunHardStop(runId, hardStop)
    engine.wake()

    // Past the hard stop, a started Tier 2 Judged pass keeps its registered wall (bounded; `tier2-poll-deadline.ts`).
    const stopAtMs = createTier2PollDeadline({ deadlineAt: hardStop.hardStopMs, readEventsAfter: id => storage.eventsAfter(runId, id) })
    while (Date.now() < stopAtMs()) {
      const current = storage.run(runId)
      diag.runPhase = current.phase
      diag.runStatus = current.status
      if (['complete', 'failed', 'stopped', 'paused', 'budget_paused'].includes(current.status)) {
        break
      }
      await delay(1_000)
    }

    diag.stage = 'export'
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
    const fixtureSnapshot = await closeLabSeed() // run boundary: restore + verify the generation, close its ext host

    const detail = storage.runDetail(runId)
    const latestReport = detail.reports[0]
    if (latestReport) {
      const md = exportReportMarkdown(storage, runId, latestReport.id)
      writeFileSync(join(opts.outputDir, md.filename), md.content, { mode: 0o600 })
    }

    const sarif = exportReportSarif(storage, runId, latestReport?.id, [], { includeLeads: opts.sarifIncludeLeads })
    const sarifOut = opts.sarifPath ?? join(opts.outputDir, sarif.filename)
    mkdirSync(resolve(sarifOut, '..'), { recursive: true })
    writeFileSync(sarifOut, sarif.content, { mode: 0o600 })

    // Same scope SARIF uses; an empty approval set (never expected) falls back to unscoped so CI fails closed.
    const scopedOrigins = finalRun.candidates.filter(c => finalRun.approved.includes(c.id)).map(c => c.origin)
    const approvedOrigins = scopedOrigins.length ? scopedOrigins : undefined
    const findingsView = projectCliFindings(detail.findings, approvedOrigins)
    const termination = readCliScanTermination(storage, runId)
    const exitCode = cliScanExitCode(determineExitCodeFromSarif(sarif.log, opts.failOn, finalRun.status), termination)
    if (exitCode === 1 && finalRun.status === 'complete') {
      const stopReason = cliStopReasonName(termination.stop) ?? 'none'
      console.error(`[kovo] Scan stopped abnormally: outcome=${termination.outcome} stopReason=${stopReason}` +
        ` settlement=${termination.settlement?.kind ?? 'none'}.`)
    }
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
      // How the engine ended (explicit `null`s, never omitted): a failed / unreported engine never exits 0.
      outcome: termination.outcome,
      stopReason: cliStopReasonName(termination.stop),
      settlement: termination.settlement,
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
      fixtureSnapshot,
      modelProfiles,
      ...(advisory ? { advisory } : {}),
    }
    writeFileSync(join(opts.outputDir, 'summary.json'), JSON.stringify(summary, null, 2) + '\n', { mode: 0o600 })
    console.log(JSON.stringify(summary))
    return exitCode
  } catch (err) {
    console.error(`[kovo] Scan failed: ${err instanceof Error ? err.message : String(err)}`)
    return 1
  } finally {
    uninstallSignalReport()
    if (auditorRunId) disarmRunCodeAuditorBackend(auditorRunId)
    if (provisionedRunId) forgetLabProvisioning(provisionedRunId)
    await closeLabSeed().catch(warnRecoveryFailure('Seed fixture restore'))
    if (sensorsHandoff.kind === 'opened') await sensorsHandoff.close().catch(warnRecoveryFailure('Lab sensors close'))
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
