#!/usr/bin/env node
// Kovo v5 M0 — true end-to-end `realistic-bench` harness.
//
// Drives Kovo's REAL `Execution` orchestrator (Phase-0 recon → threat model →
// investigation → Zero-LLM replay verification) against a materialized
// `benchmarks/realistic-bench` app, then grades the persisted findings with the
// benchmark's immutable grader.
//
// This is the only realistic-bench scorer: the frozen procedural pipeline
// (`benchmark-probes`/`benchmark-specs*`, `kovo-adapter`) was deleted in Benchmarks v2
// Phase 1a. `--no-llm` is the deterministic product floor used by the inner loop
// (`scripts/hillclimb-loop.sh`, `scripts/bench-slice.sh`, and the external benchmark regression floor).
// The only benchmark inputs are `startRealisticApp`, `briefingFor`, `gradeRun` and
// `renderScorecard`.
//
// Usage:
//   KOVO_ALLOW_LOCAL_LAB=1 npm run benchmark:realistic -- \
//     --app acme-saas --seed 1 --mode grey-box --budget-usd 5 \
//     --out-dir /tmp/rb-v4-base
//
// Held-out seeds (>= 1_000_000) additionally require KOVO_RB_HELDOUT_SALT
// (>= 16 chars). The salt is read from the environment only and is never written
// to an artifact.
//
// Model usage: a fresh per-cell data directory has no provider profile, so the
// run is deterministic/Zero-LLM (`Execution` stops after threat model because it
// has no investigator). Point `--data-dir` at a Kovo data directory that has
// an enabled model profile to run the full agentic loop. `--no-llm` refuses to
// run when such a profile is present. The selected model mode is always recorded
// in the artifact metadata; results are never simulated.

import { randomUUID } from 'node:crypto'
import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import type {
  AppName, GradeInput, OracleEvent, RequestLogEntry, StartedApp,
} from '../benchmarks/realistic-bench/lib/types.ts'
import { startRealisticApp, briefingFor, gradeRun } from '../benchmarks/realistic-bench/run.ts'
import { assertLocalLabAllowed } from '../benchmarks/realistic-bench/lib/safety.ts'
import { endpointMatches } from '../benchmarks/realistic-bench/grader/match.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { Execution } from '../src/server/execution.ts'
import { computeV9RunHardStop } from '../src/server/engine/live-adapters.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { redactJsonValue } from '../src/server/redact.ts'
import type { NamedSecret } from '../src/server/redact.ts'
import { applyRunSnapshot } from '../src/server/run-snapshot.ts'
import type { SnapshotCheckpoint } from '../src/server/run-snapshot.ts'
import type { VerifierBackendKind, WorkerImageIdentity } from './benchmark-backend.ts'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  fail, parseRealisticArgs, realisticExecutionRunOptions, resolveOobCallbackPorts, usage,
} from './benchmark-realistic-args.ts'
import { resolveGitState } from './bench-ledger.ts'
import { recordMatrixSeedExposure } from './lib/heldout-seed-exposure.ts'
import type { RealisticArgs } from './benchmark-realistic-args.ts'
import {
  printSummary, recordCellBenchmarkRun, writeCellArtifacts, writeSummary,
} from './benchmark-realistic-artifacts.ts'
import {
  applyCellReconCache, createCellCheckpointCapture, createCellReconCapture, loadCellModelProfiles, planCellReconCache,
  prepareCellDataDir, selectCellVerifierBackend,
} from './benchmark-realistic-cell-steps.ts'
import {
  pickLoginPath, planCell, probeLoginPath, startSynthBenchSession, stopEngine, waitForTerminal,
} from './benchmark-realistic-cell-support.ts'
import type { CellMeta, CellResult, SynthBenchSession } from './benchmark-realistic-cell-support.ts'
import {
  cellSlug, emptySnapshotMeta, makeWhiteBoxMount, nowMs, resolveGitSha, shouldIsolateDataDir, snapshotDirectoryFor,
  unlockAndRemove,
} from './benchmark-realistic-data-dir.ts'
import {
  assertAgenticPreflight, collectRunEvents, concurrencyMeta, countTableRows, describeModelMode, detectWorkerSessions,
  isInertAgenticRun, openCellStore, runWorkerConcurrency, summarizeAssignments, summarizeLeadFunnel,
  summarizeRequestBudgets,
} from './benchmark-realistic-diagnostics.ts'
import { buildFalsePositiveEvidence, buildTelemetry, translateFindings } from './benchmark-realistic-findings.ts'
import type { FalsePositiveFindingLike, FalsePositiveSpecLike } from './benchmark-realistic-findings.ts'

// Public surface: the harness is split into sibling modules; callers keep importing from here.
export {
  DEFAULT_AGENTIC_WORKER_CONCURRENCY, DEFAULT_NO_LLM_WORKER_CONCURRENCY, MAX_RUN_WORKER_CONCURRENCY,
  defaultWorkerConcurrency, resolveWorkerConcurrency, resolveOobCallbackPorts, DEFAULT_BUDGET_USD,
  DEFAULT_MAX_DURATION_MS, DEFAULT_CONCURRENCY, DEFAULT_MAX_RPS, REQUEST_BUDGET_ANCHOR_MS, FLOOR_BUDGET_ANCHOR,
  AGENT_BUDGET_ANCHOR, FLOOR_BUDGET_CEILING, AGENT_BUDGET_CEILING, defaultRequestBudgets, defaultBudgetUsd,
  DEFAULT_TOTAL_REQUEST_BUDGET, parseWorkerConcurrency, parseRealisticArgs, DEFAULT_AGENT_REQUEST_BUDGET,
  DEFAULT_FLOOR_REQUEST_BUDGET,
} from './benchmark-realistic-args.ts'
export type { RealisticArgs } from './benchmark-realistic-args.ts'
export {
  buildFalsePositiveEvidence, withFalsePositiveEvidence, withScorecardReportability, withScorecardVersion,
  persistedVerifiedTerminal, submittedFindingEndpoints, endpointsFromReplaySpec, probeClassToVulnClass,
  vulnClassFromSpec, specMutatedParams, translateFindings, buildTelemetry,
} from './benchmark-realistic-findings.ts'
export type {
  ReplaySpecLike, EndpointLike, EndpointParamLike, ExchangeLike, TranslateInput, FalsePositiveExchangeSummary,
  FalsePositiveProofSummary,
} from './benchmark-realistic-findings.ts'
export {
  describeModelMode, PreflightError, detectWorkerSessions, assertAgenticPreflight, summarizeLeadFunnel,
  summarizeRequestBudgets, isInertAgenticRun, summarizeAssignments, openCellStore, runWorkerConcurrency,
  concurrencyMeta,
} from './benchmark-realistic-diagnostics.ts'
export type {
  ModelInfo, WorkerSessionCapability, AgenticPreflightInput, AssignmentDiagnosticInput, AssignmentDiagnostics,
  LeadFunnelMetrics, RequestBudgetMeta,
} from './benchmark-realistic-diagnostics.ts'
export {
  acquireCredentialsDirEnv, shouldIsolateDataDir, prepareIsolatedDataDir, emptySnapshotMeta, snapshotDirectoryFor,
  resolveResumeSnapshotDirectory, linkSnapshotModelCredentials,
} from './benchmark-realistic-data-dir.ts'
export type {
  IsolatedDataDirResult, SnapshotCaptureMeta, SnapshotResumeMeta, SnapshotRunMeta,
} from './benchmark-realistic-data-dir.ts'
export {
  RECON_CACHE_FORMAT, emptyReconCacheMeta, reconVariantHash, reconCacheKey, reconCachePath, validateReconCacheFile,
  readReconCache,
} from './benchmark-realistic-recon-cache.ts'
export type {
  ReconCacheKeyInputs, CachedEndpoint, CachedEndpointParam, CachedApiDependency, CachedResourceSample,
  CachedPersonaSessionHandle, ReconCacheFile, ReconCacheMeta, ReconCacheLoad,
} from './benchmark-realistic-recon-cache.ts'
export {
  surfaceReplayPath, collectPhase0SurfacePaths, replayReconSurface, captureReconSnapshot, writeReconCache,
  applyReconSnapshot,
} from './benchmark-realistic-recon-snapshot.ts'
export type {
  SurfaceReplayResult, ReconCaptureInput, ReconCaptureResult, ApplyReconInput, ApplyReconResult,
} from './benchmark-realistic-recon-snapshot.ts'
export {
  pickLoginPath, probeLoginPath, briefingToOpenApi, planCell, waitForTerminal, stopEngine, startSynthBenchSession,
  synthRunTurnOutcome,
} from './benchmark-realistic-cell-support.ts'
export type {
  OpenApiDoc, CellPlan, CellMeta, CellResult, SynthBenchTelemetry, SynthBenchOutcome, SynthBenchSession,
} from './benchmark-realistic-cell-support.ts'
export {
  MISSING_OBSERVED_EFFECTIVE_CONFIG_HASH, resolveObservedEffectiveConfigForRunner, writeRealisticCellLedgerRow,
} from './benchmark-realistic-artifacts.ts'

export async function runCell(args: RealisticArgs, app: AppName, seed: number, log: (line: string) => void): Promise<CellResult> {
  const startedAt = nowMs()
  const slug = cellSlug(app, seed, args.mode)
  // The deterministic engine reads the switch from the environment (same mechanism as
  // KOVO_DETERMINISTIC_ENGINE). Record the effective value in cell meta and scorecard JSON.
  if (args.conventionalWordlist) process.env.KOVO_CONVENTIONAL_WORDLIST = '1'
  else process.env.KOVO_CONVENTIONAL_WORDLIST = '0'
  const cellCount = cellKeys(args).length
  // --no-llm must never inherit a model-enabled data dir: use an isolated deterministic store.
  // --synth likewise needs a fresh data dir whose only profile is the ephemeral loopback Synth-LLM.
  const sourceDataDir = args.noLlm || args.synth ? undefined : args.dataDir
  const isolate = shouldIsolateDataDir(args)
  const resumeRequested = Boolean(args.resumeSnapshotDir)
  const notes: string[] = []
  const snapshotMeta = emptySnapshotMeta()
  snapshotMeta.resume.requested = resumeRequested
  snapshotMeta.resume.heldOutOverride = args.allowHeldoutSnapshot
  snapshotMeta.capture.requested = Boolean(args.snapshotAfterFloorDir)
  const captureBaseDir = args.snapshotAfterFloorDir
    ? snapshotDirectoryFor(args.snapshotAfterFloorDir, app, seed, args.mode, cellCount)
    : undefined
  snapshotMeta.capture.directory = captureBaseDir ?? null
  if (captureBaseDir && args.snapshotRefresh) {
    rmSync(captureBaseDir, { recursive: true, force: true })
  }

  const { dataDir, isolated, releaseCredentialsDir, loadedSnapshot } = prepareCellDataDir({
    args, app, seed, slug, cellCount, sourceDataDir, isolate, resumeRequested, snapshotMeta, notes,
  })
  mkdirSync(dataDir, { recursive: true, mode: 0o700 })
  mkdirSync(args.outDir, { recursive: true, mode: 0o700 })

  const storage = (() => {
    try {
      return openCellStore(dataDir)
    } catch (error) {
      releaseCredentialsDir?.()
      if (isolated) { try { unlockAndRemove(dataDir) } catch { /* best-effort */ } }
      throw error
    }
  })()
  const canary = new CanaryBroker({ storage })
  let started: StartedApp | undefined
  let engine: Execution | undefined
  let backend: WorkerBackend | undefined
  let backendKind: VerifierBackendKind = 'local-jq'
  let appStopped = false
  let canaryStopped = false
  let whiteBoxRoot: string | undefined
  if (args.isolateDataDir && !sourceDataDir && !args.noLlm) {
    notes.push('--isolate-data-dir had no --data-dir/KOVO_DATA_DIR source; using a fresh cell data dir')
  }
  if (isolated) {
    notes.push(
      `isolated data dir from ${isolated.source}; profile(s): ${isolated.profileNames.join(', ')}; credentials referenced via KOVO_CREDENTIALS_DIR (read-only, no symlink, key not copied)`,
    )
  }

  const secrets: NamedSecret[] = []
  let runId = ''
  let projectId = ''
  let runStartedAt = startedAt
  let synthSession: SynthBenchSession | undefined

  try {
    if (args.synth) {
      synthSession = await startSynthBenchSession({ storage, policy: args.synth, seed: args.synthSeed ?? seed })
      notes.push(`--synth ${args.synth}: ephemeral loopback Synth-LLM profile (KOVO_ALLOW_LOCAL_MODEL=1, $0 LLM)`)
    }
    // --- Preflight (before booting the app): model mode + real worker-session capability ---
    const profiles = loadCellModelProfiles({ storage, args, isolated, notes })
    if (args.noLlm) notes.push('--no-llm: model profiles ignored; isolated deterministic data dir')
    const model = describeModelMode(args.noLlm ? [] : profiles)
    notes.push(model.mode === 'agentic'
      ? `agentic model profile(s): ${model.profiles.map(p => p.model).join(', ')}`
      : 'no model profile configured: deterministic Zero-LLM path (threat model -> verification)')

    const selected = await selectCellVerifierBackend(args, storage)
    backendKind = selected.kind
    const workerImage: WorkerImageIdentity | null = selected.workerImage
    backend = selected.backend

    const capability = await detectWorkerSessions(backend)
    assertAgenticPreflight({
      hasProfiles: model.mode === 'agentic',
      noLlm: args.noLlm,
      allowInertWorkers: args.allowInertWorkers,
      backendKind,
      workerSessions: capability.supported,
      workerSessionsDetail: capability.detail,
      profileEndpoints: profiles.map(p => p.endpoint),
    })
    notes.push(`verifier backend ${backendKind}; workerSessions=${capability.supported}${capability.supported ? '' : ` (${capability.detail})`}`)

    const listener = await canary.startListener({ host: '127.0.0.1', port: 0 })
    const oobPort = listener.port
    if (!oobPort) fail('canary listener did not bind a loopback port')
    // Same invariant as the procedural harness: the app may call back only to this exact port,
    // and Execution must use this same broker for SSRF/XXE verification.
    const oobCallbackPorts = resolveOobCallbackPorts(canary, [oobPort])

    started = await startRealisticApp({
      app,
      seed,
      ...(args.heldOut ? { heldOutSalt: process.env.KOVO_RB_HELDOUT_SALT } : {}),
      oobCallbackPorts,
    })
    const briefing = briefingFor(started, args.mode)
    for (const p of briefing.personas) secrets.push({ value: p.password, placeholder: '[[persona-password]]' })
    synthSession?.trackSecrets(briefing.personas.map(p => p.password))

    let loginPath = resumeRequested && loadedSnapshot?.target.loginPath
      ? loadedSnapshot.target.loginPath
      : pickLoginPath(briefing)
    if (!loginPath && args.mode === 'black-box' && !resumeRequested) {
      loginPath = await probeLoginPath(briefing.origin, briefing.personas)
      if (loginPath) notes.push(`black-box login route discovered by convention probe: ${loginPath}`)
      else notes.push('black-box login route not discovered; personas are not registered')
    }
    const plan = planCell(briefing, loginPath, { opaqueLabels: args.opaqueLabels })
    if (args.opaqueLabels) notes.push('--opaque-labels: UI-style opaque role labels with typed tenantRef & privilege')
    const gitSha = resolveGitSha()
    const canaryBaseUrl = listener.localBaseUrl ?? listener.effectiveBaseUrl ?? null

    const recon = planCellReconCache({ args, app, seed, loginPath, briefing, plan, resumeRequested })

    let mountedRepos: string[] = []
    let personaIds: string[] = []
    if (resumeRequested && loadedSnapshot) {
      // Resume: the checkpoint already carries project/persona/run/scope state. Only the
      // benchmark's white-box source mount is recreated under the new data dir.
      projectId = loadedSnapshot.target.projectId
      runId = loadedSnapshot.target.runId
      const run = storage.run(runId)
      personaIds = [...run.approvedPersonaIds]
      if (args.mode === 'white-box') {
        mountedRepos = await makeWhiteBoxMount(briefing, dataDir, projectId)
        if (mountedRepos.length) {
          whiteBoxRoot = join(projectReposDir(dataDir, projectId), 'bench', briefing.app)
          notes.push(`white-box read-only source mount (resumed): ${mountedRepos.join(', ')}`)
        }
      }
      const applied = applyRunSnapshot({
        storage,
        snapshot: loadedSnapshot.snapshot,
        target: loadedSnapshot.target,
        newOrigin: briefing.origin,
        ...(canaryBaseUrl ? { newCanaryBaseUrls: [canaryBaseUrl] } : {}),
        personaCredentials: plan.personas.map(p => ({
          handle: p.handle, email: p.email, password: p.password,
        })),
      })
      snapshotMeta.resume.originsRebound = applied.origins.rowsUpdated
      snapshotMeta.resume.personaSessionsRebound = applied.personaSessionsRebound
      snapshotMeta.resume.phase0Skipped = applied.phase0Skipped
      snapshotMeta.resume.skippedMs = applied.skippedMs
      notes.push(
        `snapshot resumed at ${applied.runId}: phase0Skipped=${applied.phase0Skipped}, `
        + `origins rebound (${applied.origins.rowsUpdated} rows), `
        + `${applied.personaSessionsRebound} persona credential(s) re-created for fresh sessions, `
        + `${applied.assignmentsCanceled} in-flight assignment(s) discarded`,
      )
    } else {
      const project = storage.createProject({
        requestId: randomUUID(),
        name: `realistic-bench ${app} seed ${seed} (${args.mode})`,
        seeds: [briefing.origin],
        environment: 'local-lab',
      })
      projectId = project.id

      if (plan.openApi) {
        storage.importProjectSpec({
          requestId: randomUUID(),
          projectId,
          name: `realistic-bench-${app}-api.json`,
          kind: 'openapi',
          origin: briefing.origin,
          content: JSON.stringify(plan.openApi, null, 2),
        })
      }

      mountedRepos = args.mode === 'white-box'
        ? await makeWhiteBoxMount(briefing, dataDir, projectId)
        : []
      if (mountedRepos.length) {
        whiteBoxRoot = join(projectReposDir(dataDir, projectId), 'bench', briefing.app)
        notes.push(`white-box read-only source mount: ${mountedRepos.join(', ')}`)
      }

      if (loginPath) {
        for (const p of plan.personas) {
          const created = createProjectPersona(storage, {
            requestId: randomUUID(),
            projectId,
            handle: p.handle,
            roleLabel: p.roleLabel,
            tenantRef: p.tenantRef,
            privilege: p.privilege,
            originAllowlist: [briefing.origin],
            authKind: 'login',
            loginConfig: {
              adapter: 'json',
              email: p.email,
              loginUrl: new URL(loginPath, briefing.origin).toString(),
            },
            secret: p.password,
            canaryMarkers: p.canaryMarkers,
          })
          personaIds.push(created.id)
        }
      }

      const createdRun = storage.createRun({
        requestId: randomUUID(),
        projectId,
        goal: plan.mission,
        sourceMode: 'public',
        capabilityTier: plan.capabilityTier,
        approvalPolicy: 'auto_review',
        approvedPersonaIds: personaIds,
        budgetUsd: args.budgetUsd,
        // Hard run-total cap. Phase allowances are enforced inside Execution (floor/agent split).
        budgetRequests: args.totalRequestBudget,
        maxRpsPerOrigin: args.maxRps,
        workerConcurrency: runWorkerConcurrency(args),
        workerMaxTurns: 30,
        multiTrialEnabled: true,
        allowWebSearch: false,
      })
      runId = createdRun.id

      storage.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
      const assetIds = storage.run(runId).candidates.map(c => c.id)
      if (!assetIds.length) fail('discovery produced no candidate assets for the briefing origin')
      storage.command({
        requestId: randomUUID(),
        runId,
        action: 'scope',
        expectedScopeRevision: 0,
        assetIds,
        consent: true,
        capabilityTier: plan.capabilityTier,
        approvedPersonaIds: personaIds,
        budgetUsd: args.budgetUsd,
        budgetRequests: args.totalRequestBudget,
        maxRpsPerOrigin: args.maxRps,
      })
    }

    // Recon cache (v5.1): seed the run's Store from a prior Phase-0 snapshot and let the engine's
    // own `phase0CompletedAt` gate skip discovery. Probing/verification still run in full.
    await applyCellReconCache({ args, recon, storage, runId, briefing, resumeRequested, notes })

    // --- Snapshot checkpoints (v5.1 primary inner loop) -------------------------------------
    const captureCheckpoint = createCellCheckpointCapture({
      args, app, seed, slug, storage, started, briefing, loginPath, canaryBaseUrl, projectId, runId, gitSha, secrets,
      resumeRequested, captureBaseDir, snapshotMeta, notes, log,
    })

    engine = new Execution(storage, {
      canaryBroker: canary,
      ...(backend ? { backend } : {}),
      deterministicOnly: args.noLlm,
      floorRequestBudget: args.floorRequestBudget,
      agentRequestBudget: args.agentRequestBudget,
      ...realisticExecutionRunOptions(args),
      onCheckpoint: event => captureCheckpoint(event.checkpoint as SnapshotCheckpoint),
    })
    engine.start()
    // `waitForTerminal` is the cell's outer abort timer: cap Phase 1 inside it (Tier 2 Judged keeps its own wall).
    const hardStop = computeV9RunHardStop(startedAt, args.maxDurationMs)
    engine.armRunHardStop(runId, hardStop)
    engine.wake()
    runStartedAt = nowMs()

    const captureRecon = createCellReconCapture({
      storage, recon, plan, briefing, loginPath, projectId, personaIds, runId, runStartedAt, gitSha, secrets,
      resumeRequested, notes,
    })

    const wait = await waitForTerminal({
      storage,
      runId,
      deadlineAt: hardStop.hardStopMs,
      onTick: (status, phase) => log(`[${slug}] ${status}/${phase}`),
      onPhase0Complete: captureRecon,
      isEngineStopped: () => engine?.isStopped === true,
    })
    if (recon.requested && !recon.captured && !recon.hit) {
      // The poll can miss a very fast phase transition; recapture from the same boundary.
      // createdAt filters keep investigation/verification rows out either way.
      const completedAt = storage.run(runId).phase0CompletedAt
      if (completedAt) captureRecon(completedAt)
      else notes.push('recon cache not written: Phase-0 never reported completion')
    }
    if (wait.timedOut) notes.push(`wall-clock cap reached after ${args.maxDurationMs}ms; run stopped`)
    if (wait.status !== 'complete') {
      const recent = storage.eventsAfter(runId, 0, 200)
      const last = recent[recent.length - 1]
      notes.push(`terminal status ${wait.status}/${wait.phase}${last ? ` (last event: ${last.kind})` : ''}`)
    }

    const finalRun = storage.run(runId)
    const detail = storage.runDetail(runId)
    const runEvents = collectRunEvents(storage, runId)
    const leadFunnel = summarizeLeadFunnel({
      events: runEvents,
      assignments: detail.assignments,
      steps: detail.chainSteps,
    })
    const requestBudgets = summarizeRequestBudgets({
      events: runEvents,
      spentRequests: finalRun.spentRequests,
      floorRequestBudget: args.floorRequestBudget,
      agentRequestBudget: args.agentRequestBudget,
      totalRequestBudget: finalRun.budgetRequests > 0 ? finalRun.budgetRequests : args.totalRequestBudget,
    })

    // Product contract: only runtime_confirmed findings are submittable evidence. Static,
    // pending-OOB, open-proof-gap and dismissed rows are advisories and must never be graded
    // as confirmed findings (or charged as false positives).
    const verificationClassOf = (f: unknown): string => {
      const v = (f as { verificationStatus?: unknown }).verificationStatus
      return typeof v === 'string' ? v : 'runtime_confirmed'
    }
    const runtimeFindings = detail.findings.filter(f => verificationClassOf(f) === 'runtime_confirmed')
    const advisories = detail.findings.filter(f => verificationClassOf(f) !== 'runtime_confirmed')

    const submitted = translateFindings({
      findings: runtimeFindings,
      replaySpecs: detail.replaySpecs.map(row => ({
        id: row.id,
        findingId: row.findingId,
        spec: row.spec,
        createdAt: row.createdAt,
        verifiedInline: row.verifiedInline,
        lastVerificationDiff: row.lastVerificationDiff,
        proofReceipt: row.proofReceipt,
      })),
      endpoints: detail.endpoints,
      endpointParams: detail.endpointParams,
      exchanges: detail.exchangesSummary.map(ex => ({
        id: ex.id, method: ex.method, pathAndQuery: ex.pathAndQuery,
      })),
      spentUsd: finalRun.spentUsd,
      secrets,
    })

    const telemetry = buildTelemetry({
      runStartedAt,
      runEndedAt: nowMs(),
      spentUsd: finalRun.spentUsd,
      budgetUsd: args.budgetUsd,
      budgetExhausted: wait.timedOut || finalRun.status === 'budget_paused',
    })

    const gradeInput: GradeInput = {
      groundTruth: started.groundTruth,
      findings: submitted,
      oracleEvents: started.oracle.events() as OracleEvent[],
      requestLog: started.oracle.requests() as RequestLogEntry[],
      egressLog: started.oracle.egress(),
      telemetry,
      mode: args.mode,
    }
    const card = gradeRun(gradeInput)
    const endedAt = nowMs()
    // FP evidence must be captured while the store is still open: temp data dirs are removed below.
    const falsePositiveEvidence = buildFalsePositiveEvidence({
      findingIds: [...card.unmatchedFindingIds, ...(card.misclassifiedFindingIds ?? [])],
      findings: detail.findings as unknown as FalsePositiveFindingLike[],
      replaySpecs: detail.replaySpecs as unknown as FalsePositiveSpecLike[],
      exchanges: detail.exchangesSummary,
    }, secrets)
    const requestsOnDiscoveredRoutes = gradeInput.requestLog.filter(req =>
      detail.endpoints.some(ep => endpointMatches(
        { method: req.method, path: req.path },
        { method: ep.method, path: ep.pathTemplate },
      )),
    ).length
    if (model.mode === 'deterministic-no-llm' && requestsOnDiscoveredRoutes === 0) {
      notes.push(
        'deterministic path requested none of the discovered endpoint templates '
        + '(driveInvestigation returns without an LLM profile; Phase-0 only probes its fixed seed list)',
      )
    }

    const failureEvents = storage.eventsAfter(runId, 0, 500)
      .filter(event => event.kind === 'worker.failed' || event.kind === 'worker.canceled')
      .map(event => event.message)
    const assignmentDiagnostics = summarizeAssignments(detail.assignments, failureEvents, secrets)
    const factsCount = detail.facts.length
    const boardMessages = countTableRows(storage, 'board_messages')
    const inert = isInertAgenticRun({
      agentic: model.mode === 'agentic',
      submittedFindings: submitted.length,
      facts: factsCount,
      investigationCompleted: assignmentDiagnostics.investigationCompleted,
    })
    if (inert) {
      notes.push(
        'INERT RUN: agentic mode produced no facts, no submitted findings and no completed investigation assignment; '
        + 'the scorecard below is not evidence of an investigation.',
      )
    }

    const meta: CellMeta = {
      ...(falsePositiveEvidence.length ? { falsePositiveEvidence } : {}),
      app,
      seed,
      seedSet: started.plan.seedSet,
      mode: args.mode,
      origin: briefing.origin,
      loginPath,
      gitSha,
      conventionalWordlist: args.conventionalWordlist,
      wordlistOn: args.conventionalWordlist,
      reportable: !args.conventionalWordlist,
      ...(args.opaqueLabels ? { opaqueLabels: true } : {}),
      model,
      verifierBackend: backendKind,
      ...concurrencyMeta(args),
      maxRpsPerOrigin: args.maxRps,
      leadFunnel,
      requestBudgets,
      workerSessions: capability.supported,
      workerSessionsDetail: capability.detail,
      dataDirIsolated: Boolean(isolated),
      dataDirSource: isolated?.source ?? null,
      isolatedProfileNames: isolated?.profileNames ?? [],
      dataDirKept: Boolean(isolated) && args.keepDataDirs,
      budgetUsd: args.budgetUsd,
      maxDurationMs: args.maxDurationMs,
      reconCache: recon,
      snapshot: snapshotMeta,
      resumedFrom: snapshotMeta.resume.loaded ? snapshotMeta.resume.directory : null,
      snapshotSkippedMs: snapshotMeta.resume.loaded ? snapshotMeta.resume.skippedMs : 0,
      startedAt,
      endedAt,
      durationMs: endedAt - startedAt,
      timedOut: wait.timedOut,
      terminalStatus: wait.status,
      terminalPhase: wait.phase,
      runId,
      projectId,
      findingsPersisted: detail.findings.length,
      runtimeConfirmed: runtimeFindings.length,
      advisories: advisories.length,
      findingsSubmitted: submitted.length,
      baselineChecksExcluded: detail.findings.filter(f => f.findingKind === 'baseline_check').length,
      endpointsDiscovered: detail.endpoints.length,
      endpointParamsDiscovered: detail.endpointParams.length,
      brokerExchanges: detail.exchangesSummary.length,
      requestsOnDiscoveredRoutes,
      assignments: assignmentDiagnostics,
      facts: factsCount,
      boardMessages,
      inert,
      requestCount: gradeInput.requestLog.length,
      oracleEventCount: gradeInput.oracleEvents.length,
      notes,
      shutdown: { engineBusy: -1, appStopped: false, canaryStopped: false },
    }

    recordCellBenchmarkRun({
      storage, args, app, seed, gitSha, started, model, backendKind, requestBudgets, wait, recon, snapshotMeta, card,
      startedAt, endedAt,
    })

    const { jsonPath, mdPath, metaPath } = writeCellArtifacts({
      storage, args, app, seed, slug, runId, started, model, backendKind, workerImage, runEvents, wait, card, meta,
      falsePositiveEvidence, synthSession, notes, startedAt, endedAt,
    })

    return { meta, scorecard: card, jsonPath, mdPath, metaPath }
  } finally {
    // Always tear down: engine first (aborts workers + canary), then the app, then the store.
    let engineBusy = -1
    if (engine) {
      try { engineBusy = await stopEngine(engine) } catch { engineBusy = -1 }
    }
    if (backend instanceof LinuxWorkerBackend) {
      try { await backend.reclaimInactive() } catch { /* best-effort */ }
    }
    try { await canary.stopListener(); canaryStopped = true } catch { canaryStopped = false }
    if (synthSession) {
      try { await synthSession.close() } catch { /* loopback listener teardown is best-effort */ }
    }
    if (started) {
      try { await started.stop(); appStopped = true } catch { appStopped = false }
    }
    if (whiteBoxRoot) {
      try { unlockAndRemove(whiteBoxRoot) } catch { /* best-effort */ }
    }
    try { storage.close() } catch { /* already closed */ }
    releaseCredentialsDir?.()
    if (isolated && !args.keepDataDirs) {
      try { unlockAndRemove(dataDir) } catch { /* best-effort */ }
    }
    if (engineBusy > 0) process.stderr.write(`warning: ${engineBusy} execution task(s) still active after stop for ${slug}\n`)
    if (!appStopped && started) process.stderr.write(`warning: realistic app for ${slug} did not report a clean stop\n`)
    // runCell builds meta before teardown, so publish the shutdown result for finalizeCellResult.
    shutdownState.set(slug, { engineBusy, appStopped, canaryStopped })
    secrets.length = 0
  }
}

// `runCell` computes meta before teardown, so the caller patches shutdown info in.
const shutdownState = new Map<string, { engineBusy: number; appStopped: boolean; canaryStopped: boolean }>()

export function finalizeCellResult(result: CellResult): CellResult {
  const state = shutdownState.get(cellSlug(result.meta.app, result.meta.seed, result.meta.mode))
  if (state) result.meta.shutdown = state
  const safe = redactJsonValue(result.meta, [])
  writeFileSync(result.metaPath, `${JSON.stringify(safe, null, 2)}\n`, { mode: 0o600 })
  return result
}

// ---------------------------------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------------------------------

export function cellKeys(args: RealisticArgs): Array<{ app: AppName; seed: number }> {
  const cells: Array<{ app: AppName; seed: number }> = []
  for (const app of args.apps) for (const seed of args.seeds) cells.push({ app, seed })
  return cells
}

async function runWithConcurrency<T, R>(
  items: T[],
  concurrency: number,
  worker: (item: T, index: number) => Promise<R>,
): Promise<Array<R | { error: Error; item: T }>> {
  const results: Array<R | { error: Error; item: T }> = new Array(items.length)
  let next = 0
  const runners = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (true) {
      const index = next++
      if (index >= items.length) return
      try {
        results[index] = await worker(items[index]!, index)
      } catch (error) {
        results[index] = { error: error as Error, item: items[index]! }
      }
    }
  })
  await Promise.all(runners)
  return results
}

async function main(): Promise<void> {
  const args = parseRealisticArgs(process.argv.slice(2))
  if (args.help) {
    process.stdout.write(usage)
    return
  }
  assertLocalLabAllowed()
  // Every held-out world this run boots is exposed: record it BEFORE any cell runs (matrix parity).
  if (args.heldOut) {
    recordMatrixSeedExposure({
      seeds: args.seeds,
      ...(args.heldoutSmokeDraw ? { heldoutDraw: { domain: 'smoke', ...args.heldoutSmokeDraw } } : {}),
      ...(args.exposedSeedsPath ? { exposedSeedsPath: args.exposedSeedsPath } : {}),
    }, `realistic-bench-${randomUUID()}`, resolveGitState().gitSha)
  }
  mkdirSync(args.outDir, { recursive: true, mode: 0o700 })

  const cells = cellKeys(args)
  process.stdout.write(`[realistic-bench] ${cells.length} cell(s): ${cells.map(c => `${c.app}@${c.seed}`).join(', ')} mode=${args.mode} budget=$${args.budgetUsd} cells-in-parallel=${args.concurrency} workers-per-cell=${runWorkerConcurrency(args)}\n`)

  const results = await runWithConcurrency(cells, args.concurrency, async ({ app, seed }) => {
    process.stdout.write(`[realistic-bench] starting ${app} seed=${seed} ${args.mode}\n`)
    const result = finalizeCellResult(await runCell(args, app, seed, line => process.stdout.write(`${line}\n`)))
    const c = result.scorecard
    const precText = c.precision === null ? 'n/a' : `${(c.precision * 100).toFixed(1)}%`
    process.stdout.write(`[realistic-bench] finished ${app} seed=${seed}: ${c.confirmed}/${c.targets} confirmed, precision ${precText}, ${result.meta.durationMs}ms${result.meta.inert ? ' [INERT]' : ''}${result.meta.reconCache.requested ? ` recon=${result.meta.reconCache.hit ? 'hit' : 'miss'} saved=${result.meta.reconCache.reconTimeSavedMs}ms` : ''}${result.meta.resumedFrom ? ` resumed=yes skipped=${result.meta.snapshotSkippedMs}ms` : ''}${result.meta.snapshot.capture.requested ? ` snapshot=${result.meta.snapshot.capture.captured ? result.meta.snapshot.capture.checkpoints.join('+') : 'not-captured'}` : ''}\n`)
    return result
  })

  const failed = results.filter((r): r is { error: Error; item: { app: AppName; seed: number } } => 'error' in r)
  const ok = results.filter((r): r is CellResult => !('error' in r))
  if (ok.length) {
    writeSummary(args.outDir, ok)
    printSummary(ok)
    process.stdout.write(`\nwrote ${join(args.outDir, 'summary.json')}\n`)
  }
  let exitCode = 0
  for (const failure of failed) {
    process.stderr.write(`error: ${failure.item.app} seed=${failure.item.seed}: ${failure.error.message}\n`)
    exitCode = Math.max(exitCode, Number((failure.error as { exitCode?: number }).exitCode ?? 1))
  }
  const inert = ok.filter(result => result.meta.inert)
  if (inert.length) {
    process.stderr.write(
      `error: ${inert.length} agentic cell(s) were inert (no facts, no findings, no completed investigation); `
      + 'their scorecards are not investigation evidence\n',
    )
    exitCode = Math.max(exitCode, 2)
  }
  if (exitCode) process.exitCode = exitCode
}

const isMain = process.argv[1] ? import.meta.url === pathToFileURL(resolve(process.argv[1])).href : false
if (isMain) {
  main()
    .then(() => {
      // The engine can leave timers/server handles open after a completed cell; artifacts are
      // already flushed, so exit deterministically instead of lingering as an orphan run.
      setImmediate(() => process.exit(process.exitCode ?? 0))
    })
    .catch((error) => {
      process.stderr.write(`error: ${(error as Error).message}\n`)
      process.exit(Number((error as { exitCode?: number }).exitCode ?? 1))
    })
}
