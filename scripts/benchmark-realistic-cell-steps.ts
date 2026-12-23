// realistic-bench runCell steps (data dir, preflight, verifier backend, recon cache, checkpoints).
// Split out of scripts/benchmark-realistic.ts (the CLI entry point, which re-exports this module).

import { createHash } from 'node:crypto'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import type { AppName, Briefing, StartedApp } from '../benchmarks/realistic-bench/lib/types.ts'
import { inspectModelProfileLoad } from '../src/server/runtime/llm/model-settings.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { redact } from '../src/server/redact.ts'
import type { NamedSecret } from '../src/server/redact.ts'
import { Store } from '../src/server/store.ts'
import {
  SnapshotError,
  assertSnapshotUsable,
  captureRunSnapshot,
  copySnapshotDatabase,
  readRunSnapshot,
} from '../src/server/run-snapshot.ts'
import type {
  CaptureRunSnapshotResult,
  LoadedRunSnapshot,
  SnapshotCheckpoint,
} from '../src/server/run-snapshot.ts'
import { resolveWorkerImageRef, selectVerifierBackend } from './benchmark-backend.ts'
import type { VerifierBackendKind, WorkerImageIdentity } from './benchmark-backend.ts'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import type { RealisticArgs } from './benchmark-realistic-args.ts'
import type { CellPlan } from './benchmark-realistic-cell-support.ts'
import {
  acquireCredentialsDirEnv,
  linkSnapshotModelCredentials,
  nowMs,
  prepareIsolatedDataDir,
  resolveResumeSnapshotDirectory,
} from './benchmark-realistic-data-dir.ts'
import type { IsolatedDataDirResult, SnapshotRunMeta } from './benchmark-realistic-data-dir.ts'
import { PreflightError } from './benchmark-realistic-diagnostics.ts'
import {
  emptyReconCacheMeta,
  readReconCache,
  reconCacheKey,
  reconCachePath,
  reconVariantHash,
} from './benchmark-realistic-recon-cache.ts'
import type {
  CachedPersonaSessionHandle,
  ReconCacheKeyInputs,
  ReconCacheMeta,
} from './benchmark-realistic-recon-cache.ts'
import {
  applyReconSnapshot,
  captureReconSnapshot,
  replayReconSurface,
  writeReconCache,
} from './benchmark-realistic-recon-snapshot.ts'

// ---------------------------------------------------------------------------------------------
// runCell steps (extracted verbatim; each step reads/mutates only the state passed in)
// ---------------------------------------------------------------------------------------------

export interface CellDataDirPlan {
  dataDir: string
  isolated: IsolatedDataDirResult | undefined
  releaseCredentialsDir: (() => void) | undefined
  loadedSnapshot: LoadedRunSnapshot | undefined
}

/** Resolve the cell data dir: resumed snapshot copy, isolated profile copy, shared source, or fresh. */
export function prepareCellDataDir(input: {
  args: RealisticArgs
  app: AppName
  seed: number
  slug: string
  cellCount: number
  sourceDataDir: string | undefined
  isolate: boolean
  resumeRequested: boolean
  snapshotMeta: SnapshotRunMeta
  notes: string[]
}): CellDataDirPlan {
  const {
    args,
    app,
    seed,
    slug,
    cellCount,
    sourceDataDir,
    isolate,
    resumeRequested,
    snapshotMeta,
    notes,
  } = input
  let dataDir = join(args.outDir, 'data', slug)
  let isolated: IsolatedDataDirResult | undefined
  let releaseCredentialsDir: (() => void) | undefined
  let loadedSnapshot: LoadedRunSnapshot | undefined
  if (resumeRequested) {
    const resumeDir = resolveResumeSnapshotDirectory(args.resumeSnapshotDir!, app, seed, args.mode)
    snapshotMeta.resume.directory = resumeDir
    loadedSnapshot = readRunSnapshot(resumeDir)
    const targetApp = loadedSnapshot.target
    if (targetApp.app !== app || targetApp.seed !== seed || targetApp.mode !== args.mode) {
      throw new PreflightError(
        `snapshot ${resumeDir} is for ${targetApp.app} seed ${targetApp.seed} ${targetApp.mode}, ` +
          `not ${app} seed ${seed} ${args.mode}`,
      )
    }
    const usable = assertSnapshotUsable(loadedSnapshot, {
      heldOut: args.heldOut,
      allowHeldOut: args.allowHeldoutSnapshot,
      maxAgeMs: args.snapshotMaxAgeMs,
    })
    snapshotMeta.resume.loaded = true
    snapshotMeta.resume.capturedAt = targetApp.capturedAt
    snapshotMeta.resume.ageMs = usable.ageMs
    snapshotMeta.resume.skippedMs = usable.skippedMs
    snapshotMeta.resume.schemaVersion = loadedSnapshot.snapshot.versions.snapshotSchemaVersion
    snapshotMeta.resume.gitSha = loadedSnapshot.snapshot.versions.gitSha
    snapshotMeta.resume.seedSet = targetApp.seedSet
    snapshotMeta.resume.phase0Skipped = Boolean(
      loadedSnapshot.snapshot.coordinator.phase0CompletedAt,
    )
    // Resume always uses a fresh data dir; --data-dir is only the credential/profile source.
    dataDir = join(args.outDir, 'data', `${slug}-resume`)
    copySnapshotDatabase({ snapshotDir: resumeDir, targetDir: dataDir })
    const linked = linkSnapshotModelCredentials({
      snapshotDb: join(dataDir, 'kovo.sqlite'),
      ...(sourceDataDir ? { sourceDataDir } : {}),
      targetDataDir: dataDir,
    })
    if (linked.credentialsDir) {
      releaseCredentialsDir = acquireCredentialsDirEnv(linked.credentialsDir)
    }
    notes.push(
      `resume snapshot loaded from ${resumeDir} (captured ${new Date(targetApp.capturedAt).toISOString()}, ` +
        `age ${Math.round(usable.ageMs / 1000)}s, checkpoint skipped ${Math.round(usable.skippedMs / 1000)}s of cold work); ` +
        `${linked.linked} model credential binding(s) via KOVO_CREDENTIALS_DIR`,
    )
  } else if (isolate && sourceDataDir) {
    isolated = prepareIsolatedDataDir({ sourceDataDir, targetDir: dataDir })
    releaseCredentialsDir = acquireCredentialsDirEnv(isolated.credentialsDir)
  } else if (sourceDataDir) {
    dataDir = cellCount === 1 ? sourceDataDir : join(sourceDataDir, slug)
  }
  return { dataDir, isolated, releaseCredentialsDir, loadedSnapshot }
}

/** Agentic preflight: load usable model profiles (diagnostics go to `notes`). */
export function loadCellModelProfiles(input: {
  storage: Store
  args: RealisticArgs
  isolated: IsolatedDataDirResult | undefined
  notes: string[]
}): ResolvedModelProfile[] {
  const { storage, args, isolated, notes } = input
  let profiles: ResolvedModelProfile[] = []
  let profileLoadErrors: string[] = []
  if (!args.noLlm) {
    try {
      const load = inspectModelProfileLoad(storage)
      profiles = load.profiles
      profileLoadErrors = load.errors.map(msg => redact(msg).slice(0, 160))
      if (profileLoadErrors.length) {
        notes.push(`model profile lookup diagnostic: ${profileLoadErrors.join('; ')}`)
      }
    } catch (error) {
      const detail = redact((error as Error).message).slice(0, 160)
      profileLoadErrors.push(detail)
      notes.push(`model profile lookup failed: ${detail}`)
    }
    if (isolated && profiles.length === 0) {
      const detail = profileLoadErrors.length ? ` (${profileLoadErrors.join('; ')})` : ''
      throw new PreflightError(
        `isolated agentic data dir prepared from ${isolated.source} loaded 0 usable model profiles${detail}. ` +
          'Verify KOVO_CREDENTIALS_DIR and source credentials are non-symlink owner-only files/dirs.',
      )
    }
  }
  return profiles
}

export interface CellVerifierBackend {
  kind: VerifierBackendKind
  workerImage: WorkerImageIdentity | null
  backend: WorkerBackend
}

/** Select the verifier backend; docker sessions are tagged with this workspace for reclaim. */
export async function selectCellVerifierBackend(
  args: RealisticArgs,
  storage: Store,
): Promise<CellVerifierBackend> {
  const selected = await (async () => {
    try {
      return await selectVerifierBackend(args.verifier)
    } catch (error) {
      const detail = redact(error instanceof Error ? error.message : String(error)).slice(0, 240)
      if (args.verifier === 'docker') {
        throw new PreflightError(
          `--verifier docker is not usable from this process: ${detail}. Docker worker sessions need socket access; ` +
            "re-run under `newgrp docker -c '<command>'` and make sure kovo-worker:v4 is built.",
        )
      }
      throw error
    }
  })()
  const workerImage: WorkerImageIdentity | null = selected.workerImage
  const backend =
    selected.kind === 'docker'
      ? // Tag containers with this workspace so a crashed run can be reclaimed, and so the
        // harness leaves zero orphan containers after stop.
        new LinuxWorkerBackend({
          image: workerImage?.imageRef ?? resolveWorkerImageRef(),
          imageId: workerImage?.imageId ?? null,
          sourceHash: workerImage?.sourceHash ?? null,
          workspace: { id: storage.workspace.id, directory: storage.directory },
        })
      : selected.backend
  return { kind: selected.kind, workerImage, backend }
}

function heldOutSaltDigest(salt: string | undefined): string {
  if (!salt) throw new PreflightError('--held-out --reuse-recon requires KOVO_RB_HELDOUT_SALT')
  return createHash('sha256').update(`kovo-recon-heldout-salt\0${salt}`).digest('hex')
}

/** Plan the recon-cache key for this cell (only when `--reuse-recon-dir` is set and not resuming). */
export function planCellReconCache(input: {
  args: RealisticArgs
  app: AppName
  seed: number
  loginPath: string | null
  briefing: Briefing
  plan: CellPlan
  resumeRequested: boolean
}): ReconCacheMeta {
  const { args, app, seed, loginPath, briefing, plan, resumeRequested } = input
  // Recon-cache key: (app, seed, split, mode, variantHash). The variant hash covers only the
  // discovery inputs (briefing surface + persona handles + login route), never the port.
  const recon = emptyReconCacheMeta(args.refreshRecon)
  if (args.reuseReconDir && !resumeRequested) {
    const keyInputs: ReconCacheKeyInputs = {
      app,
      seed,
      split: args.heldOut ? 'held-out' : 'dev',
      mode: args.mode,
      variantHash: reconVariantHash({
        app,
        mode: args.mode,
        loginPath,
        apiReference: briefing.apiReference,
        personaHandles: plan.personas.map(p => p.handle),
        opaqueLabels: args.opaqueLabels,
        // Held-out apps are salt-derived: a snapshot captured under salt A never keys a salt-B cell.
        heldOutSaltDigest: args.heldOut
          ? heldOutSaltDigest(process.env.KOVO_RB_HELDOUT_SALT)
          : null,
      }),
    }
    recon.requested = true
    recon.directory = args.reuseReconDir
    recon.keyInputs = keyInputs
    recon.key = reconCacheKey(keyInputs)
    recon.path = reconCachePath(args.reuseReconDir, keyInputs)
  }
  return recon
}

/** Seed the run's Store from a cached Phase-0 snapshot, falling back to fresh discovery. */
export async function applyCellReconCache(input: {
  args: RealisticArgs
  recon: ReconCacheMeta
  storage: Store
  runId: string
  briefing: Briefing
  resumeRequested: boolean
  notes: string[]
}): Promise<void> {
  const { args, recon, storage, runId, briefing, resumeRequested, notes } = input
  // Recon cache (v5.1): seed the run's Store from a prior Phase-0 snapshot and let the engine's
  // own `phase0CompletedAt` gate skip discovery. Probing/verification still run in full.
  if (!resumeRequested && recon.requested && recon.directory && recon.keyInputs) {
    if (args.refreshRecon) {
      recon.reason = 'refresh requested; a fresh Phase-0 pass will recapture the snapshot'
      notes.push('recon cache refresh requested: existing snapshot ignored')
    } else {
      const loaded = readReconCache(recon.directory, recon.keyInputs)
      recon.loadMs = loaded.loadMs
      recon.path = loaded.path
      if (loaded.hit && loaded.snapshot) {
        try {
          const applyStartedAt = nowMs()
          const applied = applyReconSnapshot({
            storage,
            runId,
            origin: briefing.origin,
            snapshot: loaded.snapshot,
          })
          recon.applyMs = nowMs() - applyStartedAt
          recon.hit = true
          recon.phase0Skipped = true
          recon.phase0ObservedMs = loaded.snapshot.phase0.observedDurationMs
          recon.reconTimeSavedMs = Math.max(0, loaded.snapshot.phase0.observedDurationMs ?? 0)
          recon.capturedAt = loaded.snapshot.capturedAt
          recon.surface = {
            endpoints: applied.endpoints,
            endpointParams: applied.endpointParams,
            apiDependencies: applied.apiDependencies,
            resourceSamples: applied.resourceSamples,
            personaSessionHandles: loaded.snapshot.auth.length,
          }
          notes.push(
            `recon cache hit (${recon.key?.slice(0, 12)}): seeded ${applied.endpoints} endpoints, ` +
              `${applied.endpointParams} params, ${applied.apiDependencies} dependencies, ` +
              `${applied.resourceSamples} resource samples; Phase-0 discovery skipped in ${recon.applyMs}ms`,
          )
          // Real, benign GET replay of the cached discovery routes keeps the benchmark's
          // "entry route touched" funnel stage honest without re-running the crawler.
          recon.surfaceAffirmation = await replayReconSurface({
            origin: briefing.origin,
            paths: loaded.snapshot.surface.surfacePaths,
          })
          notes.push(
            `recon surface affirmation: ${recon.surfaceAffirmation.completed}/${recon.surfaceAffirmation.attempted} ` +
              'cached Phase-0 GET paths replayed (real requests; probing/verification untouched)',
          )
        } catch (error) {
          // A snapshot that validates but cannot be applied must not abort the cell: reopen the
          // Phase-0 gate and fall back to a fresh discovery pass.
          recon.hit = false
          recon.phase0Skipped = false
          recon.reconTimeSavedMs = 0
          recon.reason = `snapshot apply failed: ${redact(error instanceof Error ? error.message : String(error)).slice(0, 160)}`
          notes.push(
            `recon cache apply failed (${recon.reason}); falling back to fresh Phase-0 discovery`,
          )
          try {
            if (storage.run(runId).phase0CompletedAt) {
              storage.updateRun(runId, { phase0CompletedAt: null })
            }
          } catch {
            /* best-effort: engine reruns discovery when the gate is open */
          }
        }
      } else {
        recon.reason = loaded.reason
        notes.push(`recon cache miss: ${loaded.reason}; running fresh Phase-0 discovery`)
      }
    }
  }
}

/** Build the `onCheckpoint` snapshot writer for this cell (no-op on resume or without a dir). */
export function createCellCheckpointCapture(input: {
  args: RealisticArgs
  app: AppName
  seed: number
  slug: string
  storage: Store
  started: StartedApp | undefined
  briefing: Briefing
  loginPath: string | null
  canaryBaseUrl: string | null
  projectId: string
  runId: string
  gitSha: string
  secrets: NamedSecret[]
  resumeRequested: boolean
  captureBaseDir: string | undefined
  snapshotMeta: SnapshotRunMeta
  notes: string[]
  log: (line: string) => void
}): (checkpoint: SnapshotCheckpoint) => void {
  const {
    args,
    app,
    seed,
    slug,
    storage,
    started,
    briefing,
    loginPath,
    canaryBaseUrl,
    projectId,
    runId,
    gitSha,
    secrets,
    resumeRequested,
    captureBaseDir,
    snapshotMeta,
    notes,
    log,
  } = input
  const capturedCheckpointKeys = new Set<string>()
  const captureCheckpoint = (checkpoint: SnapshotCheckpoint): void => {
    if (resumeRequested || !captureBaseDir || !runId) return
    try {
      const latest = storage.run(runId)
      const round = latest.roundNo
      const key = checkpoint === 'planner-round' ? `${checkpoint}:${round}` : checkpoint
      if (capturedCheckpointKeys.has(key)) return
      const dir =
        checkpoint === 'planner-round'
          ? join(captureBaseDir, `planner-round-${round}`)
          : checkpoint === 'phase0'
            ? join(captureBaseDir, 'phase0')
            : captureBaseDir
      if (!args.snapshotRefresh && existsSync(join(dir, 'snapshot.json'))) {
        if (checkpoint === 'planner-round' || checkpoint === 'phase0') {
          capturedCheckpointKeys.add(key)
          snapshotMeta.capture.reason = `checkpoint ${key} already present`
          return
        }
        try {
          const existing = readRunSnapshot(dir)
          if (existing.snapshot.coordinator.checkpoint !== 'phase0') {
            capturedCheckpointKeys.add(key)
            snapshotMeta.capture.reason =
              'fresh checkpoint already present; pass --snapshot-refresh to recapture'
            return
          }
        } catch {
          /* corrupt existing checkpoint: overwrite it */
        }
      }
      const result: CaptureRunSnapshotResult = captureRunSnapshot({
        storage,
        snapshotDir: dir,
        checkpoint,
        target: {
          app,
          seed,
          seedSet: started?.plan.seedSet ?? (args.heldOut ? 'held-out' : 'dev'),
          mode: args.mode,
          origin: briefing.origin,
          loginPath,
          canaryBaseUrls: canaryBaseUrl ? [canaryBaseUrl] : [],
          projectId,
          runId,
        },
        gitSha,
        secrets,
      })
      capturedCheckpointKeys.add(key)
      snapshotMeta.capture.captured = true
      snapshotMeta.capture.reason = null
      snapshotMeta.capture.checkpoints.push(checkpoint)
      if (dir === captureBaseDir) {
        snapshotMeta.capture.primary = {
          path: result.snapshotDir,
          capturedAt: result.snapshot.capturedAt,
          skippedMs: result.snapshot.coordinator.virtualElapsedMs,
          checkpoint,
          counts: result.counts,
        }
      }
      notes.push(
        `snapshot checkpoint '${checkpoint}' written to ${result.snapshotDir}: ` +
          `${result.counts.endpoints} endpoints, ${result.counts.facts} facts ` +
          `(${result.counts.detLeads} det_lead), ${result.counts.findings} findings, ` +
          `${result.counts.replaySpecs} replay specs; cold work skipped on resume ` +
          `~${Math.round(result.snapshot.coordinator.virtualElapsedMs / 1000)}s`,
      )
      log(
        `[${slug}] checkpoint ${checkpoint} captured (${Math.round(result.snapshot.coordinator.virtualElapsedMs / 1000)}s state)`,
      )
    } catch (error) {
      const message =
        error instanceof SnapshotError
          ? error.message
          : error instanceof Error
            ? error.message
            : String(error)
      snapshotMeta.capture.reason = `capture failed: ${redact(message).slice(0, 200)}`
      notes.push(`snapshot checkpoint '${checkpoint}' skipped: ${snapshotMeta.capture.reason}`)
    }
  }
  return captureCheckpoint
}

/** Build the Phase-0 recon-cache snapshot writer for this cell. */
export function createCellReconCapture(input: {
  storage: Store
  recon: ReconCacheMeta
  plan: CellPlan
  briefing: Briefing
  loginPath: string | null
  projectId: string
  personaIds: string[]
  runId: string
  runStartedAt: number
  gitSha: string
  secrets: NamedSecret[]
  resumeRequested: boolean
  notes: string[]
}): (completedAt: number) => void {
  const {
    storage,
    recon,
    plan,
    briefing,
    loginPath,
    projectId,
    personaIds,
    runId,
    runStartedAt,
    gitSha,
    secrets,
    resumeRequested,
    notes,
  } = input
  const captureRecon = (completedAt: number): void => {
    if (resumeRequested) return
    if (!recon.requested || recon.captured || recon.hit || !recon.keyInputs || !recon.directory)
      return
    try {
      const resolved = resolveRunPersonas(storage, projectId, personaIds)
      const personaSessions: CachedPersonaSessionHandle[] = plan.personas.map(p => {
        const session = resolved.get(p.handle)?.session
        const headerType = session?.headerType ?? 'unknown'
        return {
          handle: p.handle,
          roleLabel: p.roleLabel,
          authKind: 'login',
          headerType,
          headerName: session?.headerName ?? null,
          adapter: session?.adapterUsed ?? null,
          loginPath: loginPath ? new URL(loginPath, briefing.origin).pathname : null,
          expiresAt: typeof session?.expiresAt === 'number' ? session.expiresAt : null,
          // Non-reversible handle only; the minted session value stays in the cell credentials dir.
          sessionHandle: createHash('sha256')
            .update(`${recon.key}:${p.handle}:${headerType}`)
            .digest('hex')
            .slice(0, 24),
        }
      })
      const { snapshot, counts } = captureReconSnapshot({
        storage,
        runId,
        keyInputs: recon.keyInputs,
        sourceOrigin: briefing.origin,
        phase0CompletedAt: completedAt,
        observedDurationMs: Math.max(0, completedAt - runStartedAt),
        personaSessions,
        secrets,
        gitSha,
      })
      recon.path = writeReconCache(recon.directory, recon.keyInputs, snapshot)
      recon.captured = true
      recon.capturedAt = snapshot.capturedAt
      recon.phase0ObservedMs = snapshot.phase0.observedDurationMs
      recon.surface = counts
      notes.push(
        `recon cache snapshot written: ${counts.endpoints} endpoints, ${counts.endpointParams} params, ` +
          `${counts.apiDependencies} dependencies, ${counts.resourceSamples} redacted resource samples, ` +
          `${counts.personaSessionHandles} persona session handles (no secret values)`,
      )
    } catch (error) {
      recon.reason = `capture failed: ${redact(error instanceof Error ? error.message : String(error)).slice(0, 160)}`
      notes.push(`recon cache capture skipped: ${recon.reason}`)
    }
  }
  return captureRecon
}
