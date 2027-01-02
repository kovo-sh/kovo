import type { Finding } from '../../domain.ts'
import { assertNever } from '../../shared/run-status.ts'
import {
  claimAssignment,
  type AssignmentClaimRegistry,
  type ClaimHandle,
  type ClaimSettleInput,
} from '../assignment-claim.ts'
import {
  getOrCreatePrincipalCustodyStore,
  mergeRunSecretsWithCustody,
} from '../boundary/custody/principal.ts'
import { personaSecrets, resolveRunPersonas } from '../boundary/custody/vault.ts'
import type { Grant, RequestBroker } from '../boundary/transport/broker.ts'
import type { TriagedFinding } from '../core/dedup/finding-codec.ts'
import { isGate6AdvisoryEligible } from '../core/dedup/gate6-advisory-band.ts'
import { unwrapOrThrow } from '../core/fx/result.ts'
import { runSpendMeter } from '../engine/llm-spend-ledger.ts'
import type { LabRunner } from '../lab-runner.ts'
import {
  failGate6Setup,
  gate6SetupFailedStatus,
  namePatchFailure,
  resolvePatchWorkflowRepo,
  runPatchWorkflowSingleFlight,
} from './execution-patch-workflow-guards.ts'
import { findFindingRow, findPatchableFindingRow, type ExecAdmittedJob } from './exec-exchange.ts'
import type {
  PatchLabRetestContext,
  PatchProposalResult,
} from '../remediation/patch-workflow-types.ts'
import type { LabTargetHandle } from '../lab-runner.ts'
import type { WorkerBackend } from '../runtime/sandbox/worker-backend.ts'
import type { PatchProposal, Run, Store } from '../store.ts'
import type { ActiveJobs } from './active-jobs.ts'
import { noUsableModelText, resolveRuntimeModelProfiles } from './resolve-runtime-profiles.ts'

/** Gate-6 certified patch: the post-patch dynamic retest no longer reproduces and the reviewer did not reject/withhold it. */
export function isGate6CertifiedPatch(
  p: Pick<PatchProposal, 'status' | 'dynamicRetestVerdict'> | null | undefined,
): boolean {
  return Boolean(
    p && p.dynamicRetestVerdict === 'fixed' && (p.status === 'draft' || p.status === 'approved'),
  )
}
export type Gate6AdvisoryExportResult =
  | { status: 'exported'; bundleId: string; bundleDir: string }
  | { status: 'skipped'; reason: string }
  /** The leak gate found private run data in the rendered bundle, so nothing was written. */
  | {
      status: 'blocked_leak_gate'
      bundleId: string
      /** Where and what kind; never the text that leaked. */
      violations: readonly { file: string; ruleKind: string; lineNumber: number }[]
    }
/** Local human-review advisory exporter injected by the app layer (`exportAdvisoryBundle`); never an upstream submission. */
export type Gate6AdvisoryExporter = (certified: {
  runId: string
  findingId: string
  patch: PatchProposal
}) => Gate6AdvisoryExportResult

type SafeEvent = (
  runId: string,
  kind: string,
  message: string,
  detail?: Record<string, unknown>,
) => void

/** `Execution` collaborators the on-demand verified patch workflow reads (bound by `Execution.runPatchWorkflow`). */
export interface PatchWorkflowHost {
  storage: Store
  broker: RequestBroker
  backend: WorkerBackend
  labRunner: LabRunner
  claimRegistry: AssignmentClaimRegistry
  projectReposMount: (projectId: string) => { reposDir?: string; mountedRepos: string[] }
  /** The lab that backs the run, adopted or its own. */
  getLabTargetHandle: (runId: string) => LabTargetHandle | undefined
  approvedOriginsSet: (run: Run) => Set<string>
  active: Pick<ActiveJobs, 'admit'>
  buildGrant: (
    job: ExecAdmittedJob,
    run: Run,
    permittedAtAdmission: ReadonlySet<string>,
  ) => { grant: Grant }
  /** Releases the temporary retest assignment's persona session clones once Gate 6 settles. */
  disposeWorkerSessionClones: (assignmentId: string) => void
  safeEvent: SafeEvent
}

/** `Execution` collaborators the Gate-6 auto-certification reads (bound by `Execution.autoCertifyHighSeverityPatch`). */
export interface Gate6AutoCertifyHost {
  storage: Store
  runPatchWorkflow: (
    runId: string,
    findingId: string,
    repoOverride?: string,
    signal?: AbortSignal,
  ) => Promise<PatchProposal>
  safeEvent: SafeEvent
}

// --- On-Demand / Opt-In Air-Gapped Verified Patch Workflow (§4.6) ---

/** Duplicate requests for the same `runId`/`findingId` share the in-flight workflow (single-flight). */
export function runExecutionPatchWorkflow(
  host: PatchWorkflowHost,
  runId: string,
  findingId: string,
  repoOverride?: string,
  signal?: AbortSignal,
): Promise<PatchProposal> {
  return runPatchWorkflowSingleFlight(runId, findingId, () =>
    runPatchWorkflowOnce(host, runId, findingId, repoOverride, signal),
  )
}

/** The retest of a proposed patch: not asked for, refused by its set-up, or holding its claimed assignment and input. */
type PatchRetest =
  | { readonly kind: 'none' }
  | { readonly kind: 'setup_failed'; readonly reason: string }
  | { readonly kind: 'ready'; readonly claim: ClaimHandle; readonly input: PatchLabRetestContext }

/** What an unfinished set-up holds, so that a failure gives back exactly that. */
type RetestSetup =
  | { readonly phase: 'nothing' }
  | { readonly phase: 'queued'; readonly assignmentId: string }
  | { readonly phase: 'claimed'; readonly claim: ClaimHandle }

/**
 * Gate 6: when a local-lab target exists, rebuild the patched lab and replay the finding's spec.
 * A temporary `patch_trial` assignment supplies the scoped grant (no interactive worker needed).
 */
function setUpPatchRetest(
  host: PatchWorkflowHost,
  scope: DisposableStack,
  run: Run,
  findingRow: ReturnType<typeof findPatchableFindingRow>,
  finding: Finding,
): PatchRetest {
  const labHandle = host.getLabTargetHandle(run.id)
  const findingSpecId = findingRow.replaySpecId ?? finding.replaySpecId ?? null
  if (!labHandle || !findingSpecId) return { kind: 'none' }
  let taken: RetestSetup = { phase: 'nothing' }
  try {
    const specRow = host.storage.getReplaySpec(run.id, findingSpecId)
    const approvedOrigins = host.approvedOriginsSet(run)
    if (!specRow.sourceOrigins.every(o => approvedOrigins.has(o))) return { kind: 'none' }
    const retestWorker = host.storage.makeWorker(
      run,
      'patch_trial',
      run.candidates.find(c => c.id === findingRow.assetId),
      // kovo-cap: render:assignment-title-label (display-only title preview)
      `Patch Gate 6 retest · ${finding.title.slice(0, 70)}`,
      `Deterministic post-patch retest of replay spec ${specRow.id}.`,
      {
        subject: { kind: 'finding', findingId: findingRow.id },
        sourceOrigins: specRow.sourceOrigins,
      },
    )
    taken = { phase: 'queued', assignmentId: retestWorker.id }
    const claim = claimAssignment(host.storage, {
      runId: run.id,
      assignmentId: retestWorker.id,
      leaseKind: 'patch_retest',
      registry: host.claimRegistry,
      reportError: (id, k, m, d) => host.safeEvent(id, k, m, d),
    })
    if (!claim) throw new Error(`could not claim retest assignment ${retestWorker.id}`)
    taken = { phase: 'claimed', claim }
    const retestJob = host.active.admit(scope, claim, specRow.sourceOrigins, {
      controller: new AbortController(),
      holdsWorkerSlot: false, // asked for by a person or the CLI, beside the run's own workers
    })
    const { grant: retestGrant } = host.buildGrant(retestJob, run, approvedOrigins)
    // Explicit Gate-4 baseline: a control arm that never mutates auth state (no probe/first-step fallback).
    const controlStep =
      specRow.spec.kind === 'http_chain'
        ? specRow.spec.steps.find(s => s.role === 'control' && !s.request.authMutation)
        : undefined
    const input: PatchLabRetestContext = {
      labRunner: host.labRunner,
      runId: run.id,
      replaySpec: specRow.spec,
      broker: host.broker,
      grant: retestGrant,
      signal: retestJob.controller.signal,
      storage: host.storage,
      assignmentId: claim.assignmentId,
      ...(controlStep
        ? {
            baselineCaller: {
              origin: controlStep.request.origin,
              method: controlStep.request.method,
              pathAndQuery: controlStep.request.pathAndQuery,
              hopCustody: 'host_choreography',
              egress: { plane: 'retest_replay', roundId: null },
              ...(controlStep.request.persona !== undefined
                ? { persona: controlStep.request.persona }
                : {}),
              ...(controlStep.request.headers ? { headers: controlStep.request.headers } : {}),
            },
            baselineExpectStatus: [200, 201, 204],
          }
        : {}),
      sanitizedRepoDir: labHandle.sanitizedRepoDir,
    }
    return { kind: 'ready', claim, input }
  } catch (error) {
    scope.dispose()
    // Fail closed: surface the setup error and release the retest assignment; the caller withholds the proposal.
    const fail = (claim: ClaimHandle | null, queuedAssignmentId: string | null): PatchRetest => {
      const failure = { runId: run.id, findingId: finding.id, error, claim, queuedAssignmentId }
      return { kind: 'setup_failed', reason: failGate6Setup(host, failure) }
    }
    switch (taken.phase) {
      case 'nothing':
        return fail(null, null)
      case 'queued':
        return fail(null, taken.assignmentId)
      case 'claimed': {
        const failed = fail(taken.claim, null)
        host.disposeWorkerSessionClones(taken.claim.assignmentId)
        return failed
      }
      default:
        return assertNever(taken)
    }
  }
}

async function runPatchWorkflowOnce(
  host: PatchWorkflowHost,
  runId: string,
  findingId: string,
  repoOverride: string | undefined,
  signal: AbortSignal | undefined,
): Promise<PatchProposal> {
  const run = host.storage.run(runId)
  const findingRow = findPatchableFindingRow(host.storage, run.id, findingId)

  const hydratedFinding: Finding = {
    ...findingRow.finding,
    ...(findingRow.verificationTier !== null
      ? { verificationTier: findingRow.verificationTier }
      : {}),
    ...(findingRow.codeLocations !== null ? { codeLocations: findingRow.codeLocations } : {}),
  }
  if (hydratedFinding.status !== 'confirmed' && hydratedFinding.status !== 'static_verified') {
    throw new Error('Verified patch generation requires a confirmed or static_verified finding.')
  }

  const { reposDir, mountedRepos } = host.projectReposMount(run.projectId)
  if (!reposDir || !mountedRepos.length) {
    throw new Error(
      'No mounted source repository found for this project. Sync a GitHub repo first.',
    )
  }
  const repo = resolvePatchWorkflowRepo(
    repoOverride,
    hydratedFinding.codeLocations?.[0]?.repo,
    mountedRepos,
  )
  const { profiles, provenance } = unwrapOrThrow(
    resolveRuntimeModelProfiles(host.storage),
    failure => new Error(noUsableModelText(failure)),
  )
  host.safeEvent(
    run.id,
    'llm.runtime_profile.resolved',
    'Resolved runtime model profiles.',
    provenance,
  )
  const personas = resolveRunPersonas(host.storage, run.projectId, run.approvedPersonaIds)
  const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: host.storage.directory })
  custody.registerPersonas(personas)
  const secrets = mergeRunSecretsWithCustody([], personaSecrets(personas), custody)
  // The retest may sign in again between two turns of the patch author.
  using secretScope = new DisposableStack()
  secretScope.defer(custody.keepCurrent(secrets))

  // Until `retestScope` ends the retest is an active job of the run, so no cleanup takes its lab or its permission.
  using retestScope = new DisposableStack()
  const retest = setUpPatchRetest(host, retestScope, run, findingRow, hydratedFinding)
  const endRetest = (outcome: ClaimSettleInput): void => {
    retestScope.dispose()
    if (retest.kind !== 'ready') return
    retest.claim.settle(outcome)
    host.disposeWorkerSessionClones(retest.claim.assignmentId)
  }

  let result: PatchProposalResult
  try {
    // Loaded with the first patch: a scan that proposes none never needs the remediation stack.
    const { generateAndReviewPatch } = await import('../remediation/patch-workflow.ts')
    result = await generateAndReviewPatch({
      runId: run.id,
      finding: hydratedFinding,
      repo,
      reposDir,
      backend: host.backend,
      modelProfiles: profiles,
      ...(signal !== undefined ? { signal } : {}),
      secrets,
      ...(retest.kind === 'ready' ? { labRetest: retest.input } : {}),
      // Stored per-project `kovo.repoExec` Tier-2 opt-out → required policy, converted once here (absent = allowed).
      registryPolicy:
        host.storage.project(run.projectId).labConfig?.allowPublicRegistryDeps === false
          ? 'offline_only'
          : 'allow_public',
      spend: runSpendMeter(host.storage, run.id, { part: 'main', turnsPerCall: 0 }),
      onCounter: counter =>
        host.safeEvent(run.id, 'remediation.telemetry', `telemetry counter: ${counter}`, {
          counter,
        }),
    })
  } catch (error) {
    try {
      throw namePatchFailure(error, () => host.storage.run(run.id))
    } finally {
      const outcome = 'Patch Gate 6 retest failed: patch generation threw.'
      endRetest({ status: 'failed', outcome })
    }
  }
  endRetest({ status: 'complete', outcome: 'Patch Gate 6 retest finished.' })

  const saved = host.storage.savePatchProposal({
    id: result.id,
    runId: run.id,
    findingId: hydratedFinding.id,
    repo: result.repo,
    status: retest.kind === 'setup_failed' ? gate6SetupFailedStatus(result.status) : result.status,
    callerCompatibility: result.callerCompatibility,
    diff: result.diff,
    codeLocations: result.codeLocations,
    reviewNotes:
      retest.kind === 'setup_failed'
        ? `Gate 6 setup failed (withheld): ${retest.reason}\n${result.reviewNotes}`
        : result.reviewNotes,
    dynamicRetestVerdict: result.dynamicRetestVerdict,
    secrets,
  })

  const anchorWorker = host.storage.workerList(run.id).at(-1)
  if (anchorWorker) {
    host.storage.addArtifact(
      run,
      anchorWorker,
      'patch',
      // kovo-cap: render:artifact-title-label (display-only title preview)
      `Patch proposal (${saved.status}) · ${hydratedFinding.title.slice(0, 80)}`,
      JSON.stringify(
        {
          patchId: saved.id,
          findingId: saved.findingId,
          repo: saved.repo,
          status: saved.status,
          callerCompatibility: saved.callerCompatibility,
          dynamicRetestVerdict: saved.dynamicRetestVerdict,
          gates: result.gates,
          reviewNotes: saved.reviewNotes,
          diff: saved.diff,
        },
        null,
        2,
      ),
      undefined,
      secrets,
    )
  }

  return saved
}

/**
 * Gate-6 auto-certification for confirmed CVSS >= 7.0 findings (`isGate6AdvisoryEligible`): run the verified patch
 * workflow (Gate-6 lab retest when a lab is up), then hand the proposal to the configured local advisory exporter.
 * Below-band findings return `null` untouched; nothing is ever submitted upstream.
 */
export async function autoCertifyGate6Patch(
  host: Gate6AutoCertifyHost,
  runId: string,
  findingId: string,
  exportBundle: Gate6AdvisoryExporter,
  signal?: AbortSignal,
) {
  const row = findFindingRow(host.storage, runId, findingId)
  if (!row) throw new Error('Finding not found.')
  const { cvssScore, operatorTriage } = row.finding as TriagedFinding // BH24-01: operator triage gates the band too
  const gate = {
    status: row.status,
    cvssScore: cvssScore ?? null, // no score: never in the band
    supersededByFindingId: row.supersededByFindingId,
    verificationStatus: row.verificationClass,
    operatorTriage: operatorTriage ?? null,
  }
  if (!isGate6AdvisoryEligible(gate)) return null
  const patch = await host.runPatchWorkflow(runId, findingId, undefined, signal)
  const bundle = exportBundle({ runId, findingId, patch })
  host.safeEvent(
    runId,
    'remediation.gate6.auto_certified',
    `Gate-6 auto-certification ran for a CVSS ${cvssScore} finding.`,
    {
      findingId,
      cvssScore,
      patchId: patch.id,
      patchStatus: patch.status,
      dynamicRetestVerdict: patch.dynamicRetestVerdict,
      certified: isGate6CertifiedPatch(patch),
      bundle: bundle.status === 'exported' ? bundle.bundleId : null,
      bundleStatus: bundle.status,
      autoSubmitted: false,
    },
  )
  return { patch, bundle }
}
