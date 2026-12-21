/**
 * `Execution` lane helpers: run persona authentication, effective run-config telemetry (one floor-policy
 * resolution), multi-trial sibling cancellation and the phase request budget reader.
 */
import { defaultRuntimeEnv } from '../core/fx/runtime-env.ts'
import type { ExecutionContext } from './execution-contract.ts'
import type { Run, Store } from '../store.ts'
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import {
  defaultEngineMaxDurationMs,
  defaultEngineMaxRequests,
  deterministicWallMarginMs,
} from '../discovery/detectors/deterministic-engine.ts'
import { effectiveProofReceiptMode } from '../verify/inline/exec-verify.ts'
import { personaSecrets, resolveRunPersonas } from '../boundary/custody/vault.ts'
import {
  getOrCreatePrincipalCustodyStore,
  mergeRunSecretsWithCustody,
} from '../boundary/custody/principal.ts'
import { prefetchScanStartRepoSync } from './startup-parallel.ts'
import { releaseOwnedTaskSlot } from './run-revision-ownership.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { PHASE_A_FLOOR_MAX_WALL_CLOCK_MS, resolvePhaseAFloorWallClockMs } from '../run-actor.ts'

/** Proof-contract version recorded in `run.effective_config` (bench-ledger provenance key `sdkVersion`). */
export const VERIFY_RPC_SDK_VERSION = 'kovo_verify/v8'

/** The run's Phase-A floor lane policy: one resolution of its wall clock, request allowance and policy label. */
interface FloorPolicy {
  readonly floorDurationMs: number
  readonly floorRequestCap: number
  readonly floorPolicy: 'no_llm_240s' | 'staging_isolated' | 'phase_a_12pct_cap_75s'
}

/**
 * `--no-llm` / deterministicOnly keeps the unrestricted engine wall clock; agentic runs take
 * `min(75 s, 12% × maxDurationMs)`. The request allowance is the v6 floor split, else the engine default bounded by
 * the run's own request budget (no new cap: both are existing operator/engine budgets).
 */
function resolveFloorPolicy(
  ctx: ExecutionContext,
  run: Run,
  scopeMode: ReturnType<Store['scopePolicy']>['mode'],
): FloorPolicy {
  const floorRequestCap =
    ctx.phaseRequestBudgets?.floor ?? Math.min(defaultEngineMaxRequests, run.budgetRequests)
  if (ctx.deterministicOnly)
    return {
      floorDurationMs: defaultEngineMaxDurationMs,
      floorRequestCap,
      floorPolicy: 'no_llm_240s',
    }
  const floorDurationMs =
    resolvePhaseAFloorWallClockMs(ctx.runMaxDurationMs(run), { hasProfiles: true }) ??
    PHASE_A_FLOOR_MAX_WALL_CLOCK_MS
  const floorPolicy =
    scopeMode === 'staging_isolated' ? 'staging_isolated' : 'phase_a_12pct_cap_75s'
  return { floorDurationMs, floorRequestCap, floorPolicy }
}

export function ensureEffectiveConfigRecorded(
  ctx: ExecutionContext,
  run: Run,
  profiles: readonly ResolvedModelProfile[],
): void {
  try {
    const existing = ctx.storage.client
      .prepare(`SELECT 1 FROM events WHERE run_id = ? AND kind = 'run.effective_config' LIMIT 1`)
      .get(run.id)
    if (existing) return
  } catch {
    return
  }
  const scopePolicy = (() => {
    try {
      return ctx.storage.scopePolicy(run)
    } catch {
      return { mode: 'ephemeral_lab' as const }
    }
  })()
  const environment = (() => {
    try {
      return ctx.storage.project(run.projectId).environment
    } catch {
      return scopePolicy.mode === 'ephemeral_lab' ? 'local-lab' : 'public'
    }
  })()
  const resolvedReceiptMode = effectiveProofReceiptMode(defaultRuntimeEnv().env)
  const effectiveMaxDurationMs = ctx.runMaxDurationMs(run)
  const { floorDurationMs, floorRequestCap, floorPolicy } = resolveFloorPolicy(
    ctx,
    run,
    scopePolicy.mode,
  )
  const modelProfileId = ctx.deterministicOnly ? null : (profiles[0]?.id ?? null)
  const workerImageId = ctx.backend?.workerImageId ?? null
  const workerSourceHash = ctx.backend?.workerSourceHash ?? null
  ctx.safeEvent(
    run.id,
    'run.effective_config',
    `Effective run config recorded (env=${environment}/${scopePolicy.mode}, tier=${run.capabilityTier}, floor=${Math.round(floorDurationMs / 1000)}s, sdk=${VERIFY_RPC_SDK_VERSION}).`,
    {
      environment,
      environmentMode: scopePolicy.mode,
      tier: run.capabilityTier,
      approvalPolicy: run.approvalPolicy ?? 'auto_review',
      deterministicOnly: ctx.deterministicOnly,
      proofReceiptMode: resolvedReceiptMode,
      floorDurationMs,
      floorWallMarginMs: deterministicWallMarginMs,
      maxDurationMs: effectiveMaxDurationMs,
      floorRequestCap,
      floorPolicy,
      modelProfileId,
      workerImageId,
      workerSourceHash,
      sdkVersion: VERIFY_RPC_SDK_VERSION,
    },
  )
}

function runAuthKey(run: Run): string {
  return `${run.scopeRevision}:${[...run.approvedPersonaIds].sort().join(',')}`
}

export function needsLoginPersonaAuth(ctx: ExecutionContext, run: Run): boolean {
  const key = runAuthKey(run)
  if (ctx.runAuthStarted.get(run.id) === key) return false
  try {
    const resolved = resolveRunPersonas(ctx.storage, run.projectId, run.approvedPersonaIds)
    getOrCreatePrincipalCustodyStore(run.id, {
      persistDir: ctx.storage.directory,
    }).registerPersonas(resolved)
    return [...resolved.values()].some(p => p.authKind === 'login')
  } catch {
    return false
  }
}

export function ensureRunPersonasAuthenticated(ctx: ExecutionContext, run: Run): void {
  if (ctx.runAuthInFlight.has(run.id)) return
  const key = runAuthKey(run),
    controller = new AbortController()
  ctx.runAuthInFlight.set(run.id, controller)
  // A task that outlived its run's disposal (drain timeout) no longer owns the slot: it must not record the auth
  // key, stop refreshers, pause the run, or evict the resumed successor that now holds the slot.
  const ownsSlot = () => ctx.runAuthInFlight.get(run.id) === controller
  if (run.phase === 'threat_model' && !ctx.threatModeling.has(run.id))
    prefetchScanStartRepoSync(
      ctx.storage,
      run,
      fn => ctx.spawnRunTask(run.id, 'repo-sync-prefetch', fn).promise,
    ) // SPEEDUP-DYAD(d): overlap linked-repo sync with persona auth

  const spawned = ctx.spawnRunTask(
    run.id,
    'persona-auth',
    async signal => {
      try {
        await ctx.personaAuth.startRunRefreshers(
          ctx.storage,
          run.id,
          run.projectId,
          run.approvedPersonaIds,
          signal,
        )
        if (!ownsSlot()) return
        try {
          const current = ctx.storage.run(run.id)
          if (current.status === 'running' && runAuthKey(current) === key) {
            ctx.runAuthStarted.set(run.id, key)
          } else {
            ctx.personaAuth.stopRunRefreshers(run.id, signal)
          }
        } catch {
          ctx.personaAuth.stopRunRefreshers(run.id, signal)
        }
      } catch (error) {
        if (!ownsSlot()) return
        ctx.personaAuth.stopRunRefreshers(run.id, signal)
        if (signal.aborted) return
        let secrets: NamedSecret[] = []
        try {
          const refreshedPersonas = resolveRunPersonas(
            ctx.storage,
            run.projectId,
            run.approvedPersonaIds,
          )
          const custody = getOrCreatePrincipalCustodyStore(run.id, {
            persistDir: ctx.storage.directory,
          })
          custody.registerPersonas(refreshedPersonas)
          secrets = mergeRunSecretsWithCustody([], personaSecrets(refreshedPersonas), custody)
        } catch {
          secrets = []
        }
        const msg = redact(error instanceof Error ? error.message : String(error), secrets).slice(
          0,
          320,
        )
        try {
          ctx.storage.transaction(() => {
            const current = ctx.storage.run(run.id)
            if (current.status !== 'running') return
            ctx.storage.setStatus(current, 'paused')
            ctx.storage.event(
              run.id,
              'persona.auth_failed',
              `Persona login failed; run paused: ${msg}`,
              {
                error: msg,
              },
            )
            ctx.storage.message(
              run.id,
              run.coordinatorId,
              'kovo',
              `Paused run because Email + Password persona authentication failed: ${msg}`,
            )
          })
        } catch {
          // Ignore if run/storage closed
        }
      } finally {
        releaseOwnedTaskSlot(ctx.runAuthInFlight, run.id, controller)
        ctx.scheduleWake()
      }
    },
    { controller },
  )
  if (!spawned.started) releaseOwnedTaskSlot(ctx.runAuthInFlight, run.id, controller)
}

/**
 * The ONE sibling-trial early stop, shared by declarative replay confirmation and worker
 * `kovo_verify` full/terminal composite confirmation: cancels queued/running siblings in the
 * winning step's trial group (never the winning step or the winner assignment) and aborts their
 * live workers. Steps outside the trial group are untouched. Returns the canceled step ids.
 */
export function cancelSiblingTrialsForStep(
  ctx: ExecutionContext,
  run: Run,
  winningStepId: string | null,
  winnerAssignmentId?: string | null,
  findingId?: string,
): string[] {
  const steps = winningStepId ? ctx.storage.listChainSteps(run.id, run.goalRevision) : []
  const winningStep = steps.find(s => s.id === winningStepId)
  const siblings = winningStep?.trialGroupId
    ? steps.filter(
        s =>
          s.trialGroupId === winningStep.trialGroupId &&
          s.id !== winningStep.id &&
          !(winnerAssignmentId && s.assignedWorkerId === winnerAssignmentId) &&
          ['pending', 'ready', 'running'].includes(s.status),
      )
    : []
  const canceledStepIds: string[] = []
  for (const sib of siblings) {
    ctx.storage.updateChainStep(sib.id, { status: 'canceled' })
    canceledStepIds.push(sib.id)
    if (!sib.assignedWorkerId) continue
    ctx.active.get(sib.assignedWorkerId)?.controller.abort('trial.early_stopped')
    try {
      const w = ctx.storage.worker(sib.assignedWorkerId)
      if (w.status === 'running' || w.status === 'queued' || w.status === 'waiting_approval') {
        ctx.storage.updateWorker(w.id, {
          status: 'canceled',
          lease: null,
          leaseExpiresAt: null,
          outcome: 'Canceled via multi-trial early stopping after sibling confirmation.',
        })
      }
    } catch {
      /* sibling worker row already gone */
    }
  }
  if (canceledStepIds.length > 0 && winningStep) {
    ctx.storage.event(
      run.id,
      'trial.early_stopped',
      `Early-stopped ${canceledStepIds.length} sibling trial(s) in group ${winningStep.trialGroupId} after ${winnerAssignmentId ? 'composite proof' : 'Zero-LLM'} confirmation.`,
      {
        trialGroupId: winningStep.trialGroupId,
        winningStepId: winningStep.id,
        winnerAssignmentId: winnerAssignmentId ?? null,
        findingId: findingId ?? null,
        canceledStepIds,
      },
    )
  }
  return canceledStepIds
}

export function phaseRequestRemaining(ctx: ExecutionContext, run: Run): number | null {
  return ctx.budgetTracker.remaining(run)
}
