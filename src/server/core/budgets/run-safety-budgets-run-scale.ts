/**
 * Unified run-scaled DoS safety budgets and assignment claim leases (Systemic Stream B / R3-07 / R3-17). This module
 * owns these budget tables and their resolvers; `run-safety-budgets.ts` re-exports them.
 */
import { parseBoundedBudgetEnv, resolveBoundedBudgetCap } from './run-safety-budgets-bounds.ts'
import { defaultRuntimeEnv } from '../fx/runtime-env.ts'

export const RUN_SAFETY_BUDGET_DEFAULTS = {
  maxCompositeVerifiesPerRun: 1_024,
  maxSealsPerRun: 4_096,
  maxSealsPerEndpoint: 256,
  maxVaultEntries: 4_096,
  maxSealAttempts: 8_192,
  /** R4-H-19: per-run active redaction registry capacity (lifecycle-aware; scales with run workload). */
  maxRedactedSecretsPerRun: 5_000,
  /** R4-H-11 (WS-10): per-origin quarantine thresholds replacing the global 240-row hair-trigger. */
  originQuarantineMin52xCount: 3,
  originQuarantineMin401Count: 3,
  originQuarantineMinDistinctPaths: 2,
  originQuarantineWindowMs: 300_000,
  /** R4-H-15 (WS-11): per-call host `search_repo` wall-clock deadline, byte and file-count budgets (host-resolved). */
  searchRepoDeadlineMs: 2_500,
  searchRepoMaxBytes: 8 * 1024 * 1024,
  searchRepoMaxFiles: 4_000,
  /** R4-H-20 (WS-14): OOB callback retention & ingest quotas. */
  oobMaxCallbacksPerToken: 64,
  oobMaxCallbacksPerRun: 2_048,
  oobMaxProtectedCallbacks: 1_024,
  oobMaxCallbacksPerIpWindow: 120,
  /** R3-07: Centralized assignment claim lease & orphan-reaper budgets. */
  assignmentLeaseMs: 10 * 60_000,
  investigationLeaseMs: 30 * 60_000,
  patchRetestLeaseMs: 15 * 60_000,
  assignmentReaperGraceMs: 5_000,
  /** R3-17: Bounded publicness replay request budgets (strictly read-only GET/HEAD; respects prod_readonly). */
  maxPublicnessReplaysPerRun: 64,
  maxPublicnessReplaysPerRoute: 2,
} as const

/** Hard finite OOM ceilings that neither run-scaling nor env/caller overrides may exceed. */
export const RUN_SAFETY_BUDGET_HARD_CEILINGS = {
  maxCompositeVerifiesPerRun: 10_000,
  maxSealsPerRun: 16_384,
  maxSealsPerEndpoint: 4_096,
  maxVaultEntries: 10_000,
  maxSealAttempts: 100_000,
  maxRedactedSecretsPerRun: 50_000,
  originQuarantineMin52xCount: 32,
  originQuarantineMin401Count: 32,
  originQuarantineMinDistinctPaths: 16,
  originQuarantineWindowMs: 3_600_000,
  searchRepoDeadlineMs: 15_000,
  searchRepoMaxBytes: 32 * 1024 * 1024,
  searchRepoMaxFiles: 16_000,
  oobMaxCallbacksPerToken: 512,
  oobMaxCallbacksPerRun: 16_384,
  oobMaxProtectedCallbacks: 8_192,
  oobMaxCallbacksPerIpWindow: 2_048,
  assignmentLeaseMs: 60 * 60_000,
  investigationLeaseMs: 120 * 60_000,
  patchRetestLeaseMs: 60 * 60_000,
  assignmentReaperGraceMs: 5 * 60_000,
  maxPublicnessReplaysPerRun: 512,
  maxPublicnessReplaysPerRoute: 8,
} as const

export const RUN_SAFETY_BUDGET_ENV_KEYS = {
  maxCompositeVerifiesPerRun: 'KOVO_MAX_COMPOSITE_VERIFIES_PER_RUN',
  maxSealsPerRun: 'KOVO_MAX_SEALS_PER_RUN',
  maxSealsPerEndpoint: 'KOVO_MAX_SEALS_PER_ENDPOINT',
  maxVaultEntries: 'KOVO_MAX_VAULT_ENTRIES',
  maxSealAttempts: 'KOVO_MAX_SEAL_ATTEMPTS',
  maxRedactedSecretsPerRun: 'KOVO_MAX_REDACTED_SECRETS_PER_RUN',
  originQuarantineMin52xCount: 'KOVO_ORIGIN_QUARANTINE_MIN_52X_COUNT',
  originQuarantineMin401Count: 'KOVO_ORIGIN_QUARANTINE_MIN_401_COUNT',
  originQuarantineMinDistinctPaths: 'KOVO_ORIGIN_QUARANTINE_MIN_DISTINCT_PATHS',
  originQuarantineWindowMs: 'KOVO_ORIGIN_QUARANTINE_WINDOW_MS',
  searchRepoDeadlineMs: 'KOVO_SEARCH_REPO_DEADLINE_MS',
  searchRepoMaxBytes: 'KOVO_SEARCH_REPO_MAX_BYTES',
  searchRepoMaxFiles: 'KOVO_SEARCH_REPO_MAX_FILES',
  oobMaxCallbacksPerToken: 'KOVO_OOB_MAX_CALLBACKS_PER_TOKEN',
  oobMaxCallbacksPerRun: 'KOVO_OOB_MAX_CALLBACKS_PER_RUN',
  oobMaxProtectedCallbacks: 'KOVO_OOB_MAX_PROTECTED_CALLBACKS',
  oobMaxCallbacksPerIpWindow: 'KOVO_OOB_MAX_CALLBACKS_PER_IP_WINDOW',
  assignmentLeaseMs: 'KOVO_ASSIGNMENT_LEASE_MS',
  investigationLeaseMs: 'KOVO_INVESTIGATION_LEASE_MS',
  patchRetestLeaseMs: 'KOVO_PATCH_RETEST_LEASE_MS',
  assignmentReaperGraceMs: 'KOVO_ASSIGNMENT_REAPER_GRACE_MS',
  maxPublicnessReplaysPerRun: 'KOVO_MAX_PUBLICNESS_REPLAYS_PER_RUN',
  maxPublicnessReplaysPerRoute: 'KOVO_MAX_PUBLICNESS_REPLAYS_PER_ROUTE',
} as const

export interface RunSafetyBudgets {
  readonly maxCompositeVerifiesPerRun: number
  readonly maxSealsPerRun: number
  readonly maxSealsPerEndpoint: number
  readonly maxVaultEntries: number
  readonly maxSealAttempts: number
  readonly maxRedactedSecretsPerRun: number
  readonly originQuarantineMin52xCount: number
  readonly originQuarantineMin401Count: number
  readonly originQuarantineMinDistinctPaths: number
  readonly originQuarantineWindowMs: number
  readonly searchRepoDeadlineMs: number
  readonly searchRepoMaxBytes: number
  readonly searchRepoMaxFiles: number
  readonly oobMaxCallbacksPerToken: number
  readonly oobMaxCallbacksPerRun: number
  readonly oobMaxProtectedCallbacks: number
  readonly oobMaxCallbacksPerIpWindow: number
  readonly assignmentLeaseMs: number
  readonly investigationLeaseMs: number
  readonly patchRetestLeaseMs: number
  readonly assignmentReaperGraceMs: number
  readonly maxPublicnessReplaysPerRun: number
  readonly maxPublicnessReplaysPerRoute: number
}

export interface RunSafetyBudgetOverrides {
  maxCompositeVerifiesPerRun?: number
  maxSealsPerRun?: number
  maxSealsPerEndpoint?: number
  maxVaultEntries?: number
  maxSealAttempts?: number
  maxRedactedSecretsPerRun?: number
  originQuarantineMin52xCount?: number
  originQuarantineMin401Count?: number
  originQuarantineMinDistinctPaths?: number
  originQuarantineWindowMs?: number
  searchRepoDeadlineMs?: number
  searchRepoMaxBytes?: number
  searchRepoMaxFiles?: number
  oobMaxCallbacksPerToken?: number
  oobMaxCallbacksPerRun?: number
  oobMaxProtectedCallbacks?: number
  oobMaxCallbacksPerIpWindow?: number
  assignmentLeaseMs?: number
  investigationLeaseMs?: number
  patchRetestLeaseMs?: number
  assignmentReaperGraceMs?: number
  maxPublicnessReplaysPerRun?: number
  maxPublicnessReplaysPerRoute?: number
}

export interface RunSafetyBudgetOptions {
  /** Planned/configured assignment count for the run; scales above defaults for large runs while bounded by hard OOM ceilings. */
  maxAssignments?: number
  /** Whether dual-replay verification is active (default true; accounts for 2x fresh replay attempts per assignment). */
  dualReplay?: boolean
  /** Environment map to read `KOVO_MAX_*` overrides from (defaults to `process.env`). */
  env?: Readonly<Record<string, string | undefined>>
  /** Explicit caller overrides (take precedence over env vars, still strictly clamped to `[1, hardCeiling]`). */
  overrides?: RunSafetyBudgetOverrides
}

function resolvePublicnessReplayBudgets(
  overrides: RunSafetyBudgetOverrides,
  env: Readonly<Record<string, string | undefined>>,
  scaledAssignments?: number,
): Pick<RunSafetyBudgets, 'maxPublicnessReplaysPerRun' | 'maxPublicnessReplaysPerRoute'> {
  const baseRunCap =
    scaledAssignments !== undefined
      ? Math.max(RUN_SAFETY_BUDGET_DEFAULTS.maxPublicnessReplaysPerRun, scaledAssignments * 2)
      : RUN_SAFETY_BUDGET_DEFAULTS.maxPublicnessReplaysPerRun
  return {
    maxPublicnessReplaysPerRun: resolveBoundedBudgetCap(
      overrides.maxPublicnessReplaysPerRun,
      RUN_SAFETY_BUDGET_ENV_KEYS.maxPublicnessReplaysPerRun,
      baseRunCap,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.maxPublicnessReplaysPerRun,
      env,
    ),
    maxPublicnessReplaysPerRoute: resolveBoundedBudgetCap(
      overrides.maxPublicnessReplaysPerRoute,
      RUN_SAFETY_BUDGET_ENV_KEYS.maxPublicnessReplaysPerRoute,
      RUN_SAFETY_BUDGET_DEFAULTS.maxPublicnessReplaysPerRoute,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.maxPublicnessReplaysPerRoute,
      env,
    ),
  }
}

function resolveAssignmentLeaseBudgets(
  overrides: RunSafetyBudgetOverrides,
  env: Readonly<Record<string, string | undefined>>,
): Pick<
  RunSafetyBudgets,
  'assignmentLeaseMs' | 'investigationLeaseMs' | 'patchRetestLeaseMs' | 'assignmentReaperGraceMs'
> {
  return {
    assignmentLeaseMs: resolveBoundedBudgetCap(
      overrides.assignmentLeaseMs,
      RUN_SAFETY_BUDGET_ENV_KEYS.assignmentLeaseMs,
      RUN_SAFETY_BUDGET_DEFAULTS.assignmentLeaseMs,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.assignmentLeaseMs,
      env,
    ),
    investigationLeaseMs: resolveBoundedBudgetCap(
      overrides.investigationLeaseMs,
      RUN_SAFETY_BUDGET_ENV_KEYS.investigationLeaseMs,
      RUN_SAFETY_BUDGET_DEFAULTS.investigationLeaseMs,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.investigationLeaseMs,
      env,
    ),
    patchRetestLeaseMs: resolveBoundedBudgetCap(
      overrides.patchRetestLeaseMs,
      RUN_SAFETY_BUDGET_ENV_KEYS.patchRetestLeaseMs,
      RUN_SAFETY_BUDGET_DEFAULTS.patchRetestLeaseMs,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.patchRetestLeaseMs,
      env,
    ),
    assignmentReaperGraceMs: resolveBoundedBudgetCap(
      overrides.assignmentReaperGraceMs,
      RUN_SAFETY_BUDGET_ENV_KEYS.assignmentReaperGraceMs,
      RUN_SAFETY_BUDGET_DEFAULTS.assignmentReaperGraceMs,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.assignmentReaperGraceMs,
      env,
    ),
  }
}

/**
 * Compute unified run-scaled DoS safety budgets bounded by strict finite OOM ceilings.
 *
 * Baseline defaults (`1024` composite verifies / `4096` seals / `256` per-endpoint seals /
 * `4096` vault entries / `8192` seal attempts) easily accommodate 50+ dual-replay 4-hop
 * chains without starvation and scale smoothly if a larger `maxAssignments` budget is passed,
 * while clamping unconditionally at `RUN_SAFETY_BUDGET_HARD_CEILINGS`.
 */
export function resolveRunSafetyBudgets(options: RunSafetyBudgetOptions = {}): RunSafetyBudgets {
  const env = options.env ?? defaultRuntimeEnv().env
  const overrides = options.overrides ?? {}
  const replayFactor = options.dualReplay === false ? 1 : 2
  const scaledAssignments =
    options.maxAssignments !== undefined &&
    Number.isFinite(options.maxAssignments) &&
    options.maxAssignments > 0
      ? Math.max(1, Math.floor(options.maxAssignments))
      : undefined

  const baseComposite =
    scaledAssignments !== undefined
      ? Math.max(
          RUN_SAFETY_BUDGET_DEFAULTS.maxCompositeVerifiesPerRun,
          scaledAssignments * replayFactor * 4,
        )
      : RUN_SAFETY_BUDGET_DEFAULTS.maxCompositeVerifiesPerRun
  const baseSealsPerRun =
    scaledAssignments !== undefined
      ? Math.max(RUN_SAFETY_BUDGET_DEFAULTS.maxSealsPerRun, scaledAssignments * replayFactor * 16)
      : RUN_SAFETY_BUDGET_DEFAULTS.maxSealsPerRun
  const baseSealsPerEndpoint =
    scaledAssignments !== undefined
      ? Math.max(
          RUN_SAFETY_BUDGET_DEFAULTS.maxSealsPerEndpoint,
          scaledAssignments * replayFactor * 2,
        )
      : RUN_SAFETY_BUDGET_DEFAULTS.maxSealsPerEndpoint
  const baseVaultEntries = Math.max(RUN_SAFETY_BUDGET_DEFAULTS.maxVaultEntries, baseSealsPerRun)
  const baseSealAttempts = Math.max(RUN_SAFETY_BUDGET_DEFAULTS.maxSealAttempts, baseSealsPerRun * 2)
  const baseRedactedSecrets =
    scaledAssignments !== undefined
      ? Math.max(
          RUN_SAFETY_BUDGET_DEFAULTS.maxRedactedSecretsPerRun,
          scaledAssignments * replayFactor * 32,
        )
      : RUN_SAFETY_BUDGET_DEFAULTS.maxRedactedSecretsPerRun
  const baseOobCallbacksPerRun =
    scaledAssignments !== undefined
      ? Math.max(
          RUN_SAFETY_BUDGET_DEFAULTS.oobMaxCallbacksPerRun,
          scaledAssignments * replayFactor * 8,
        )
      : RUN_SAFETY_BUDGET_DEFAULTS.oobMaxCallbacksPerRun
  const baseOobProtectedCallbacks =
    scaledAssignments !== undefined
      ? Math.max(
          RUN_SAFETY_BUDGET_DEFAULTS.oobMaxProtectedCallbacks,
          scaledAssignments * replayFactor * 4,
        )
      : RUN_SAFETY_BUDGET_DEFAULTS.oobMaxProtectedCallbacks

  return {
    maxCompositeVerifiesPerRun: resolveBoundedBudgetCap(
      overrides.maxCompositeVerifiesPerRun,
      RUN_SAFETY_BUDGET_ENV_KEYS.maxCompositeVerifiesPerRun,
      baseComposite,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.maxCompositeVerifiesPerRun,
      env,
    ),
    maxSealsPerRun: resolveBoundedBudgetCap(
      overrides.maxSealsPerRun,
      RUN_SAFETY_BUDGET_ENV_KEYS.maxSealsPerRun,
      baseSealsPerRun,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.maxSealsPerRun,
      env,
    ),
    maxSealsPerEndpoint: resolveBoundedBudgetCap(
      overrides.maxSealsPerEndpoint,
      RUN_SAFETY_BUDGET_ENV_KEYS.maxSealsPerEndpoint,
      baseSealsPerEndpoint,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.maxSealsPerEndpoint,
      env,
    ),
    maxVaultEntries: resolveBoundedBudgetCap(
      overrides.maxVaultEntries,
      RUN_SAFETY_BUDGET_ENV_KEYS.maxVaultEntries,
      baseVaultEntries,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.maxVaultEntries,
      env,
    ),
    maxSealAttempts: resolveBoundedBudgetCap(
      overrides.maxSealAttempts,
      RUN_SAFETY_BUDGET_ENV_KEYS.maxSealAttempts,
      baseSealAttempts,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.maxSealAttempts,
      env,
    ),
    maxRedactedSecretsPerRun: resolveBoundedBudgetCap(
      overrides.maxRedactedSecretsPerRun,
      RUN_SAFETY_BUDGET_ENV_KEYS.maxRedactedSecretsPerRun,
      baseRedactedSecrets,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.maxRedactedSecretsPerRun,
      env,
    ),
    originQuarantineMin52xCount: resolveBoundedBudgetCap(
      overrides.originQuarantineMin52xCount,
      RUN_SAFETY_BUDGET_ENV_KEYS.originQuarantineMin52xCount,
      RUN_SAFETY_BUDGET_DEFAULTS.originQuarantineMin52xCount,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.originQuarantineMin52xCount,
      env,
    ),
    originQuarantineMin401Count: resolveBoundedBudgetCap(
      overrides.originQuarantineMin401Count,
      RUN_SAFETY_BUDGET_ENV_KEYS.originQuarantineMin401Count,
      RUN_SAFETY_BUDGET_DEFAULTS.originQuarantineMin401Count,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.originQuarantineMin401Count,
      env,
    ),
    originQuarantineMinDistinctPaths: resolveBoundedBudgetCap(
      overrides.originQuarantineMinDistinctPaths,
      RUN_SAFETY_BUDGET_ENV_KEYS.originQuarantineMinDistinctPaths,
      RUN_SAFETY_BUDGET_DEFAULTS.originQuarantineMinDistinctPaths,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.originQuarantineMinDistinctPaths,
      env,
    ),
    originQuarantineWindowMs: resolveBoundedBudgetCap(
      overrides.originQuarantineWindowMs,
      RUN_SAFETY_BUDGET_ENV_KEYS.originQuarantineWindowMs,
      RUN_SAFETY_BUDGET_DEFAULTS.originQuarantineWindowMs,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.originQuarantineWindowMs,
      env,
    ),
    searchRepoDeadlineMs: resolveBoundedBudgetCap(
      overrides.searchRepoDeadlineMs,
      RUN_SAFETY_BUDGET_ENV_KEYS.searchRepoDeadlineMs,
      RUN_SAFETY_BUDGET_DEFAULTS.searchRepoDeadlineMs,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.searchRepoDeadlineMs,
      env,
    ),
    searchRepoMaxBytes: resolveBoundedBudgetCap(
      overrides.searchRepoMaxBytes,
      RUN_SAFETY_BUDGET_ENV_KEYS.searchRepoMaxBytes,
      RUN_SAFETY_BUDGET_DEFAULTS.searchRepoMaxBytes,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.searchRepoMaxBytes,
      env,
    ),
    searchRepoMaxFiles: resolveBoundedBudgetCap(
      overrides.searchRepoMaxFiles,
      RUN_SAFETY_BUDGET_ENV_KEYS.searchRepoMaxFiles,
      RUN_SAFETY_BUDGET_DEFAULTS.searchRepoMaxFiles,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.searchRepoMaxFiles,
      env,
    ),
    oobMaxCallbacksPerToken: resolveBoundedBudgetCap(
      overrides.oobMaxCallbacksPerToken,
      RUN_SAFETY_BUDGET_ENV_KEYS.oobMaxCallbacksPerToken,
      RUN_SAFETY_BUDGET_DEFAULTS.oobMaxCallbacksPerToken,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.oobMaxCallbacksPerToken,
      env,
    ),
    oobMaxCallbacksPerRun: resolveBoundedBudgetCap(
      overrides.oobMaxCallbacksPerRun,
      RUN_SAFETY_BUDGET_ENV_KEYS.oobMaxCallbacksPerRun,
      baseOobCallbacksPerRun,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.oobMaxCallbacksPerRun,
      env,
    ),
    oobMaxProtectedCallbacks: resolveBoundedBudgetCap(
      overrides.oobMaxProtectedCallbacks,
      RUN_SAFETY_BUDGET_ENV_KEYS.oobMaxProtectedCallbacks,
      baseOobProtectedCallbacks,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.oobMaxProtectedCallbacks,
      env,
    ),
    oobMaxCallbacksPerIpWindow: resolveBoundedBudgetCap(
      overrides.oobMaxCallbacksPerIpWindow,
      RUN_SAFETY_BUDGET_ENV_KEYS.oobMaxCallbacksPerIpWindow,
      RUN_SAFETY_BUDGET_DEFAULTS.oobMaxCallbacksPerIpWindow,
      RUN_SAFETY_BUDGET_HARD_CEILINGS.oobMaxCallbacksPerIpWindow,
      env,
    ),
    ...resolveAssignmentLeaseBudgets(overrides, env),
    ...resolvePublicnessReplayBudgets(overrides, env, scaledAssignments),
  }
}

export type AssignmentLeaseKind =
  | 'default'
  | 'code_audit'
  | 'investigation'
  | 'verification'
  | 'retest'
  | 'patch_retest'
  | 'resume_parked'

export type AssignmentLeaseBudgetInput = {
  requestedMs?: number
  env?: Readonly<Record<string, string | undefined>>
}

export interface ResolvedAssignmentLeaseBudget {
  readonly kind: AssignmentLeaseKind
  readonly leaseMs: number
  readonly hardMaxMs: number
  readonly clamped: boolean
  readonly requestedMs?: number
}

/**
 * Resolve a bounded assignment claim lease duration from `RunSafetyBudgets` (`R3-07`),
 * returning clamping telemetry whenever a caller or env override exceeds `[1, hardMaxMs]`.
 */
export function resolveAssignmentLeaseBudget(
  kind: AssignmentLeaseKind = 'default',
  options: AssignmentLeaseBudgetInput = {},
): ResolvedAssignmentLeaseBudget {
  const env = options.env ?? defaultRuntimeEnv().env
  const key: 'investigationLeaseMs' | 'patchRetestLeaseMs' | 'assignmentLeaseMs' =
    kind === 'investigation'
      ? 'investigationLeaseMs'
      : kind === 'patch_retest'
        ? 'patchRetestLeaseMs'
        : 'assignmentLeaseMs'
  const fallback = RUN_SAFETY_BUDGET_DEFAULTS[key]
  const hardMaxMs = RUN_SAFETY_BUDGET_HARD_CEILINGS[key]
  const envKey = RUN_SAFETY_BUDGET_ENV_KEYS[key]
  const rawRequested =
    options.requestedMs !== undefined && Number.isFinite(options.requestedMs)
      ? Math.floor(options.requestedMs)
      : parseBoundedBudgetEnv(envKey, env)
  const leaseMs = resolveBoundedBudgetCap(options.requestedMs, envKey, fallback, hardMaxMs, env)
  const clamped = rawRequested !== undefined && rawRequested !== leaseMs
  return {
    kind,
    leaseMs,
    hardMaxMs,
    clamped,
    ...(rawRequested !== undefined ? { requestedMs: rawRequested } : {}),
  }
}
