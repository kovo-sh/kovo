/**
 * Unified Run-Scale Safety Budgets (Systemic Stream B).
 *
 * Centralizes every finite DoS / OOM ceiling for multi-hop capability custody and
 * composite proof verification in a single typed policy module so runtime components
 * (`derived-custody.ts`, `verify-rpc.ts`, and callers) never drift onto hardcoded
 * micro-caps while still enforcing strict finite memory/CPU bounds.
 *
 * This facade is the single import surface for every budget. Each `src/server/core/budgets/run-safety-budgets-*.ts`
 * sub-module owns its tables (defaults, hard ceilings, env keys) together with the resolvers that read them and is
 * re-exported here, so call sites import from one place and no resolver takes its tables as a parameter.
 */
import { RunAsyncPollBudgetLedgerBase } from './core/budgets/run-safety-budgets-async-poll.ts'
import type { AsyncPollBudgetLedgerOptions, AsyncPollLedgerTables } from './core/budgets/run-safety-budgets-async-poll.ts'
import {
  DEFAULT_MAX_TUNNEL_LIFETIME_MS,
  parseBoundedBudgetEnv,
  resolveBoundedBudgetCap,
} from './core/budgets/run-safety-budgets-bounds.ts'
import { runBoundedParallel, runKeyedExclusive, settledValuesOrThrow } from './core/budgets/run-safety-budgets-parallel.ts'
import { RUN_SAFETY_BUDGET_DEFAULTS, RUN_SAFETY_BUDGET_HARD_CEILINGS } from './core/budgets/run-safety-budgets-run-scale.ts'

export { DEFAULT_MAX_TUNNEL_LIFETIME_MS, parseBoundedBudgetEnv, resolveBoundedBudgetCap }
export { runBoundedParallel, runKeyedExclusive, settledValuesOrThrow }
export type { AsyncPollBudgetLedgerOptions, AsyncPollBudgetUsage } from './core/budgets/run-safety-budgets-async-poll.ts'
export type { BoundedSettled } from './core/budgets/run-safety-budgets-parallel.ts'
export {
  RUN_SAFETY_BUDGET_DEFAULTS, RUN_SAFETY_BUDGET_ENV_KEYS, RUN_SAFETY_BUDGET_HARD_CEILINGS, resolveAssignmentLeaseBudget,
  resolveRunSafetyBudgets,
} from './core/budgets/run-safety-budgets-run-scale.ts'
export type {
  AssignmentLeaseKind,
  ResolvedAssignmentLeaseBudget,
  RunSafetyBudgetOptions,
  RunSafetyBudgetOverrides,
  RunSafetyBudgets,
} from './core/budgets/run-safety-budgets-run-scale.ts'
export {
  DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS, DATA_ACCESS_OBLIGATION_SCAN_ENV_KEYS, DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS,
  POLICY_MODEL_SCAN_DEFAULTS, POLICY_MODEL_SCAN_ENV_KEYS, POLICY_MODEL_SCAN_HARD_CEILINGS,
  resolveCodeAuditorSinkScanBudgets, resolveDataAccessObligationScanBudgets, resolvePolicyModelScanBudget,
} from './core/budgets/run-safety-budgets-whitebox.ts'
export type {
  DataAccessObligationScanBudgets,
  PolicyModelScanBudget,
  PolicyModelScanOverrides,
} from './core/budgets/run-safety-budgets-whitebox.ts'
export {
  PREPASS_REQUEST_CEILING_STOP_REASON, PREPASS_REQUEST_SHARE_DEFAULTS,
  RUN_WALL_CLOCK_BUDGET_DEFAULTS, RUN_WALL_CLOCK_BUDGET_ENV_KEYS, RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS,
  RUN_WORKER_CONCURRENCY_DEFAULTS, RUN_WORKER_CONCURRENCY_ENV_KEYS, RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
  V9_GLOBAL_TURN_BUDGET_DEFAULTS, V9_GLOBAL_TURN_BUDGET_HARD_CEILINGS,
  resolvePrepassRequestCeiling, resolveRunWallClockBudget, resolveRunWorkerConcurrency, resolveSwarmTurnWindow,
  resolveV9GlobalTurnBudget, withPrepassRequestCeiling,
} from './core/budgets/run-safety-budgets-workload.ts'
export type {
  PrepassRequestStopInput,
  ResolvedPrepassRequestCeiling,
  ResolvedRunWallClockBudget,
  ResolvedRunWorkerConcurrency,
  ResolvedSwarmTurnWindow,
  ResolvedV9GlobalTurnBudget,
  RunWallClockBudgetInput,
  RunWallClockBudgetSource,
  RunWorkerConcurrencySource,
} from './core/budgets/run-safety-budgets-workload.ts'

export const DEFAULT_MAX_COMPOSITE_VERIFIES_PER_RUN = RUN_SAFETY_BUDGET_DEFAULTS.maxCompositeVerifiesPerRun
export const DEFAULT_MAX_SEALS_PER_RUN = RUN_SAFETY_BUDGET_DEFAULTS.maxSealsPerRun
export const DEFAULT_MAX_SEALS_PER_ENDPOINT = RUN_SAFETY_BUDGET_DEFAULTS.maxSealsPerEndpoint
export const DEFAULT_MAX_VAULT_ENTRIES = RUN_SAFETY_BUDGET_DEFAULTS.maxVaultEntries
export const DEFAULT_MAX_SEAL_ATTEMPTS = RUN_SAFETY_BUDGET_DEFAULTS.maxSealAttempts

export const HARD_MAX_COMPOSITE_VERIFIES_PER_RUN = RUN_SAFETY_BUDGET_HARD_CEILINGS.maxCompositeVerifiesPerRun
export const HARD_MAX_SEALS_PER_RUN = RUN_SAFETY_BUDGET_HARD_CEILINGS.maxSealsPerRun
export const HARD_MAX_SEALS_PER_ENDPOINT = RUN_SAFETY_BUDGET_HARD_CEILINGS.maxSealsPerEndpoint
export const HARD_MAX_VAULT_ENTRIES = RUN_SAFETY_BUDGET_HARD_CEILINGS.maxVaultEntries
export const HARD_MAX_SEAL_ATTEMPTS = RUN_SAFETY_BUDGET_HARD_CEILINGS.maxSealAttempts

// C19 W0: post-settlement review-lead escrow. `maxLeads = explicit > env > max(floor, workload * perWorkload)` clamped
// to the hard ceiling; `maxObserved` bounds the rejected candidates held in memory before `flush`.
export const REVIEW_LEAD_RUN_BUDGET_DEFAULTS = { maxLeads: 16, perWorkload: 2, maxObserved: 512 } as const
export const REVIEW_LEAD_RUN_BUDGET_HARD_CEILINGS = { maxLeads: 128, maxObserved: 4_096 } as const
export const REVIEW_LEAD_RUN_BUDGET_ENV_KEYS = { maxLeads: 'KOVO_REVIEW_LEAD_MAX_LEADS' } as const
export interface ReviewLeadRunBudget { readonly maxLeads: number; readonly maxObserved: number }
export function resolveReviewLeadRunBudget(input: { readonly explicit?: number; readonly runWorkload?: number } = {},
  env?: Readonly<Record<string, string | undefined>>): ReviewLeadRunBudget {
  const d = REVIEW_LEAD_RUN_BUDGET_DEFAULTS, h = REVIEW_LEAD_RUN_BUDGET_HARD_CEILINGS
  const workload = Number.isFinite(input.runWorkload) ? Math.max(0, Math.floor(input.runWorkload!)) : 0
  const scaled = Math.min(h.maxLeads, Math.max(d.maxLeads, workload * d.perWorkload))
  const maxLeads = resolveBoundedBudgetCap(input.explicit, REVIEW_LEAD_RUN_BUDGET_ENV_KEYS.maxLeads, scaled, h.maxLeads, env)
  return { maxLeads, maxObserved: Math.min(h.maxObserved, Math.max(d.maxObserved, maxLeads * 32)) }
}

// ---- R2-08: Fail-closed per-run async-poll safety budget policy & ledger ----

export const DEFAULT_MAX_ASYNC_POLL_CALLS_PER_RUN = 128
export const HARD_MAX_ASYNC_POLL_CALLS_PER_RUN = 2_048
export const DEFAULT_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN = 512
export const HARD_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN = 8_192

const DEFAULT_MAX_TRACKED_ASYNC_POLL_RUNS = 2_048
const HARD_MAX_TRACKED_ASYNC_POLL_RUNS = 16_384
const ASYNC_POLL_CALLS_ENV_KEY = 'KOVO_MAX_ASYNC_POLL_CALLS_PER_RUN'
const ASYNC_POLL_ATTEMPTS_ENV_KEY = 'KOVO_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN'
const ASYNC_POLL_TRACKED_RUNS_ENV_KEY = 'KOVO_MAX_TRACKED_ASYNC_POLL_RUNS'

/**
 * Fail-closed per-run async-poll safety budget ledger bound to the ceilings above (logic and invariants:
 * `RunAsyncPollBudgetLedgerBase` in `core/budgets/run-safety-budgets-async-poll.ts`).
 */
export class RunAsyncPollBudgetLedger extends RunAsyncPollBudgetLedgerBase {
  constructor(options: AsyncPollBudgetLedgerOptions = {}) {
    super(ASYNC_POLL_LEDGER_TABLES, options)
  }
}

// ---- R2-16: Single host-owned TargetLoadPolicy & unified HTTP status taxonomy ----
export {
  classifyTargetClass,
  classifyTargetLoadStatus,
  isLoopbackOrigin,
  normalizeIpBucketKey,
  ORIGIN_DOWN_HTTP_STATUSES,
  PROBE_INDUCED_EXEMPT_HTTP_STATUSES,
  resolveBrokerPerOriginConcurrencyCap,
  resolveBrokerPerOriginRpsCap,
  resolveExternalApexBucketKey,
  resolveExternalApexRpsCap,
  resolveExternalIpConcurrencyCap,
  resolveExternalIpRpsCap,
  resolveTargetLoadPolicy,
  TARGET_LOAD_POLICY_DEFAULTS,
  TARGET_LOAD_POLICY_ENV_KEYS,
  TARGET_LOAD_POLICY_HARD_CEILINGS,
  THROTTLED_HTTP_STATUSES,
} from './target-load-policy.ts'
export type {
  AggregateBucketKind,
  EffectiveOriginLoadPolicy,
  EffectiveTargetLoadPolicy,
  ResolveTargetClassOptions,
  ResolveTargetLoadPolicyOptions,
  TargetClass,
  TargetLoadStatusClass,
} from './target-load-policy.ts'

// ---- SPEEDUP-DYAD(d): parallel run startup + workload-scaled worker concurrency ----
const DEFAULT_AUTH_CONCURRENCY = 4
const DEFAULT_REPO_SYNC_CONCURRENCY = 5

/** Bounded fan-out for run-startup I/O (persona logins, linked-repo syncs). */
export const STARTUP_CONCURRENCY_DEFAULTS = {
  authConcurrency: DEFAULT_AUTH_CONCURRENCY,
  repoSyncConcurrency: DEFAULT_REPO_SYNC_CONCURRENCY,
} as const
export const STARTUP_CONCURRENCY_HARD_CEILINGS = {
  authConcurrency: 8,
  repoSyncConcurrency: 10,
} as const
export const STARTUP_CONCURRENCY_ENV_KEYS = {
  authConcurrency: 'KOVO_AUTH_CONCURRENCY',
  repoSyncConcurrency: 'KOVO_REPO_SYNC_CONCURRENCY',
} as const
export type StartupConcurrencyKind = keyof typeof STARTUP_CONCURRENCY_DEFAULTS

/** Resolve a startup fan-out width: explicit > positive integer env > default, clamped to `[1, hardCeiling]`. */
export function resolveStartupConcurrency(
  kind: StartupConcurrencyKind,
  input: { explicit?: number; env?: Readonly<Record<string, string | undefined>> } = {},
): number {
  return resolveBoundedBudgetCap(
    input.explicit,
    STARTUP_CONCURRENCY_ENV_KEYS[kind],
    STARTUP_CONCURRENCY_DEFAULTS[kind],
    STARTUP_CONCURRENCY_HARD_CEILINGS[kind],
    input.env ?? process.env,
  )
}

export { WITNESS_CAPTURED_READBACK_MAX_CANDIDATES } from './core/budgets/run-safety-budgets-swarm.ts'

// ---- C17: Option 7 investigator turn-output & dossier render ceilings (UTF-16 chars) ----

/**
 * Finite OOM bounds on one model turn's assistant output carried by `attachAssistantOutput` (durable transcript +
 * grouped-turn replay). Never silent: over-ceiling prose/thinking keeps an explicit `[host] truncated N chars` marker and
 * bumps the `swarm.turn.assistant_output_truncated` live-trace counter (`extractActionsFromContent`).
 */
export const ASSISTANT_TURN_TEXT_MAX_CHARS = 32_000
export const ASSISTANT_TURN_THINKING_MAX_CHARS = 32_000
/** Provider repair hint kept on a malformed streamed tool call (`argumentsError` → `TOOL_ARGS_MALFORMED`); marker-clipped. */
export const TOOL_ARGUMENTS_ERROR_MAX_CHARS = 400
/**
 * Error reason kept on a durable `TURN_FAILED` / `TURN_UNWOUND` transcript row (driver throw, run stop / budget / abort
 * unwind). Never silent: an over-ceiling reason carries structured `truncated: true`, `detailChars` (original length) and
 * `detailBudget: 'TURN_ERROR_REASON_MAX_CHARS'` beside the clipped `detail`.
 */
export const TURN_ERROR_REASON_MAX_CHARS = 200
/**
 * Tier-3 Safety Judge prompt preview ceilings (`boundary/transport/approval-judge.ts`). The full body/path is redacted
 * BEFORE these slices, and an over-ceiling body is never silent: the prompt carries `bodyPreviewTruncated` + `bodyChars`.
 */
export const APPROVAL_JUDGE_PATH_PREVIEW_MAX_CHARS = 500
export const APPROVAL_JUDGE_BODY_PREVIEW_MAX_CHARS = 1200
/** Per-request header entries / per-value chars forwarded to the Judge (headers past the ceiling are counted, not dropped silently). */
export const APPROVAL_JUDGE_HEADER_MAX_ENTRIES = 32
export const APPROVAL_JUDGE_HEADER_VALUE_MAX_CHARS = 200
/**
 * Durable approval-lease body scan ceilings, defined in the pure `core/scope/lease-body-walk.ts` leaf (arch-p1 closure
 * pin). A body past any ceiling is classified `unscannable` and fails closed, so the bound can never become a bypass.
 */
export {
  LEASE_BODY_SCAN_MAX_CHARS,
  LEASE_BODY_SCAN_MAX_DEPTH,
  LEASE_BODY_SCAN_MAX_STEPS,
} from './core/scope/lease-body-walk.ts'

/**
 * Provider-stall deadline credit ceiling: total wall clock (ms) one run may win back for provider attempts discarded on
 * a `stall` / `429` / `5xx` failover (zero accepted turn output), so a dead pool can never extend a run forever.
 * `resolveProviderStallCreditCeilingMs` also clamps it to the run's own `maxDurationMs`; reaching it fails closed (no
 * further credit) and the driver's `v9.option7.provider_stall_credit` event carries `ceilingReached: true`.
 */
export const MAX_PROVIDER_STALL_CREDIT_MS = 300_000

/** The run's provider-stall credit ceiling: `min(maxDurationMs, MAX_PROVIDER_STALL_CREDIT_MS)` (unknown duration: the constant). */
export function resolveProviderStallCreditCeilingMs(maxDurationMs: number | undefined): number {
  const runMs = typeof maxDurationMs === 'number' && Number.isFinite(maxDurationMs) && maxDurationMs > 0 ? maxDurationMs : Infinity
  return Math.floor(Math.min(runMs, MAX_PROVIDER_STALL_CREDIT_MS))
}

// ---- C18 per-turn LLM provider timeout budget: lives with the other LLM runtime budgets (re-exported) ----
export { LLM_TURN_TIMEOUT_BOUNDS, resolveLlmTurnTimeoutBudgets } from './core/budgets/run-safety-budgets-llm.ts'
export type { LlmTurnTimeoutBudgets } from './core/budgets/run-safety-budgets-llm.ts'

// ---- Council 12 Wave 1A: finite branch turns & proof-compiler ceilings ----

/** C11 Proof Compiler: request/response exchanges one compiled proof plan (and one receipt) may carry. */
export const MAX_PLAN_EXCHANGES = 64
/**
 * C20 non-AuthZ verify: JSON nesting depth walked when projecting request/readback scalar leaves into kernel custody.
 * A body nested deeper fails closed (`payload_leaf_depth_exceeded`) instead of silently dropping the deeper fields.
 */
export const VERIFY_PAYLOAD_MAX_LEAF_DEPTH = 16
/** Witness replay: JSON/Flight leaves walked per recorded response; past it the planner fails closed + emits telemetry. */
export const WITNESS_RESPONSE_MAX_JSON_LEAVES = 4096
/** Witness replay Flight walk: React element scaffolding nodes visited per response (fails closed, structured cause). */
export const WITNESS_FLIGHT_MAX_STRUCTURAL_NODES = 131_072
/**
 * Secondary-FK body walk (`maxDepth` depth / `maxArrayElements` array elements) + child-listing FK-ref walk
 * (`maxListingDepth` depth, `maxListingRefs` unique refs); a clipped walk emits `verify.secondary_fk.body_scan_truncated`.
 */
export const SECONDARY_FK_SCAN_BUDGETS = {
  maxDepth: 6, maxArrayElements: 64, maxListingDepth: 8, maxListingRefs: 4096,
} as const
/**
 * Composite patch-retest producer-response slot walk (`maxTokens` slot tokens, `maxDepth` JSON nesting, `maxArrayElements`
 * per array, `maxValueChars` per leaf / header / body). A clipped walk is reported as a structured truncation and a hop
 * whose capability would only read as "not emitted" through the clipped walk fails closed `inconclusive`
 * (`SLOT_WALK_TRUNCATED`), never `fixed`.
 */
export const PATCH_RETEST_SLOT_WALK_BUDGETS = {
  maxTokens: 256, maxDepth: 5, maxArrayElements: 32, maxValueChars: 2_048,
} as const
export { RSC_FLIGHT_PROJECTION_BUDGETS, WITNESS_REPLAY_RECOVERY_BUDGETS } from './core/budgets/run-safety-budgets-witness.ts'
export { OOB_PERSONA_HINT_BUDGETS, RESPONSE_DIFF_MAX_TOKENS } from './core/budgets/run-safety-budgets-nonauthz.ts'
export { PHASE0_ROOT_PROBE_BUDGETS } from './core/budgets/run-safety-budgets-transport.ts'
export { FIELD_AUTHORITY_SCAN_BUDGETS, POLICY_ROLE_KEY_SCAN_BUDGETS } from './core/budgets/run-safety-budgets-policy-grammar.ts'
/**
 * C20 Phase-0 discovery parse ceilings: physical OOM/CPU bounds on one fetched body. A clipped harvest is reported
 * through Phase-0 `noteTruncation` or the static parser's structured warning / `truncated` flag, never silently dropped.
 */
export const DISCOVERY_PARSE_CEILINGS = {
  /** Leading body chars sniffed for a GraphQL error/data envelope on a transport probe (detection window only). */
  graphqlEnvelopeSniffChars: 4_096,
  /** Chars of one `GraphQLModule.forRoot[Async]({ ... })` argument window scanned for `path` (`nest_graphql_mount_scan`). */
  nestGraphqlMountScanChars: 16_384,
  /** Lines of one `const <builder> = <base>.use(...)` tRPC / safe-action builder definition (`policy_builder_definition`). */
  policyBuilderDefinitionLines: 64,
} as const
// C21 physical OOM ceilings: entrypoint->sink call levels (entry + 2 hops), reached functions per entrypoint (bounds
// the per-entry AST walk), declared OpenAPI operations.
export const MAX_SINK_CALL_DEPTH = 5
export const SINK_REACH_FANOUT_MAX = 128
/**
 * Matrix-sweep confirmation grace: sweep slots stop `reserve` ms BEFORE the run deadline so kernel confirmation of the
 * anomalies they already found starts on a live run (the run transport refuses sends past the deadline). The reserve is
 * `min(graceMs, share * lane window)`, so short runs keep most of their window for the sweep; no deadline => no reserve.
 */
export const MATRIX_SWEEP_CONFIRM_GRACE_DEFAULTS = { graceMs: 45_000, share: 0.25 } as const
/** Stop reason the sweep slots record when they yield the reserved confirmation window. */
export const MATRIX_SWEEP_CONFIRM_RESERVE_STOP_REASON = 'confirm_grace_reserved'
export function resolveMatrixSweepConfirmReserveMs(laneWindowMs: number): number {
  const d = MATRIX_SWEEP_CONFIRM_GRACE_DEFAULTS
  return Number.isFinite(laneWindowMs) && laneWindowMs > 0 ? Math.min(d.graceMs, Math.floor(laneWindowMs * d.share)) : 0
}

// ---- C24 Autorize: Plane-1 CapturedWireVault, browser harvest navigation & tenant-header swap ceilings ----

/**
 * Physical OOM guard for the run's Plane-1 `CapturedWireVault` (16 MiB). Past this ceiling the vault evicts oldest
 * frames FIFO and counts every eviction in `autorize.vault.frames_evicted` (never silent).
 */
export const CAPTURED_WIRE_VAULT_MAX_BYTES = 16 * 1024 * 1024

/**
 * Physical disk / re-read ceiling for the run-shared `/kovo-shared/probe-coverage.jsonl` (4 MiB): every append re-reads
 * the file to deduplicate. Records past it are dropped and counted in `coding_swarm.probe_coverage.dropped_at_ceiling`.
 */
export const PROBE_COVERAGE_PLANE_MAX_BYTES = 4 * 1024 * 1024

// ---- Async-poll ledger table binding (`src/server/core/budgets/run-safety-budgets-async-poll.ts`) ----

const ASYNC_POLL_LEDGER_TABLES: AsyncPollLedgerTables = Object.freeze({
  DEFAULT_MAX_ASYNC_POLL_CALLS_PER_RUN, HARD_MAX_ASYNC_POLL_CALLS_PER_RUN,
  DEFAULT_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN, HARD_MAX_ASYNC_POLL_ATTEMPTS_PER_RUN,
  DEFAULT_MAX_TRACKED_ASYNC_POLL_RUNS, HARD_MAX_TRACKED_ASYNC_POLL_RUNS,
  ASYNC_POLL_CALLS_ENV_KEY, ASYNC_POLL_ATTEMPTS_ENV_KEY, ASYNC_POLL_TRACKED_RUNS_ENV_KEY,
})

// ---- C47-MWPI W0-S1: multi-worker origin isolation physical ceilings (`boundary/transport/origin-quiesce-barrier.ts`) ----
/** Physical deadlock guard: the longest one hop may wait at the origin quiesce barrier before failing closed. */
export const ORIGIN_QUIESCE_WAIT_MAX_MS = 180_000
/** Physical ceiling on one exclusive-prove hold; past it the barrier revokes the lease and marks its epoch uncertain. */
export const ORIGIN_QUIESCE_HOLD_MAX_MS = 120_000
/** Bounded per-worker barrier telemetry map; workers past it fold into one overflow bucket (truncation counted). */
export const WORKER_TELEMETRY_MAX_BUCKETS = 256 // kovo-cap: physical: per-run worker telemetry map OOM bound
/** Per-run active session-jar cap (replaces the broker-jar literal `12`; raising the hard ceiling needs sign-off). */
const ORIGIN_ISOLATION_BUDGET_DEFAULTS = { maxActiveJarsPerRun: 12 } as const
const ORIGIN_ISOLATION_BUDGET_HARD_CEILINGS = { maxActiveJarsPerRun: 12 } as const
const ORIGIN_ISOLATION_BUDGET_ENV_KEYS = { maxActiveJarsPerRun: 'KOVO_MAX_ACTIVE_JARS_PER_RUN' } as const
/** explicit > `KOVO_MAX_ACTIVE_JARS_PER_RUN` > default, clamped to the hard ceiling. */
export function resolveMaxActiveJarsPerRun(explicit?: number, env?: Readonly<Record<string, string | undefined>>): number {
  const key = 'maxActiveJarsPerRun'
  const [fallback, hard] = [ORIGIN_ISOLATION_BUDGET_DEFAULTS[key], ORIGIN_ISOLATION_BUDGET_HARD_CEILINGS[key]]
  return resolveBoundedBudgetCap(explicit, ORIGIN_ISOLATION_BUDGET_ENV_KEYS[key], fallback, hard, env)
}
