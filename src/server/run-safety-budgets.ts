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
import {
  DEFAULT_MAX_TUNNEL_LIFETIME_MS,
  parseBoundedBudgetEnv,
  resolveBoundedBudgetCap,
} from './core/budgets/run-safety-budgets-bounds.ts'
import { runBoundedParallel, runKeyedExclusive, settledValuesOrThrow } from './core/budgets/run-safety-budgets-parallel.ts'
import { RUN_SAFETY_BUDGET_DEFAULTS, RUN_SAFETY_BUDGET_HARD_CEILINGS } from './core/budgets/run-safety-budgets-run-scale.ts'
import { MAX_REDACT_INPUT_BYTES } from './core/redact/redact-heuristic.ts'

export { DEFAULT_MAX_TUNNEL_LIFETIME_MS, parseBoundedBudgetEnv, resolveBoundedBudgetCap }
export { runBoundedParallel, runKeyedExclusive, settledValuesOrThrow }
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
  POLICY_MODEL_SCAN_DEFAULTS, POLICY_MODEL_SCAN_ENV_KEYS, POLICY_MODEL_SCAN_HARD_CEILINGS, POLYGLOT_PARSE_BUDGETS,
  resolveDataAccessObligationScanBudgets, resolvePolicyModelScanBudget,
} from './core/budgets/run-safety-budgets-whitebox.ts'
export type {
  DataAccessObligationScanBudgets,
  PolicyModelScanBudget,
  PolyglotParseBudgetId,
  PolicyModelScanOverrides,
} from './core/budgets/run-safety-budgets-whitebox.ts'
export {
  PREPASS_REQUEST_SHARE_DEFAULTS,
  RUN_WALL_CLOCK_BUDGET_DEFAULTS, RUN_WALL_CLOCK_BUDGET_ENV_KEYS, RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS,
  RUN_WORKER_CONCURRENCY_DEFAULTS, RUN_WORKER_CONCURRENCY_ENV_KEYS, RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
  V9_GLOBAL_TURN_BUDGET_DEFAULTS, V9_GLOBAL_TURN_BUDGET_HARD_CEILINGS,
  resolvePrepassRequestCeiling, resolveRunWallClockBudget, resolveRunWorkerConcurrency, resolveSwarmTurnWindow,
  resolveV9GlobalTurnBudget,
} from './core/budgets/run-safety-budgets-workload.ts'
export type {
  ResolvedPrepassRequestCeiling,
  ResolvedRunWallClockBudget,
  ResolvedRunWorkerConcurrency,
  ResolvedSwarmTurnWindow,
  ResolvedV9GlobalTurnBudget,
  RunWallClockBudgetInput,
  RunWallClockBudgetSource,
  RunWorkerConcurrencySource,
} from './core/budgets/run-safety-budgets-workload.ts'

export const DEFAULT_MAX_VAULT_ENTRIES = RUN_SAFETY_BUDGET_DEFAULTS.maxVaultEntries
export const DEFAULT_MAX_SEAL_ATTEMPTS = RUN_SAFETY_BUDGET_DEFAULTS.maxSealAttempts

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
/**
 * C61 polyglot grammar worker (`discovery/syntax/`): one tree-sitter parse, the CST snapshot it lowers, and the
 * per-phase fault breaker of the synchronous client bridge. A clipped parse / snapshot lowers to `budget_exceeded`
 * with `budgetId: 'POLYGLOT_LOWER_BUDGETS.<key>'`; a CST deeper than `maxSyntaxDepth` keeps its shallow part and the
 * clipped subtrees lower to `Opaque` (counted in the worker reply), so the IR never nests deep enough to overflow the
 * host's v8 deserializer or the recursive IR walks on the 1 MiB main-thread stack.
 */
export const POLYGLOT_LOWER_BUDGETS = Object.freeze({
  // kovo-cap: physical:POLYGLOT_PARSE_CPU_GUARD — one tree-sitter parse, well inside POLYGLOT_PARSE_BUDGETS.callTimeoutMs.
  parseTimeoutMs: 5_000,
  // kovo-cap: physical:POLYGLOT_CST_OOM_GUARD — snapshot nodes of one file inside the 128 MiB worker heap.
  maxCstNodes: 200_000,
  // kovo-cap: physical:POLYGLOT_IR_STACK_GUARD — CST levels lowered; deeper subtrees lower to Opaque.
  maxSyntaxDepth: 256,
  // kovo-cap: physical:POLYGLOT_PHASE_FREEZE_GUARD — consecutive faulted / timed-out calls before the phase fails fast.
  maxConsecutiveFaults: 3,
} as const)
export { PHASE0_ROOT_PROBE_BUDGETS } from './core/budgets/run-safety-budgets-transport.ts'
export { POLICY_ROLE_KEY_SCAN_BUDGETS } from './core/budgets/run-safety-budgets-policy-grammar.ts'
// ---- C58 W0: compose-lab boot wire / memory / disk ceilings (`core/budgets/run-safety-budgets-lab.ts`) ----
export {
  LAB_BOOT_SPEC_MAX_BYTES,
  LAB_CACHE_MAX_BYTES,
  MAX_LAB_CONTAINER_MEMORY_BYTES,
  MAX_LAB_CONTAINER_NANO_CPUS,
  MAX_LAB_CONTAINER_PIDS,
} from './core/budgets/run-safety-budgets-lab.ts'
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

// ---- C24 Autorize: Plane-1 CapturedWireVault, browser harvest navigation & tenant-header swap ceilings ----

/**
 * Physical OOM guard for the run's Plane-1 `CapturedWireVault` (16 MiB). Past this ceiling the vault evicts oldest
 * frames FIFO and counts every eviction in `autorize.vault.frames_evicted` (never silent).
 */
export const CAPTURED_WIRE_VAULT_MAX_BYTES = 16 * 1024 * 1024

/**
 * Broker per-exchange response-body hard ceiling: the physical OOM bound on one retained response body, pinned to the
 * write-time redaction window (`MAX_REDACT_INPUT_BYTES`, 4 MiB). Every broker body is redacted before it is returned, and
 * a body past that window would be cut with a `…[truncated]` marker the wire never flagged; at the same ceiling, a body
 * the wire delivered whole (`bodyTruncated: false`) always survives redaction whole (UTF-8 bytes >= UTF-16 units).
 * Callers default to the broker's 1 MiB window; scoped-browser document / subresource fetches request this full ceiling
 * so modern JS bundles and server-rendered documents reach the page intact. A browser response clipped at it is never
 * fulfilled: the wire tap aborts it and emits `KOVO_BROWSER_RESPONSE_TRUNCATED` (fail closed, never half a bundle).
 */
export const BROKER_RESPONSE_BODY_HARD_MAX_BYTES = MAX_REDACT_INPUT_BYTES

/**
 * Physical disk / re-read ceiling for the run-shared `/kovo-shared/probe-coverage.jsonl` (4 MiB): every append re-reads
 * the file to deduplicate. Records past it are dropped and counted in `coding_swarm.probe_coverage.dropped_at_ceiling`.
 */
export const PROBE_COVERAGE_PLANE_MAX_BYTES = 4 * 1024 * 1024

/**
 * ZIP end-of-central-directory backward-scan window (PKWARE APPNOTE 4.3.16): the 22-byte minimum EOCD record plus the
 * 65,535-byte maximum u16 archive comment. An EOCD signature absent from this tail means the bytes are not a ZIP archive.
 */
export const MAX_ZIP_EOCD_SCAN_BYTES = 22 + 65_535 // kovo-cap: physical: ZIP APPNOTE EOCD record + u16 comment ceiling

// ---- C57 W0: persona canary marker byte ceiling (`src/domain/persona.ts`, isomorphic shared leaf) ----
/**
 * Total UTF-8 bytes of one persona's canary markers (replaces the retired 16-marker count cap). Defined in the shared
 * domain leaf so the persona schemas can enforce it; `enforcePersonaCanaryByteCeiling` reports `truncatedCount` +
 * `totalBytes` for every over-ceiling list instead of silently slicing it.
 */
export {
  enforcePersonaCanaryByteCeiling,
  PERSONA_CANARY_MARKERS_MAX_BYTES, // kovo-cap: physical: worst-case UTF-8 bytes of the retired 16 x shortText envelope
} from '../domain/persona.ts'
export type { PersonaCanaryByteCeilingResult } from '../domain/persona.ts'

// ---- C47-MWPI W0-S1: multi-worker origin isolation physical ceilings (`boundary/transport/origin-quiesce-barrier.ts`) ----
/** Physical deadlock guard: the longest one hop may wait at the origin quiesce barrier before failing closed. */
export const ORIGIN_QUIESCE_WAIT_MAX_MS = 180_000
/** Physical ceiling on one exclusive-prove hold; past it the barrier revokes the lease and marks its epoch uncertain. */
export const ORIGIN_QUIESCE_HOLD_MAX_MS = 120_000
/** Bounded per-worker barrier telemetry map; workers past it fold into one overflow bucket (truncation counted). */
export const WORKER_TELEMETRY_MAX_BUCKETS = 256 // kovo-cap: physical: per-run worker telemetry map OOM bound
// ---- C55 W0-POLL: OOB custody grace + `kovo.settle` host poll (`verify/coding-prove/prove-settle-poll.ts`) ----
/**
 * Host OOB custody grace (ms): the default async-settle window, matching the kernel `oob_custody` fallback grace (15s).
 * Raising it is gated on the C55 oracle-coverage sign-off (H3); the host never widens it past {@link OOB_CUSTODY_GRACE_MAX_MS}.
 */
export const OOB_CUSTODY_GRACE_DEFAULT_MS = 15_000
/** Physical ceiling on one requested settle window (ms); a larger request clamps here, never extends the round clock. */
export const OOB_CUSTODY_GRACE_MAX_MS = 60_000
/**
 * Pause between two settle-poll reads (ms). The read count is derived (`floor(budget / interval) + 1`, budget clamped
 * to the round clock's remaining time and {@link OOB_CUSTODY_GRACE_MAX_MS}); no backoff schedule.
 */
export const PROVE_SETTLE_POLL_INTERVAL_MS = 250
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

// ---- Target-origin restart grace (`boundary/transport/origin-recovery-probe.ts`, `coding-swarm/origin-liveness.ts`) ----
/**
 * One anonymous recovery-probe attempt's timeout and the pause between attempts (lab health checks reuse both), and the
 * physical ceiling on the process-wide lab boot-fact table (`bootFactsMaxEntries`: one row per lab origin a health
 * check measured; past it the oldest row is evicted and that origin falls back to the default restart grace).
 */
export const ORIGIN_RECOVERY_PROBE_BUDGETS = {
  attemptTimeoutMs: 2_500,
  pollIntervalMs: 250,
  bootFactsMaxEntries: 256, // kovo-cap: physical: process-wide lab origin boot-fact table OOM bound
} as const
/**
 * How long a re-opened origin breaker may stay unanswered before the run declares `origin_liveness_lost`: a target
 * container restart (5-15s; heavy unmeasured warm containers 40-55s) re-opens the breaker after its 1s half-open probe
 * but answers again inside this window.
 * A heavy target's measured cold boot (`observedColdBootMs`, the lab health check's wait) scales it by
 * `coldBootMultiplier`, clamped to `[defaultMs, hardMaxMs]`. The run's own end (deadline / abort / finish) cancels the
 * wait earlier.
 */
const ORIGIN_RESTART_GRACE_BUDGET = { defaultMs: 60_000, hardMaxMs: 120_000, coldBootMultiplier: 2.5 } as const
const ORIGIN_RESTART_GRACE_ENV_KEY = 'KOVO_ORIGIN_RESTART_GRACE_MS'
/** Measured restart evidence for one target origin (`null`: never measured). */
export interface OriginRestartEvidence {
  readonly observedColdBootMs: number | null
}
/**
 * `KOVO_ORIGIN_RESTART_GRACE_MS` > `coldBootMultiplier` x measured cold boot (clamped to `[defaultMs, hardMaxMs]`) >
 * default; the result is clamped to `[1, hardMaxMs]`.
 */
export function resolveOriginRestartGraceMs(
  env?: Readonly<Record<string, string | undefined>>,
  evidence: OriginRestartEvidence = { observedColdBootMs: null },
): number {
  const { defaultMs, hardMaxMs, coldBootMultiplier } = ORIGIN_RESTART_GRACE_BUDGET
  const coldBoot = evidence.observedColdBootMs
  const fallback =
    coldBoot !== null && Number.isFinite(coldBoot) && coldBoot > 0
      ? Math.min(hardMaxMs, Math.max(defaultMs, Math.round(coldBoot * coldBootMultiplier)))
      : defaultMs
  return resolveBoundedBudgetCap(undefined, ORIGIN_RESTART_GRACE_ENV_KEY, fallback, hardMaxMs, env)
}

// ---- C57 Rung-3: lab cold-boot HTTP discovery wait + boot-failure log tail (`runtime/lab/lab-runner-boot.ts`) ----
/**
 * Physical wall-clock ceiling (ms) on one lab pre-seed HTTP endpoint discovery: cold-booting stacks run DB migrations
 * for 60-180s before HTTP answers. Matches the `labConfig.healthTimeoutMs` schema ceiling; an operator timeout below it
 * bounds discovery to that timeout instead ({@link resolveLabColdBootDiscoveryMs}).
 */
export const LAB_COLD_BOOT_DISCOVERY_MAX_MS = 300_000
/** Lines of a lab container's log tail folded into an HTTP discovery timeout (byte-bounded by the exit diagnostic). */
export const LAB_BOOT_LOG_TAIL_LINES = 40 // kovo-cap: physical: boot-failure diagnostic excerpt, byte-bounded downstream
// ---- C57 Rung-3: lab service memory defaults (`lab-runner.ts`; clamped by MAX_LAB_CONTAINER_MEMORY_BYTES) ----
/**
 * Physical `--memory` default of a lab stack's primary (app) container when neither compose (`mem_limit` /
 * `deploy.resources.limits.memory`) nor `labConfig` declares one: all-in-one app images (web + workers + embedded
 * stores) are OOM-killed under the 512 MiB sidecar default. Clamped by the operator `KOVO_LAB_MAX_MEMORY_LIMIT`.
 */
export const LAB_PRIMARY_DEFAULT_MEMORY_BYTES = 2 * 1024 ** 3
/** Ceiling on a declared lab service memory limit when `KOVO_LAB_MAX_MEMORY_LIMIT` is unset (cgroup memory bound). */
export const LAB_SERVICE_MEMORY_DEFAULT_CEILING_BYTES = 4 * 1024 ** 3
/** Discovery wait for a lab boot under an operator timeout (`null`: unbounded operator run, the physical ceiling). */
export function resolveLabColdBootDiscoveryMs(operatorTimeoutMs: number | null): number {
  if (operatorTimeoutMs === null) return LAB_COLD_BOOT_DISCOVERY_MAX_MS
  return Math.max(1, Math.min(Math.floor(operatorTimeoutMs), LAB_COLD_BOOT_DISCOVERY_MAX_MS))
}
