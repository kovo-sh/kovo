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
import { availableParallelism } from 'node:os'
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

// Tier 2 Judged: the pre-close wire selector writes at most `maxCalls` open `verification_leads` (each one blind
// Defense-Attorney call); `maxCalls = explicit > env > max(floor, workload * perWorkload)` clamped to the hard ceiling.
// The Judged pass wall is `resolveTier2JudgedWallMs` below (proportional to the run's wall, never a separate knob).
export const TIER2_JUDGED_BUDGET_DEFAULTS = { maxCalls: 16, perWorkload: 2 } as const
export const TIER2_JUDGED_BUDGET_HARD_CEILINGS = { maxCalls: 128 } as const
export const TIER2_JUDGED_BUDGET_ENV_KEYS = { maxCalls: 'KOVO_TIER2_JUDGED_MAX_CALLS' } as const
export interface Tier2JudgedBudget { readonly maxCalls: number }
export function resolveTier2JudgedBudget(input: { readonly explicit?: number; readonly runWorkload?: number } = {},
  env?: Readonly<Record<string, string | undefined>>): Tier2JudgedBudget {
  const d = TIER2_JUDGED_BUDGET_DEFAULTS, h = TIER2_JUDGED_BUDGET_HARD_CEILINGS, k = TIER2_JUDGED_BUDGET_ENV_KEYS
  const workload = Number.isFinite(input.runWorkload) ? Math.max(0, Math.floor(input.runWorkload!)) : 0
  const scaled = Math.min(h.maxCalls, Math.max(d.maxCalls, workload * d.perWorkload))
  return {
    maxCalls: resolveBoundedBudgetCap(input.explicit, k.maxCalls, scaled, h.maxCalls, env),
  }
}

// Tier 2 Judged pass wall: Phase 1 consumes the run's whole `maxDurationMs`, so the Judged pass runs on its own
// registered window AFTER it: the larger of `wallFraction` of the run wall, `minMs`, and `perLeadMs` per passed lead
// (leads share one provider pool, so a 5-lead pass needs more wall than a 1-lead pass), never more than the run wall
// itself or the hard ceiling (monotonic non-decreasing in both `maxDurationMs` and `leadCount`). Outer pollers (CLI
// `--timeout-sec`, realistic bench) read the pass deadline off `policy.tier2_judged.started` and stop the run at most
// `closeGraceMs` after the pass ended (or its wall).
export const TIER2_JUDGED_WALL_DEFAULTS = {
  minMs: 180_000, wallFraction: 0.35, perLeadMs: 120_000, closeGraceMs: 15_000,
} as const
export const TIER2_JUDGED_WALL_HARD_CEILINGS = { maxWallMs: 1_800_000 } as const
export function resolveTier2JudgedWallMs(maxDurationMs: number, leadCount: number): number {
  const d = TIER2_JUDGED_WALL_DEFAULTS, h = TIER2_JUDGED_WALL_HARD_CEILINGS
  const runWallMs = Number.isNaN(maxDurationMs) ? 0 : Math.max(0, Math.floor(maxDurationMs)) // +Infinity: the ceiling
  const leads = Number.isFinite(leadCount) ? Math.max(0, Math.floor(leadCount)) : 0
  const scaledMs = Math.max(d.minMs, Math.floor(runWallMs * d.wallFraction), leads * d.perLeadMs)
  return Math.min(h.maxWallMs, runWallMs, scaledMs)
}

// Turn-0 repo-map recon wall (`repo-map-recon.ts`): it runs beside the `$0` floor and settles before the Root opens, so
// its wall is a proportional share of the run's remaining wall: the larger of `wallFraction` and `minMs`, never more
// than the remaining wall itself or the hard ceiling (monotonic non-decreasing in the run wall). No turn limit; one soft
// `[host notice]` is appended once the remaining recon wall is within `wrapUpFraction` of it.
export const REPO_MAP_WALL_DEFAULTS = { minMs: 60_000, wallFraction: 0.08, wrapUpFraction: 0.25 } as const
export const REPO_MAP_WALL_HARD_CEILINGS = { maxWallMs: 600_000 } as const
export function resolveRepoMapWallMs(remainingRunWallMs: number): {
  readonly wallMs: number
  readonly wrapUpWindowMs: number
} {
  const d = REPO_MAP_WALL_DEFAULTS, h = REPO_MAP_WALL_HARD_CEILINGS
  const runWallMs = Number.isNaN(remainingRunWallMs) ? 0 : Math.max(0, Math.floor(remainingRunWallMs))
  const wallMs = Math.min(h.maxWallMs, runWallMs, Math.max(d.minMs, Math.floor(runWallMs * d.wallFraction)))
  return { wallMs, wrapUpWindowMs: Math.floor(wallMs * d.wrapUpFraction) }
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
 * Finite OOM bound on one model turn's durable-transcript thinking PROSE (`attachAssistantOutput`). Replayed history is
 * never clipped (prose, reasoning blocks and tool calls ride verbatim, Harness Law 1). Never silent: an over-ceiling
 * thinking prose keeps an explicit `[host] truncated N chars` marker and bumps `swarm.turn.assistant_output_truncated`.
 */
export const ASSISTANT_TURN_THINKING_MAX_CHARS = 32_000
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
  DB_PLANT_READ_MAX_COMPOUND_TERMS,
  DB_PLANT_READ_SQL_MAX_BYTES,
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
  /** Source files one guard-body liveness scan reads; a cut set emits `guard_scan_truncated` and certifies no guard enforced. */
  vacuousGuardFiles: 20_000,
  /** Chars of one guard body classified by the liveness scan; a longer body stays unresolved (`unknown`). */
  guardBodyChars: 8_000,
  /**
   * Source chars of TypeScript trees one policy extraction's parse memo retains (`ts-parse-memo.ts`, ~25x in heap);
   * past it new parses are not memoized (results unchanged, re-parsed per caller) and `audit_parse_memo_full` is logged.
   */
  auditParseMemoTextChars: 64 * 1024 * 1024,
} as const

// ---- C24 Autorize: Plane-1 CapturedWireVault, browser harvest navigation & tenant-header swap ceilings ----

/**
 * Physical OOM guard for the run's Plane-1 `CapturedWireVault` (16 MiB). Past this ceiling the vault evicts oldest
 * frames FIFO and counts every eviction in `autorize.vault.frames_evicted` (never silent).
 */
export const CAPTURED_WIRE_VAULT_MAX_BYTES = 16 * 1024 * 1024

/**
 * C93 M1 broker session-jar table: live jars one assignment key (a worker assignment, or a run's shared `persona_base`
 * baseline) may hold. Only stateless jars (no cookie / CSRF custody) are evicted past it, with
 * `broker.session_jar.evicted` telemetry; when every jar holds custody the next jar fails closed with
 * `jar_budget_exhausted` instead of silently dropping a live session.
 */
export const MAX_JARS_PER_ASSIGNMENT = 12 // kovo-cap: physical:BROKER_SESSION_JAR_OOM_GUARD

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
 * Broker exchange secret-scan windows (`exchangeSecretMatches`): the text key-value pass over a response body reads at
 * most the first 256 KiB of UTF-16 units (the JSON walk already covers the full body), and one response header value is
 * fingerprinted over at most 8 KiB of UTF-16 units. Both bound regex CPU on attacker-sized input.
 */
export const BROKER_SECRET_BODY_KV_SCAN_MAX_CHARS = 262_144 // kovo-cap: physical: body text-KV secret-scan window
export const BROKER_SECRET_HEADER_VALUE_SCAN_MAX_CHARS = 8_192 // kovo-cap: physical: header-value secret-scan window

/**
 * Physical per-run disk / DoS ceiling on persisted KIS (`kernel_input_snapshots`) capsule JSON (512 MiB; each capsule
 * is itself <= 4 MiB). Past it the seam's kernel-snapshot tap persists nothing more, counts every clip in
 * `kis.run_storage_ceiling_clipped` + events the first one, and links unlinked verdicts as `storage_ceiling_clipped`.
 */
export const KIS_RUN_STORAGE_CEILING_BYTES = 512 * 1024 * 1024 // kovo-cap: physical: per-run KIS capsule disk ceiling

/**
 * Physical per-capsule ceiling on one persisted KIS capsule's JSON (4 MiB). An over-cap capsule is refused with a
 * structured `snapshot_over_cap` reason (`saveKernelInputSnapshot`), never truncated.
 */
export const KIS_SNAPSHOT_JSON_CEILING = 4 * 1024 * 1024 // kovo-cap: physical: per-capsule KIS JSON ceiling

/**
 * Physical zip-bomb ceiling on the ZIP / gzip / tar members KIS sanitization and the broker's binary body custody
 * (`archive-member-bytes.ts`) decode to scan a binary response for secrets (32 MiB, equal to the kernel's own binary
 * export decode ceiling, so every member the kernel can read is scanned). Past it the member stays unscanned and the
 * bytes are withheld (KIS `withheld` / broker `secret_scrubbed` custody, fail closed), never persisted.
 */
export const KIS_ARCHIVE_MEMBER_INFLATE_MAX_BYTES = 32 * 1024 * 1024 // kovo-cap: physical: KIS archive member inflate ceiling

/**
 * Physical zip-bomb ceiling on the ZIP members the host inflates to attest the canaries a binary upload carries
 * (`binaryUploadCanariesCarried`; 4 MiB summed over one request's members, 4x the 1 MiB in-memory request body bound).
 * Past it the upload is attested `opaque` (it carries no canary and may have planted any: fail closed), never truncated.
 */
export const BINARY_UPLOAD_INFLATE_MAX_BYTES = 4 * 1024 * 1024 // kovo-cap: physical: upload attestation inflate ceiling

/**
 * Physical ceiling on the distinct canary-window digests one binary upload attestation stamps onto its host fact (16
 * hex chars each, so <= 64 KiB per exchange). Past it the upload is attested `opaque` (fail closed), never truncated.
 */
export const BINARY_UPLOAD_WINDOW_DIGESTS_MAX = 4096 // kovo-cap: physical: upload attestation window digest ceiling

/**
 * C95 M2 soundness bar (not a runtime cap): a `TypedStateDelta` confirms only when its host-randomized alternation
 * rounds carry at least this many bits, the entropy of one 128-bit string `mutationCanary`. Each round credits
 * `floor(log2(|domain| - 1))` bits; boolean / enum toggles are refused (M6B). The pure kernel mirrors it in
 * `src/server/kernel/causal/delta-witness.ts`; `tests/kernel-causal-delta.test.ts` pins the mirror to this value.
 */
export const TYPED_STATE_DELTA_ENTROPY_BAR_BITS = 128

/**
 * CFVC soundness bars (not runtime caps): every host-drawn `slug` / `email` / `httpsUrl` canary secret and every
 * `attacker_mutation` clears {@link FORMATTED_CANARY_ENTROPY_BAR_BITS} random bits; a `uuid` layout fixes its version +
 * variant nibbles and carries {@link UUID_V4_VICTIM_SEED_RANDOM_BITS}, so it is a `victim_seed` layout only (a uuid
 * `mutationCanary` is refused, `prove-mint-formats.ts`). The pure kernel mirrors both in
 * `src/server/kernel/support/formatted-canary-custody.ts`; `tests/kernel-formatted-canary-custody.test.ts` pins them.
 */
export const FORMATTED_CANARY_ENTROPY_BAR_BITS = 128
export const UUID_V4_VICTIM_SEED_RANDOM_BITS = 122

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
/**
 * c111 W0-A: abandoned (admitted, never recorded) dispatches one run's `OriginDispatchLedger` retains. Past it the
 * oldest span is evicted into a conservative overflow span and every quiesce window that span may overlap reports
 * `abandonedOverflowed` (fail closed: `unquiesced`), never a silently dropped in-flight mutation.
 */
export const ORIGIN_DISPATCH_ABANDONED_MAX_ENTRIES = 1024 // kovo-cap: physical: per-run abandoned-dispatch ledger OOM bound
// ---- C55 W0-POLL: OOB custody grace + `kovo.settle` host poll (`verify/coding-prove/prove-settle-poll.ts`) ----
/**
 * Host OOB custody grace (ms): the default async-settle window, matching the kernel `oob_custody` fallback grace (15s).
 * Raising it is gated on the C55 oracle-coverage sign-off (H3); the host never widens it past {@link OOB_CUSTODY_GRACE_MAX_MS}.
 */
export const OOB_CUSTODY_GRACE_DEFAULT_MS = 15_000
/** Physical ceiling on one requested settle window (ms); a larger request clamps here, never extends the round clock. */
export const OOB_CUSTODY_GRACE_MAX_MS = 60_000
/**
 * `kovo.mint.callback({ reply })`: byte ceilings of a script-declared Stage-1 readback (`new Response(body, init)`, e.g. one
 * external DTD). A larger body or content type is refused at mint (fail closed); the broker re-checks before serving.
 */
export const DECLARED_READBACK_REPLY_BUDGETS = Object.freeze({
  maxBodyBytes: 4096, // kovo-cap: physical: declared callback reply body ceiling (one DTD / XML document)
  maxContentTypeBytes: 256, // kovo-cap: physical: declared callback reply content-type header ceiling
})
/**
 * Pause between two settle-poll reads (ms). The read count is derived (`floor(budget / interval) + 1`, budget clamped
 * to the round clock's remaining time and {@link OOB_CUSTODY_GRACE_MAX_MS}); no backoff schedule.
 */
export const PROVE_SETTLE_POLL_INTERVAL_MS = 250
// ---- C65 W0-K2: kernel-owned `oob_custody` grace mirrors + plane-decode ceilings (pure kernel: no import edge) ----
// `kernel/oracles/oob-custody.ts` mirrors OOB_CUSTODY_GRACE_DEFAULT_MS / OOB_CUSTODY_GRACE_MAX_MS above (pinned
// behaviorally by `tests/kernel-plane-decode-polarity.test.ts`). `kernel/support/plane-decode.ts` owns the physical
// OOB_PLANE_DECODE_DEPTH (4 layers) and OOB_PLANE_DECODE_BYTES (8 MiB of decoded views per plane) ceilings: an
// exhausted decode is `inconclusive` and never witnesses presence or absence (fail closed).
// ---- C68 W1-K1: kernel-owned K3 capability-lattice ceilings (pure kernel: no import edge) ----
// `kernel/support/capability-lattice.ts` owns MAX_LATTICE_FACTS (4096 facts per lattice build) and
// MAX_LATTICE_PRINCIPALS (64 principals per tenant closure). Past either ceiling the lattice is a typed `unobserved`
// result that every reader hard-rejects (`capability_lattice_unobserved`, inconclusive), never an empty lattice that
// silently credits nothing and vetoes nothing (pinned by `tests/kernel-capability-lattice-unobserved.test.ts`).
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

// ---- Merge-gate hang ceilings (`core/budgets/run-safety-budgets-merge-gate.ts`; the gate scripts import that leaf) ----
export {
  GATE_UNIT_SHADOW_HISTORY_TAIL_BYTES,
  MERGE_GATE_HANG_BUDGETS,
  resolveMergeGateHangBudget,
} from './core/budgets/run-safety-budgets-merge-gate.ts'

// ---- Progress-aware sliding worker deadline (`core/budgets/run-safety-budgets-worker-progress.ts`; run-batch imports it) ----
export { WORKER_PROGRESS_DEADLINE_BUDGETS } from './core/budgets/run-safety-budgets-worker-progress.ts'

// ---- Prove realm `crypto.subtle` bridge OOM/DoS ceilings (`verify/coding-prove/prove-sandbox-binary.ts`) ----
/**
 * Physical CPU/memory ceilings on script-chosen WebCrypto work: a PBKDF2 iteration count, a `deriveBits` output
 * length, and the byte length of any one realm buffer copied into host WebCrypto. Over-ceiling calls reject
 * fail-closed before Node WebCrypto runs.
 */
export const SANDBOX_SUBTLE_MAX_PBKDF2_ITERATIONS = 1_000_000 // kovo-cap: physical: PBKDF2 CPU-time DoS ceiling
export const SANDBOX_SUBTLE_MAX_DERIVE_BITS = 4096 // kovo-cap: physical: deriveBits output allocation ceiling
export const SANDBOX_SUBTLE_MAX_INPUT_BYTES = 1_048_576

// ---- MATRIX-HOST-RUN a: host auto-matrix sweep inside access-control proof settlement (`prove-auto-matrix.ts`) ----
/**
 * Physical per-round wire allowance of the host's read-only planted-row auto-matrix (owner admissions, probes,
 * anonymous controls, representative settlement hops), spent apart from the script's own hops. A row whose worst case
 * would cross it is never started: the unswept rows are counted (`coding_prove.auto_matrix.truncated.*`) and named.
 */
export const AUTO_MATRIX_ROUND_MAX_REQUESTS = 64 // kovo-cap: physical: per-round auto-matrix wire allowance

// ---- ABN-H1: host-timed `timing_dose` settlement (`verify/coding-prove/prove-timing-dose-budget.ts`) ----
/**
 * Deadline ceiling ratio of a `timing_dose` dose schedule: its total requested dose may occupy at most this share of
 * the settlement phase's remaining budget; the rest is split evenly as each trial's headroom over its own dose (the
 * per-trial deadline), so a linear sink's baseline latency and jitter complete before the host censors the trial. A
 * schedule over the ceiling is refused before any trial is sent (`timing_dose_schedule_over_budget`).
 */
export const TIMING_DOSE_DEADLINE_CEILING_RATIO = 0.8 // kovo-cap: physical:TIMING_DOSE_DEADLINE_CEILING

// ---- Browser resource teardown liveness (`boundary/browser/browser-resource-custody.ts`) ----
/**
 * Physical wedge ceiling (ms) on ONE browser resource teardown step (a Chromium context / page / browser close, a
 * loopback proxy or origin server close, a late-arriving resource disposed after an abort). A step that has not settled
 * by then is abandoned with a `KOVO_BROWSER_TEARDOWN_TIMEOUT` warning naming the resource, and the owner's teardown
 * proceeds to its next step (a wedged renderer never strands the proxy, jar or the run's teardown).
 */
// kovo-cap: physical:BROWSER_TEARDOWN_STEP_DEADLINE (wedged close step; abandoned with a warning, teardown proceeds)
export const BROWSER_TEARDOWN_STEP_DEADLINE_MS = 10_000

// ---- Pooled browser contexts (`boundary/browser/scoped-browser.ts` global context semaphore) ----
/**
 * Physical ceiling on BrowserContexts one `ScopedBrowser` holds open at once across isolated visits, live pages and
 * cross-site sessions: each context owns its own renderer processes, loopback proxy and WireTap, so the ceiling bounds
 * Chromium RSS / renderer count for the whole run host (not per seam). A context past it waits for a free slot (its
 * caller's abort signal cancels the wait), never opens.
 */
// kovo-cap: physical:POOLED_BROWSER_CONTEXTS (Chromium renderer / RSS ceiling across one warm pooled process)
export const MAX_POOLED_BROWSER_CONTEXTS_HARD = 32
const POOLED_BROWSER_CONTEXTS_PER_CORE = 2
const POOLED_BROWSER_CONTEXTS_ENV_KEY = 'KOVO_MAX_POOLED_BROWSER_CONTEXTS'
/**
 * `KOVO_MAX_POOLED_BROWSER_CONTEXTS` > {@link POOLED_BROWSER_CONTEXTS_PER_CORE} x host cores, clamped to
 * `[1, MAX_POOLED_BROWSER_CONTEXTS_HARD]`.
 */
export function resolveMaxPooledBrowserContexts(
  cores: number = availableParallelism(),
  env?: Readonly<Record<string, string | undefined>>,
): number {
  const hostCores = Number.isFinite(cores) && cores >= 1 ? Math.floor(cores) : 1
  return resolveBoundedBudgetCap(
    undefined,
    POOLED_BROWSER_CONTEXTS_ENV_KEY,
    hostCores * POOLED_BROWSER_CONTEXTS_PER_CORE,
    MAX_POOLED_BROWSER_CONTEXTS_HARD,
    env,
  )
}
