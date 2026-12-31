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
import { LAB_FORK_STANDBY_HOST_MEMORY_SHARE } from './core/budgets/run-safety-budgets-lab.ts'
import {
  DEFAULT_MAX_TUNNEL_LIFETIME_MS,
  parseBoundedBudgetEnv,
  resolveBoundedBudgetCap,
} from './core/budgets/run-safety-budgets-bounds.ts'
import {
  runBoundedParallel,
  runKeyedExclusive,
  settledValuesOrThrow,
} from './core/budgets/run-safety-budgets-parallel.ts'
import {
  RUN_SAFETY_BUDGET_DEFAULTS,
  RUN_SAFETY_BUDGET_HARD_CEILINGS,
} from './core/budgets/run-safety-budgets-run-scale.ts'
import { MAX_REDACT_INPUT_BYTES } from './core/redact/redact-heuristic.ts'

export { DEFAULT_MAX_TUNNEL_LIFETIME_MS, parseBoundedBudgetEnv, resolveBoundedBudgetCap }
export { runBoundedParallel, runKeyedExclusive, settledValuesOrThrow }
export type { BoundedSettled } from './core/budgets/run-safety-budgets-parallel.ts'
export {
  RUN_SAFETY_BUDGET_DEFAULTS,
  RUN_SAFETY_BUDGET_ENV_KEYS,
  RUN_SAFETY_BUDGET_HARD_CEILINGS,
  resolveAssignmentLeaseBudget,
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
  DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS,
  DATA_ACCESS_OBLIGATION_SCAN_ENV_KEYS,
  DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS,
  resolveDataAccessObligationScanBudgets,
} from './core/budgets/run-safety-budgets-whitebox.ts'
export type { DataAccessObligationScanBudgets } from './core/budgets/run-safety-budgets-whitebox.ts'
export {
  PREPASS_REQUEST_SHARE_DEFAULTS,
  RUN_WALL_CLOCK_BUDGET_DEFAULTS,
  RUN_WALL_CLOCK_BUDGET_ENV_KEYS,
  RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS,
  RUN_WORKER_CONCURRENCY_DEFAULTS,
  RUN_WORKER_CONCURRENCY_ENV_KEYS,
  RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
  resolvePrepassRequestCeiling,
  resolveRunWallClockBudget,
  resolveRunWorkerConcurrency,
} from './core/budgets/run-safety-budgets-workload.ts'
export type {
  ResolvedPrepassRequestCeiling,
  ResolvedRunWallClockBudget,
  ResolvedRunWorkerConcurrency,
  RunWallClockBudgetInput,
  RunWallClockBudgetSource,
  RunWorkerConcurrencySource,
} from './core/budgets/run-safety-budgets-workload.ts'

export const DEFAULT_MAX_VAULT_ENTRIES = RUN_SAFETY_BUDGET_DEFAULTS.maxVaultEntries
export const DEFAULT_MAX_SEAL_ATTEMPTS = RUN_SAFETY_BUDGET_DEFAULTS.maxSealAttempts

export const HARD_MAX_VAULT_ENTRIES = RUN_SAFETY_BUDGET_HARD_CEILINGS.maxVaultEntries
export const HARD_MAX_SEAL_ATTEMPTS = RUN_SAFETY_BUDGET_HARD_CEILINGS.maxSealAttempts

// The one post-loop review wall: Phase 1 consumes the run's whole `maxDurationMs`, so the review runs on its own
// registered window AFTER it: the larger of `wallFraction` of the run wall, `minMs`, and `perLeadMs` per reviewed case
// (cases share one provider pool, so a 5-case pass needs more wall than a 1-case pass), never more than the hard ceiling
// (monotonic non-decreasing in both `maxDurationMs` and `caseCount`). The run wall does not bound it: a short run that
// found many cases still gets the time to judge them. Outer pollers (CLI
// `--timeout-sec`, realistic bench) read the pass deadline off `policy.tier2_judged.started` and stop the run at most
// `closeGraceMs` after the pass ended (or its wall). No case count is capped: `--budget-usd` (`checkRunLimit`) and this
// wall are the review's only limits.
export const TIER2_JUDGED_WALL_DEFAULTS = {
  minMs: 180_000,
  wallFraction: 0.35,
  perLeadMs: 120_000,
  closeGraceMs: 15_000,
} as const
export const TIER2_JUDGED_WALL_HARD_CEILINGS = { maxWallMs: 1_800_000 } as const
/** How long a run drain waits for a deadline review (its wall ceiling + close grace); the review's own wall ends it sooner. */
export const TIER2_JUDGED_DRAIN_HOLD_MS =
  TIER2_JUDGED_WALL_HARD_CEILINGS.maxWallMs + TIER2_JUDGED_WALL_DEFAULTS.closeGraceMs
export function resolveTier2JudgedWallMs(maxDurationMs: number, caseCount: number): number {
  const { minMs, wallFraction, perLeadMs } = TIER2_JUDGED_WALL_DEFAULTS
  const runWallMs = Number.isNaN(maxDurationMs) ? 0 : Math.max(0, Math.floor(maxDurationMs)) // +Infinity: the ceiling
  const cases = Number.isFinite(caseCount) ? Math.max(0, Math.floor(caseCount)) : 0
  const wanted = Math.max(minMs, Math.floor(runWallMs * wallFraction), cases * perLeadMs)
  return Math.min(TIER2_JUDGED_WALL_HARD_CEILINGS.maxWallMs, wanted)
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
  const runMs =
    typeof maxDurationMs === 'number' && Number.isFinite(maxDurationMs) && maxDurationMs > 0
      ? maxDurationMs
      : Infinity
  return Math.floor(Math.min(runMs, MAX_PROVIDER_STALL_CREDIT_MS))
}

// ---- C18 per-turn LLM provider timeout budget: lives with the other LLM runtime budgets (re-exported) ----
export {
  LLM_TURN_TIMEOUT_BOUNDS,
  resolveLlmTurnTimeoutBudgets,
} from './core/budgets/run-safety-budgets-llm.ts'
export type { LlmTurnTimeoutBudgets } from './core/budgets/run-safety-budgets-llm.ts'

// ---- Council 12 Wave 1A: finite branch turns & proof-compiler ceilings ----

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
  maxDepth: 6,
  maxArrayElements: 64,
  maxListingDepth: 8,
  maxListingRefs: 4096,
} as const
export { PHASE0_ROOT_PROBE_BUDGETS } from './core/budgets/run-safety-budgets-transport.ts'
export { REQUEST_BODY_MAX_BYTES } from './core/budgets/request-body-budget.ts'
export { PERSONA_SESSION_SNAPSHOT_BUDGET } from './core/budgets/run-safety-budgets-auth.ts'
// ---- C58 W0: compose-lab boot wire / memory / disk ceilings (`core/budgets/run-safety-budgets-lab.ts`) ----
export {
  DB_PLANT_READ_MAX_COMPOUND_TERMS,
  DB_PLANT_READ_SQL_MAX_BYTES,
  FORK_CHECKOUT_BIND_RETRY_BACKOFF_MS,
  LAB_BOOT_SPEC_MAX_BYTES,
  LAB_CACHE_MAX_BYTES,
  LAB_FORK_STANDBY_HOST_MEMORY_SHARE,
  LAB_LOOPBACK_BIND_RETRY_BACKOFF_MS,
  LAB_S0_UNPAUSE_TIMEOUT_MS,
  MAX_LAB_CONTAINER_MEMORY_BYTES,
  MAX_LAB_CONTAINER_NANO_CPUS,
  MAX_LAB_CONTAINER_PIDS,
} from './core/budgets/run-safety-budgets-lab.ts'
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
 * and record a larger body as a cut capture (`bodyTruncated`, never evidence) while the page still gets all of it, up to
 * {@link BROWSER_FULFILL_BODY_MAX_BYTES}. A page is never fulfilled with half a bundle.
 */
export const BROKER_RESPONSE_BODY_HARD_MAX_BYTES = MAX_REDACT_INPUT_BYTES

/**
 * Chromium's own limit on one DevTools message (`kReceiveBufferSizeForDevTools`, 100 MiB): a larger one closes the
 * browser. Not a Kovo choice, so raising it here only crashes the scan browser.
 */
const CHROMIUM_DEVTOOLS_MESSAGE_MAX_BYTES = 100 * 1024 * 1024 // kovo-cap: physical: Chromium DevTools pipe buffer
/** Room in that message for everything but the body (status, response headers, JSON framing). */
const FULFILL_ENVELOPE_BYTES = 1024 * 1024 // kovo-cap: physical: non-body part of one DevTools fulfill message
/**
 * The largest body the scan browser can hand a page: `route.fulfill` sends it base64-encoded (4 characters per 3 bytes)
 * in one DevTools message. It bounds what the broker reads past {@link BROKER_RESPONSE_BODY_HARD_MAX_BYTES} for the
 * page alone; a body past it is aborted with `KOVO_BROWSER_RESPONSE_TRUNCATED`.
 */
export const BROWSER_FULFILL_BODY_MAX_BYTES =
  Math.floor((CHROMIUM_DEVTOOLS_MESSAGE_MAX_BYTES - FULFILL_ENVELOPE_BYTES) / 4) * 3

/**
 * Broker exchange secret-scan windows (`exchangeSecretMatches`): the text key-value pass over a response body reads at
 * most the first 256 KiB of UTF-16 units (the JSON walk already covers the full body), and one response header value is
 * fingerprinted over at most 8 KiB of UTF-16 units. Both bound regex CPU on attacker-sized input.
 */
export const BROKER_SECRET_BODY_KV_SCAN_MAX_CHARS = 262_144 // kovo-cap: physical: body text-KV secret-scan window
export const BROKER_SECRET_HEADER_VALUE_SCAN_MAX_CHARS = 8_192 // kovo-cap: physical: header-value secret-scan window

/**
 * Physical per-run disk / DoS ceiling on persisted KIS bytes (512 MiB): each capsule's post-CAS `snapshot_json` plus
 * its `kis_exchanges` bodies new to the run, admitted BEFORE the write so the run never overshoots it. A capsule that
 * would cross it is refused whole; the seam's kernel-snapshot tap counts every clip in `kis.run_storage_ceiling_clipped`
 * + events the first one, and links unlinked verdicts as `storage_ceiling_clipped`.
 */
export const KIS_RUN_STORAGE_CEILING_BYTES = 512 * 1024 * 1024 // kovo-cap: physical: per-run KIS capsule disk ceiling

/**
 * Physical per-capsule ceiling on one persisted KIS capsule's JSON (4 MiB). An over-cap capsule is refused with a
 * structured `snapshot_over_cap` reason (`saveKernelInputSnapshot`), never truncated.
 */
export const KIS_SNAPSHOT_JSON_CEILING = 4 * 1024 * 1024 // kovo-cap: physical: per-capsule KIS JSON ceiling

/**
 * Physical memory ceiling on the texts one run's KIS redaction memo holds (`kis-text-work.ts`, 256 MiB). Past it a new
 * text is redacted from scratch at every proof: slower, with the same output.
 */
export const KIS_TEXT_MEMO_MAX_BYTES = 256 * 1024 * 1024 // kovo-cap: physical: per-run KIS redaction memo memory ceiling

/**
 * Physical zip-bomb ceiling on the ZIP / gzip / tar members KIS sanitization and the broker's binary body custody
 * (`archive-member-bytes.ts`) decode to scan a binary response for secrets (32 MiB, equal to the kernel's own binary
 * export decode ceiling, so every member the kernel can read is scanned). Past it the member stays unscanned and the
 * bytes are withheld (KIS `withheld` / broker `secret_scrubbed` custody, fail closed), never persisted.
 */
export const KIS_ARCHIVE_MEMBER_INFLATE_MAX_BYTES = 32 * 1024 * 1024 // kovo-cap: physical: KIS archive member inflate ceiling

/**
 * One window of the KIS binary secret scan: half the redactor's input ceiling, so shield tokens never push a window past
 * the ceiling. It bounds one regex input, never the scanned bytes: every byte of a view is scanned.
 */
export const KIS_SECRET_SCAN_WINDOW_BYTES = MAX_REDACT_INPUT_BYTES / 2 // kovo-cap: physical: redactor input window
/** Bytes two neighbour windows share: a credential of up to half of it lies whole in at least one settled window. */
export const KIS_SECRET_SCAN_OVERLAP_BYTES = 256 * 1024 // kovo-cap: physical: redactor input window overlap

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

// ---- pmr-b6023a74a3bd: kernel-owned pre-creation veto admissibility bar (a soundness bar, not a runtime cap) ----
// `kernel/support/pre-creation-control.ts` owns VETO_BAR (depth 5 containers, the first 64 elements of each array, the
// first 65536 chars of a non-JSON body). Only evidence that DISCHARGES the pre-creation 404 veto (a `veto_unshadowed`
// shadow reference, a sighting, the `entityRefs` sighting gate, the bar-reach creation term) is read within it; past
// the bar nothing is admitted, so the veto stays (fail closed). Every other reference reader reads the whole body
// (pinned behaviorally by `tests/pre-creation-control-reader-reach.test.ts`).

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
/**
 * Physical ceiling (ms) on one requested round (`kovo-run --timeout-ms`, a caller's `timeoutMs`): a slow HTML list /
 * create round may ask for more than the default, never past this (the lab cold-boot discovery ceiling).
 */
export const MAX_PROVE_ROUND_TIMEOUT_MS = 300_000
/**
 * Physical ceiling on one exclusive-prove hold; past it the barrier revokes the lease and marks its epoch uncertain.
 * It is the round ceiling itself, so no legal round loses its hold or its `http_wait` credit mid-flight.
 */
export const ORIGIN_QUIESCE_HOLD_MAX_MS = MAX_PROVE_ROUND_TIMEOUT_MS
/** Physical deadlock guard: the longest one hop may wait at the barrier before failing closed (one full legal hold). */
export const ORIGIN_QUIESCE_WAIT_MAX_MS = ORIGIN_QUIESCE_HOLD_MAX_MS
/** Bounded per-worker barrier telemetry map; workers past it fold into one overflow bucket (truncation counted). */
export const WORKER_TELEMETRY_MAX_BUCKETS = 256 // kovo-cap: physical: per-run worker telemetry map OOM bound
/**
 * c111 W0-A: abandoned (admitted, never recorded) dispatches one run's `OriginDispatchLedger` retains of each kind
 * (requests, and sign-ins of the host, which are never recorded). Past it the oldest span of that kind is evicted into a
 * conservative overflow span and every quiesce window that span may overlap reports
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
 * `kovo.mint('oobCanary', { reply })`: byte ceilings of a script-declared Stage-1 readback (`new Response(body, init)`, e.g. one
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
// ---- P40-S4: one proof / explore round's wall clock (`verify/coding-prove/prove-host.ts`, `kovo-run --timeout-ms`) ----
/** Default wall-clock bound (ms) of one proof / explore round; a host's configured default never goes below it. */
export const DEFAULT_PROVE_ROUND_TIMEOUT_MS = 30_000
/** Which bound a requested round wall clock resolved to (`run_wall`: the run's remaining deadline was the tighter). */
export type ProveRoundTimeoutBound = 'requested' | 'registered_max' | 'run_wall'
/**
 * One requested round wall clock: `floor(min(requestedMs, MAX_PROVE_ROUND_TIMEOUT_MS, remainingRunWallMs))`, at least
 * 1 ms (`null` remaining = no bound deadline), plus the bound that won (the caller's truncation telemetry).
 */
export function resolveProveRoundTimeoutMs(
  requestedMs: number,
  remainingRunWallMs: number | null,
): { readonly timeoutMs: number; readonly bound: ProveRoundTimeoutBound } {
  const runMs = remainingRunWallMs ?? Infinity
  const timeoutMs = Math.max(
    1,
    Math.floor(Math.min(requestedMs, MAX_PROVE_ROUND_TIMEOUT_MS, runMs)),
  )
  if (requestedMs <= Math.min(MAX_PROVE_ROUND_TIMEOUT_MS, runMs))
    return { timeoutMs, bound: 'requested' }
  return { timeoutMs, bound: runMs < MAX_PROVE_ROUND_TIMEOUT_MS ? 'run_wall' : 'registered_max' }
}
// ---- C65 W0-K2: kernel-owned `oob_custody` grace mirrors + plane-decode ceilings (pure kernel: no import edge) ----
// `kernel/causal/adapters/oob-boundary-tier.ts` mirrors OOB_CUSTODY_GRACE_DEFAULT_MS above (pinned behaviorally by
// `tests/kernel-plane-decode-polarity.test.ts`). `kernel/support/plane-decode.ts` owns the physical
// OOB_PLANE_DECODE_DEPTH (4 layers) and OOB_PLANE_DECODE_BYTES (8 MiB of decoded views per plane) ceilings: an
// exhausted decode is `inconclusive` and never witnesses presence or absence (fail closed).
// ---- C68 W1-K1: kernel-owned K3 capability-lattice ceilings (pure kernel: no import edge) ----
// `kernel/support/capability-lattice.ts` owns MAX_LATTICE_FACTS (4096 facts per lattice build) and
// MAX_LATTICE_PRINCIPALS (64 principals per tenant closure). Past either ceiling the lattice is a typed `unobserved`
// result that every reader hard-rejects (`capability_lattice_unobserved`, inconclusive), never an empty lattice that
// silently credits nothing and vetoes nothing (pinned by `tests/kernel-capability-lattice-unobserved.test.ts`).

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
const ORIGIN_RESTART_GRACE_BUDGET = {
  defaultMs: 60_000,
  hardMaxMs: 120_000,
  coldBootMultiplier: 2.5,
} as const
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
// ---- Lab fork launch queue sizing (`runtime/lab/lab-fork-launch-queue.ts`) ----
/** The live facts one run's fork stock and its next boot are resolved from. */
export interface LabForkStandbyLoad {
  /** Whether a prewarm keeps the run's stock: an unarmed run boots for its waiting checkouts only. */
  readonly armed: boolean
  /** Checkouts waiting for a fork. */
  readonly waiting: number
  /** Forks handed out or being handed over, idle explore forks excluded. */
  readonly activeNonIdle: number
  /** Checkouts that arrived within the run's fastest observed fork boot (`0` while none is measured). */
  readonly arrivalsInFastestBootWindow: number
  /** The run's booted unclaimed forks plus its boots in flight. */
  readonly stocked: number
  /** Every boot in flight on this host's queue: not resident yet, so charged against `hostAvailableBytes`. */
  readonly launching: number
  /** Memory of one whole fork container set (measured, else estimated). */
  readonly forkMemoryBytes: number
  /** The host's available memory right now (`MemAvailable`; what a fork being reaped held is already back in it). */
  readonly hostAvailableBytes: number
  readonly hostCpus: number
  /** The CPU quota of one fork's app container. */
  readonly forkCpus: number
}

/** One sizing: the stock kept and asked for, the memory it may hold together, and whether another boot may start. */
export interface LabForkStandbySizing {
  readonly depth: number
  readonly wanted: number
  readonly poolBytes: number
  /** Boots the host's CPUs carry at once, at least one. */
  readonly maxConcurrentBoots: number
  /** Whether the host has memory for one more fork beside every boot in flight. */
  readonly bootFits: boolean
}

/** Cores one fork boot keeps busy at most: app startup is mostly serial, so a higher quota never slows the pacing. */
const LAB_FORK_BOOT_BUSY_CPUS = 2 // kovo-cap: physical:LAB_FORK_BOOT_BUSY_CPUS (host CPU pacing of fork boots)

/** Fork boots `hostCpus` carry at once: never zero, and an unreadable or unlimited quota counts as a busy boot. */
export function resolveLabForkConcurrentBoots(hostCpus: number, forkCpus: number): number {
  const busy = forkCpus > 0 ? Math.min(forkCpus, LAB_FORK_BOOT_BUSY_CPUS) : LAB_FORK_BOOT_BUSY_CPUS
  const boots = Math.floor(hostCpus / busy)
  return Number.isFinite(boots) ? Math.max(1, boots) : 1
}

/**
 * Fork stock of a run (booted and booting forks nobody holds): one per waiting checkout, per fork in use and per
 * checkout that arrived within one fastest boot, and at least one while armed. The only ceiling is host memory: the
 * stock together fits what it already holds plus `LAB_FORK_STANDBY_HOST_MEMORY_SHARE` of what the host has left once
 * every boot in flight is charged. Forks in use are never capped.
 */
export function resolveLabForkStandbyDepth(load: LabForkStandbyLoad): LabForkStandbySizing {
  const { armed, stocked, forkMemoryBytes, hostAvailableBytes } = load
  const demand = load.waiting + load.activeNonIdle + load.arrivalsInFastestBootWindow
  const wanted = armed ? Math.max(1, demand) : 0
  // An unusable reading proves no room.
  const usable = forkMemoryBytes > 0 && hostAvailableBytes > 0
  const leftBytes = usable ? Math.max(0, hostAvailableBytes - load.launching * forkMemoryBytes) : 0
  const poolBytes = usable
    ? stocked * forkMemoryBytes + leftBytes * LAB_FORK_STANDBY_HOST_MEMORY_SHARE
    : 0
  const fitting = usable ? Math.floor(poolBytes / forkMemoryBytes) : 0
  return {
    depth: armed ? Math.max(1, Math.min(wanted, fitting)) : 0,
    wanted,
    poolBytes,
    maxConcurrentBoots: resolveLabForkConcurrentBoots(load.hostCpus, load.forkCpus),
    bootFits: usable && leftBytes >= forkMemoryBytes,
  }
}

// ---- C57 Rung-3: lab service memory defaults (`lab-runner.ts`; clamped by MAX_LAB_CONTAINER_MEMORY_BYTES) ----
/**
 * Physical `--memory` default of a lab stack's primary (app) container when neither compose (`mem_limit` /
 * `deploy.resources.limits.memory`) nor `labConfig` declares one: all-in-one app images (web + workers + embedded
 * stores) are OOM-killed under the 512 MiB sidecar default. Clamped by the operator `KOVO_LAB_MAX_MEMORY_LIMIT`.
 */
export const LAB_PRIMARY_DEFAULT_MEMORY_BYTES = 2 * 1024 ** 3
/** Ceiling on a declared lab service memory limit when `KOVO_LAB_MAX_MEMORY_LIMIT` is unset (cgroup memory bound). */
export const LAB_SERVICE_MEMORY_DEFAULT_CEILING_BYTES = 4 * 1024 ** 3
/**
 * Physical ceiling on the operator `KOVO_MAX_STAGE_REPO_BYTES` override for a read-only `/repos` staging copy
 * (`worker-backend-helpers.ts`; default stays 1 GiB when unset): bounds scratch-disk usage per snapshot.
 */
export const REPO_STAGE_BYTES_ENV_CEILING_BYTES = 8 * 1024 ** 3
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

// ---- Lab container removal liveness (`runtime/sandbox/container-supervisor-reaper.ts` `removeContainerOutcome`) ----
/**
 * Physical wedge ceiling (ms) on ONE `docker container rm --force --volumes <name>`: a container holding a large DB
 * volume (or a daemon under a concurrent teardown storm) routinely needs well past 10s to stop + unmount. A removal
 * still unsettled by then is retained (row marked `orphaned`, a warning names the container and Docker's stderr) for
 * `disposeRun` / `recoverAll()` to reap, never dropped.
 */
// kovo-cap: physical:LAB_CONTAINER_RM_TIMEOUT (wedged docker rm; retained as an orphan with a warning, never dropped)
export const LAB_CONTAINER_RM_TIMEOUT_MS = 30_000
/**
 * Backoff (ms) before a `container rm` Docker refused as busy is re-issued: once for `device or resource busy`, and for
 * `removal of container ... is already in progress` until that removal ends or `LAB_CONTAINER_RM_TIMEOUT_MS` has passed.
 */
// kovo-cap: physical:LAB_CONTAINER_RM_BUSY_RETRY_BACKOFF (pause between re-issues after a busy refusal)
export const LAB_CONTAINER_RM_BUSY_RETRY_BACKOFF_MS = 250

// ---- Snapshot-VM port forwards (`runtime/lab/vm/vm-guest-engine.ts` `launchVm`) ----
/**
 * Starts of one VM's QEMU while another process takes its loopback ports first: QEMU binds them itself, so between
 * their choice and its `bind` they are free. Each retry publishes `lab.fork.vm_hostfwd_retry` and takes fresh ports; the
 * last refusal rejects with QEMU's own error.
 */
// kovo-cap: physical:LAB_VM_HOSTFWD_BIND (a host with no bindable loopback port ends the start instead of spinning)
export const HOSTFWD_BIND_MAX_ATTEMPTS = 5

/**
 * Wall-clock bound on entering rootless Podman's network namespace: reading its bridge once per run, and starting a
 * clone's peer relay in it. Past it the run stays on cold Docker, with the reason.
 */
// kovo-cap: physical:LAB_ROOTLESS_NETNS_HELPER (a wedged podman ends the clone attempt instead of hanging the fork)
export const ROOTLESS_NETNS_HELPER_TIMEOUT_MS = 15_000
/** How long a clone's peer relay may take to end by itself before its process group is killed. */
// kovo-cap: physical:LAB_PEER_RELAY_EXIT (a relay that does not end by itself is killed, never waited for)
export const PEER_RELAY_EXIT_GRACE_MS = 2_000

// ---- Attach-mode boot facts probe (`orchestration/run-attach-boot-facts.ts` `seedAttachBootFacts`) ----
/**
 * Physical wedge ceiling (ms) on the pre-drive attach boot-facts engine reads (`docker ps` + `docker inspect` of the
 * attached primary container's healthcheck). A hung container engine past it degrades the step to a `probe_timeout`
 * run event (the run keeps the unrecorded root default) and `source.drive()` proceeds; run cancellation still throws.
 */
// kovo-cap: physical:LAB_ATTACH_BOOT_FACTS_PROBE_TIMEOUT (wedged engine read before drive; degraded, never stalls)
export const LAB_ATTACH_BOOT_FACTS_PROBE_TIMEOUT_MS = 10_000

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

// ---- `--prove` TypeScript preflight verdict cache (`verify/coding-prove/prove-ts-preflight.ts`) ----
/**
 * Physical host-memory ceiling (bytes) on the cached scripts and verdicts of the preflight, shared by every run of the
 * process. Past it the least recently used verdicts are evicted, counted `coding_prove.preflight.cache_evicted` and
 * `coding_prove.preflight.cache_evicted_bytes`; an evicted script is only checked again.
 */
// kovo-cap: physical:TS_PREFLIGHT_CACHE_MAX_BYTES (host memory held by cached scripts; eviction never drops a verdict)
export const TS_PREFLIGHT_CACHE_MAX_BYTES = 16 * 1024 * 1024
