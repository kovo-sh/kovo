/**
 * White-box polyglot repo-walk ceilings (v10 / v10 P3). This module owns these budget tables and their resolvers;
 * `run-safety-budgets.ts` re-exports them.
 */
import { clampBoundedInt, resolveBoundedBudgetCap } from './run-safety-budgets-bounds.ts'
import { defaultRuntimeEnv } from '../fx/runtime-env.ts'

// ---- v10: Polyglot data-access obligation scan ceilings (repo-root walk; OOM / wall-clock bounded) ----

/**
 * Default `maxFiles` is 20k: the Phase 1 KVM run showed 4k truncating large monorepos (a TypeScript CRM monorepo) before the
 * `packages/*server*` tree was reached (0 obligations at 4k vs 81 at 20k). `maxTotalBytes` scales with it (64 MiB)
 * so the byte ceiling does not become the new silent truncation point; the hard ceilings keep operator headroom
 * above the default (`KOVO_DAO_MAX_FILES` up to 50k) while staying OOM-bounded by `maxTotalBytes` <= 128 MiB.
 */
export const DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS = {
  maxFiles: 20_000,
  maxFileBytes: 256 * 1024,
  maxTotalBytes: 64 * 1024 * 1024,
  maxDepth: 14,
  maxObligations: 600,
  maxSitesPerFile: 200,
} as const
export const DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS = {
  maxFiles: 50_000,
  maxFileBytes: 1024 * 1024,
  maxTotalBytes: 128 * 1024 * 1024,
  maxDepth: 24,
  maxObligations: 4_000,
  maxSitesPerFile: 1_000,
} as const
export const DATA_ACCESS_OBLIGATION_SCAN_ENV_KEYS = {
  maxFiles: 'KOVO_DAO_MAX_FILES',
  maxTotalBytes: 'KOVO_DAO_MAX_TOTAL_BYTES',
  maxObligations: 'KOVO_DAO_MAX_OBLIGATIONS',
} as const

// ---- v10 P3: Polyglot policy-model extractor ceilings (repo-root walk + rule / lead / premise / resource caps) ----

/**
 * The policy extractor reuses the bounded, secret-free repo source walk (`buildRepoSourceIndex`), so its walk ceilings
 * (`maxFiles`, `maxTotalBytes`) fall back to the resolved `KOVO_DAO_*` obligation-scan caps when no `KOVO_POLICY_*`
 * override is set (one operator knob widens both passes on large monorepos). The model caps bound the in-memory
 * policy model; hitting any of them sets `PolicyModel.truncated` (never silent). `maxGuardLevelLeads` bounds the
 * in-memory weak-guard tier leads separately from the LLM-facing `maxLeads` (`missingGuardLeads` -> `policyLeads`).
 */
export const POLICY_MODEL_SCAN_DEFAULTS = {
  maxFiles: DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS.maxFiles,
  maxTotalBytes: DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS.maxTotalBytes,
  maxRules: 5_000,
  maxLeads: 200,
  maxPremises: 1_000,
  maxResources: 1_000,
  maxGuardLevelLeads: 2_000,
} as const
export const POLICY_MODEL_SCAN_HARD_CEILINGS = {
  maxFiles: DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS.maxFiles,
  maxTotalBytes: DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS.maxTotalBytes,
  maxRules: 50_000,
  maxLeads: 2_000,
  maxPremises: 10_000,
  maxResources: 10_000,
  maxGuardLevelLeads: 20_000,
} as const
export const POLICY_MODEL_SCAN_ENV_KEYS = {
  maxFiles: 'KOVO_POLICY_MAX_FILES',
  maxTotalBytes: 'KOVO_POLICY_MAX_TOTAL_BYTES',
  maxRules: 'KOVO_POLICY_MAX_RULES',
  maxLeads: 'KOVO_POLICY_MAX_LEADS',
  maxPremises: 'KOVO_POLICY_MAX_PREMISES',
  maxResources: 'KOVO_POLICY_MAX_RESOURCES',
  maxGuardLevelLeads: 'KOVO_POLICY_MAX_GUARD_LEVEL_LEADS',
} as const

// ---- C61: Polyglot tree-sitter (WebAssembly) parse ceilings (per worker call / per isolate; OOM / wall-clock) ----

/**
 * Physical ceilings of the `wasm-parse` untrusted-compute lane (`core/ports/runtime-discovery.ts`). The runtime pool
 * sizes that lane from this table: `callTimeoutMs` is the lane's default wall-clock deadline per worker call (overrun
 * terminates the isolate) and `maxBatchBytes` its payload ceiling. `maxFileBytes` bounds one source file handed to a
 * grammar; a file over it lowers to `UnparsedSyntaxFile { reason: 'budget_exceeded' }` with
 * `budgetId: 'POLYGLOT_PARSE_BUDGETS.maxFileBytes'` (every budget id is `POLYGLOT_PARSE_BUDGETS.<key>`).
 * WebAssembly linear memory only grows and sits outside V8 `resourceLimits`, so `wasmRecycleBytes` is the ceiling at
 * which the caller tears the lane's isolates down (`ComputeWorkerTeardownReason.kind === 'wasm_memory_recycle'`,
 * carrying `limitBytes` + `observedBytes` telemetry); the next call respawns a fresh isolate.
 */
export const POLYGLOT_PARSE_BUDGETS = Object.freeze({
  // kovo-cap: physical:POLYGLOT_PARSE_CALL_DEADLINE — one worker call (a parse batch); overrun terminates the isolate.
  callTimeoutMs: 10_000,
  // kovo-cap: physical:POLYGLOT_PARSE_WASM_OOM_GUARD — WebAssembly linear memory per isolate before teardown.
  wasmRecycleBytes: 256 * 1024 * 1024,
  // kovo-cap: physical:POLYGLOT_PARSE_PAYLOAD_OOM_GUARD — structured-clone payload of one worker call.
  maxBatchBytes: 8 * 1024 * 1024,
  // kovo-cap: physical:POLYGLOT_PARSE_FILE_OOM_GUARD — one source file handed to a grammar.
  maxFileBytes: 1024 * 1024,
} as const)

/** Registered budget identifier carried by `budget_exceeded` syntax files and wasm recycle telemetry. */
export type PolyglotParseBudgetId = `POLYGLOT_PARSE_BUDGETS.${keyof typeof POLYGLOT_PARSE_BUDGETS}`

type BudgetEnv = Readonly<Record<string, string | undefined>>

export type DataAccessObligationScanInput = {
  readonly overrides?: Partial<DataAccessObligationScanBudgets>
  readonly env?: BudgetEnv
}

export type PolicyModelScanInput = {
  readonly overrides?: PolicyModelScanOverrides
  readonly env?: BudgetEnv
}

export interface DataAccessObligationScanBudgets {
  readonly maxFiles: number
  readonly maxFileBytes: number
  readonly maxTotalBytes: number
  readonly maxDepth: number
  readonly maxObligations: number
  readonly maxSitesPerFile: number
}

/** Resolve the obligation scan ceilings: explicit > `KOVO_DAO_*` env > default, each clamped to its hard ceiling. */
export function resolveDataAccessObligationScanBudgets(
  input: DataAccessObligationScanInput = {},
): DataAccessObligationScanBudgets {
  const env = input.env ?? defaultRuntimeEnv().env,
    o = input.overrides ?? {},
    d = DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS,
    h = DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS
  const k = DATA_ACCESS_OBLIGATION_SCAN_ENV_KEYS
  return {
    maxFiles: resolveBoundedBudgetCap(o.maxFiles, k.maxFiles, d.maxFiles, h.maxFiles, env),
    maxFileBytes: clampBoundedInt(o.maxFileBytes ?? d.maxFileBytes, h.maxFileBytes),
    maxTotalBytes: resolveBoundedBudgetCap(
      o.maxTotalBytes,
      k.maxTotalBytes,
      d.maxTotalBytes,
      h.maxTotalBytes,
      env,
    ),
    maxDepth: clampBoundedInt(o.maxDepth ?? d.maxDepth, h.maxDepth),
    maxObligations: resolveBoundedBudgetCap(
      o.maxObligations,
      k.maxObligations,
      d.maxObligations,
      h.maxObligations,
      env,
    ),
    maxSitesPerFile: clampBoundedInt(o.maxSitesPerFile ?? d.maxSitesPerFile, h.maxSitesPerFile),
  }
}

export interface PolicyModelScanBudget {
  /** Repo source walk ceilings handed to `buildRepoSourceIndex` (shared shape with the obligation scan). */
  readonly walk: DataAccessObligationScanBudgets
  readonly maxRules: number
  readonly maxLeads: number
  readonly maxPremises: number
  readonly maxResources: number
  /** Weak-guard tier leads (`PolicyModel.guardLevelLeads`), ranked sibling-bearing files first before this cap. */
  readonly maxGuardLevelLeads: number
}
export type PolicyModelScanOverrides = Partial<
  Pick<
    PolicyModelScanBudget,
    'maxRules' | 'maxLeads' | 'maxPremises' | 'maxResources' | 'maxGuardLevelLeads'
  > &
    Pick<DataAccessObligationScanBudgets, 'maxFiles' | 'maxTotalBytes'>
>

/**
 * Resolve the policy-model ceilings: explicit > `KOVO_POLICY_*` env > fallback, each clamped to `[1, hardCeiling]`.
 * Walk fallbacks are the resolved `KOVO_DAO_*` caps; model-cap fallbacks are `POLICY_MODEL_SCAN_DEFAULTS`.
 */
export function resolvePolicyModelScanBudget(
  input: PolicyModelScanInput = {},
): PolicyModelScanBudget {
  const env = input.env ?? defaultRuntimeEnv().env,
    o = input.overrides ?? {},
    d = POLICY_MODEL_SCAN_DEFAULTS,
    h = POLICY_MODEL_SCAN_HARD_CEILINGS
  const k = POLICY_MODEL_SCAN_ENV_KEYS,
    dao = resolveDataAccessObligationScanBudgets({ env })
  return {
    walk: {
      ...dao,
      maxFiles: resolveBoundedBudgetCap(o.maxFiles, k.maxFiles, dao.maxFiles, h.maxFiles, env),
      maxTotalBytes: resolveBoundedBudgetCap(
        o.maxTotalBytes,
        k.maxTotalBytes,
        dao.maxTotalBytes,
        h.maxTotalBytes,
        env,
      ),
    },
    maxRules: resolveBoundedBudgetCap(o.maxRules, k.maxRules, d.maxRules, h.maxRules, env),
    maxLeads: resolveBoundedBudgetCap(o.maxLeads, k.maxLeads, d.maxLeads, h.maxLeads, env),
    maxPremises: resolveBoundedBudgetCap(
      o.maxPremises,
      k.maxPremises,
      d.maxPremises,
      h.maxPremises,
      env,
    ),
    maxResources: resolveBoundedBudgetCap(
      o.maxResources,
      k.maxResources,
      d.maxResources,
      h.maxResources,
      env,
    ),
    maxGuardLevelLeads: resolveBoundedBudgetCap(
      o.maxGuardLevelLeads,
      k.maxGuardLevelLeads,
      d.maxGuardLevelLeads,
      h.maxGuardLevelLeads,
      env,
    ),
  }
}

/**
 * Physical disk / agent-read ceiling of the Track d `/kovo-shared/entrypoint-sink-index.jsonl` doc (4 MiB, the
 * run-shared plane's per-doc bound). `discovery/surface-entrypoint-sink-index.ts`
 * drops rows past it in sorted order and counts them in a `truncated` trailer row (`droppedRows` telemetry).
 */
// kovo-cap: physical:ENTRYPOINT_SINK_INDEX_DOC_OOM_GUARD
export const ENTRYPOINT_SINK_INDEX_MAX_BYTES = 4 * 1024 * 1024

/**
 * Physical agent-read ceiling of the Turn-0 `/kovo-shared/ast-guard-asymmetry.txt` doc (12 KiB): the structural
 * sibling-guard asymmetry projection of the entrypoint-sink index (`discovery/audit/cam-guard-asymmetry-map.ts`),
 * which renders whole controller groups most-guarded first and counts the groups past it in a trailer line and in its
 * publication result (`workspace.ast_guard_asymmetry.omitted_controllers`).
 */
// kovo-cap: physical:AST_GUARD_ASYMMETRY_DOC_READ_GUARD
export const AST_GUARD_ASYMMETRY_MAX_BYTES = 12 * 1024
