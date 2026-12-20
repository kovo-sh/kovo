/**
 * White-box repo-walk ceilings (v10). This module owns the bounded repo source walk budget table and its resolver;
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

type BudgetEnv = Readonly<Record<string, string | undefined>>

export type DataAccessObligationScanInput = {
  readonly overrides?: Partial<DataAccessObligationScanBudgets>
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
