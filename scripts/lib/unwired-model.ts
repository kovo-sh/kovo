/**
 * Shared vocabulary of the unwired-export ratchet (`scripts/check-unwired.ts`): finding, baseline and report types, the
 * hard-coded entrypoint / zone lists, and the move-ledger-aware path predicates every analysis uses.
 */
import { expandKeyAliases, expandPathAliases, type PathMoveLedger } from './path-aliases.ts'

export interface KeepUnwiredEntry {
  key: string
  disposition: 'keep-unwired'
  ticket: string
  reason: string
}

export interface TicketedBaselineAddition {
  key: string
  owner: string
  ticket: string
  expires: string
}

export interface StaleKeepUnwiredEntry {
  key: string
  status: 'wired_externally' | 'wired_internally' | 'deleted'
}

export interface UnwiredBaseline {
  version: 1
  allowedCycles: string[]
  keepUnwired: KeepUnwiredEntry[]
  baselinedExports: string[]
  ticketedAdditions?: TicketedBaselineAddition[]
}

export interface UnwiredExportFinding {
  key: string
  file: string
  symbol: string
  kind: 'test_only' | 'unreferenced'
  usedInternallyInModule: boolean
  testImporters: string[]
}

export interface ReachabilitySummary {
  /** Number of declared production entrypoint files seeded for the reachability walk. */
  entrypoints: number
  /** Server value exports reachable via value references from declared production entrypoints. */
  reachable: number
  /** Server value exports unreachable from production entrypoints, imported only by tests. */
  testOnly: number
  /** Server value exports unreachable from both production entrypoints and tests. */
  unreachable: number
  /** Sorted keys (`<file>::<symbol>`) classified as test-only by the reachability walk. */
  testOnlyKeys: string[]
  /** Sorted keys (`<file>::<symbol>`) classified as unreachable by the reachability walk. */
  unreachableKeys: string[]
}

export interface UnwiredCheckResult {
  ok: boolean
  rootDir: string
  filesScanned: number
  cycles: string[]
  newCycles: string[]
  fixedCycles: string[]
  proofKernelCyclePresent: boolean
  /** Proof-kernel cycle-pin files with no ledger alias present in the scanned tree (silent-pin guard). */
  missingCyclePins: string[]
  /** Ledger-recorded pure re-export shim files (excluded from unwired-export findings). */
  ledgerShims: string[]
  totalServerValueExports: number
  wiredExportCount: number
  ownModuleOnlyExportCount: number
  unwiredExports: UnwiredExportFinding[]
  newUnwiredExports: UnwiredExportFinding[]
  resolvedBaselineExports: string[]
  invalidKeepUnwired: string[]
  staleKeepUnwired: StaleKeepUnwiredEntry[]
  invalidTicketedAdditions: string[]
  /** Repeated baseline entries (a set-merged generated JSON refuses them on every structural merge). */
  duplicateBaselineEntries: string[]
  /** Production-entrypoint value-reference reachability walk summary (R3-09; warn-only during rollout). */
  reachability: ReachabilitySummary
  /** T2 active-engine module reachability (new unreachable active-zone modules fail; stale baseline entries NOTE). */
  activeEngine: ActiveEngineReachabilitySummary
  durationMs: number
}

export const TEST_FILE_RE = /(?:^|\/)(?:tests?|__tests__)\/|(?:\.test|\.spec)\.[^./\\]+$/i

/**
 * Known precision-sensitive / gate-tracked unwired primitives preserved across baseline refreshes.
 * These MUST NEVER be rushed live without their measured-gate ticket.
 */
export const DEFAULT_KEEP_UNWIRED: readonly KeepUnwiredEntry[] = [
  {
    key: 'src/server/core/scope/policy.ts::signScopeManifest',
    disposition: 'keep-unwired',
    ticket: 'MEASURED-GATE-SIGNED-SCOPE',
    reason:
      'Precision-sensitive signed-scope manifest signing; keep unwired until measured-gate ticket lands.',
  },
  {
    key: 'src/server/core/scope/policy.ts::evaluateSignedScopeRequest',
    disposition: 'keep-unwired',
    ticket: 'MEASURED-GATE-SIGNED-SCOPE',
    reason:
      'Precision-sensitive signed-scope request enforcement; keep unwired until measured-gate ticket lands.',
  },
]

/** Exact-path production entrypoint files (resolved through move-ledger aliases). */
export const PRODUCTION_ENTRYPOINT_FILES: readonly string[] = ['src/server.ts', 'src/actions.ts']
/**
 * Additional exact-path reachability-walk entrypoints: the client bundle roots, and the lab copy gate, which Docker
 * starts by path (`packages/cli/assets/docker-compose-copies.yml`) and which starts `serve.ts` in a second process.
 */
export const REACHABILITY_ENTRYPOINT_FILES: readonly string[] = [
  'src/router.tsx',
  'src/client.tsx',
  'src/server/runtime/lab-copy-gate/main.ts',
  'src/server/runtime/lab-copy-gate/serve.ts',
]
/** Hard-coded reachability root symbols (`<file>::<symbol>`), resolved through move-ledger aliases. */
export const REACHABILITY_ROOT_SYMBOLS: readonly string[] = ['src/server/execution.ts::Execution']
/**
 * T2 active-engine reachability (Test-Suite v2 Move 4): every non-test, value-bearing module under these zones must be
 * reachable from a PRODUCT entrypoint without transiting a {@link LEGACY_ENGINE_MODULES} file. Directory zones end in `/`.
 */
export const ACTIVE_ENGINE_ZONES: readonly string[] = [
  'src/server/engine/',
  'src/server/execution.ts',
  'src/server/protocol/',
]
/** Legacy modules that do NOT confer active-engine reachability: the walk reaches them but never follows their imports. */
export const LEGACY_ENGINE_MODULES: readonly string[] = [
  'src/server/discovery/providers/phase0-recon.ts',
]
/**
 * Product entrypoints seeding the active-engine walk: the exact-path server / client roots plus `src/routes/**` and
 * `worker/**`, and only these product CLI scripts (benchmark / gate scripts under `scripts/` never make a module live).
 */
export const ACTIVE_ENGINE_PRODUCT_SCRIPTS: readonly string[] = [
  'scripts/cli.ts',
  'scripts/serve.ts',
]
/**
 * Shrink-only ratchet: active-zone modules that are unreachable from product entrypoints today (reached only through a
 * legacy module, tests, or scripts). A NEW unreachable active-zone module fails the check; once one of these is wired
 * (or deleted) the check prints a prune NOTE — remove it here in the same change.
 */
export const ACTIVE_ENGINE_UNREACHABLE_BASELINE: readonly string[] = []
/** Proof-kernel files that must never share a runtime import cycle (resolved through ledger aliases). */
export const PROOF_KERNEL_CYCLE_PIN: readonly [string, string] = [
  'src/server/composite-receipt.ts',
  'src/server/terminal-oracle-registry.ts',
]

export function aliasSetOf(paths: readonly string[], ledger: PathMoveLedger): Set<string> {
  const out = new Set<string>()
  for (const p of paths) for (const a of expandPathAliases(p, ledger)) out.add(a)
  return out
}

/** Alias-aware set membership for `<file>::<symbol>` keys (identity with an empty ledger). */
export function hasAliasedKey(
  set: ReadonlySet<string>,
  key: string,
  ledger: PathMoveLedger,
): boolean {
  if (set.has(key)) return true
  if (ledger.moves.length === 0) return false
  return expandKeyAliases(key, ledger).some(k => set.has(k))
}

export function isProductionEntrypoint(relPath: string, entryFiles: ReadonlySet<string>): boolean {
  if (TEST_FILE_RE.test(relPath)) return false
  return (
    entryFiles.has(relPath) ||
    relPath.startsWith('src/routes/') ||
    relPath.startsWith('scripts/') ||
    relPath.startsWith('worker/') ||
    relPath.startsWith('tools/')
  )
}

export function isReachabilityEntrypoint(
  relPath: string,
  entryFiles: ReadonlySet<string>,
  extraFiles: ReadonlySet<string>,
): boolean {
  if (TEST_FILE_RE.test(relPath)) return false
  return isProductionEntrypoint(relPath, entryFiles) || extraFiles.has(relPath)
}

export type ActiveEngineUnreachableReason = 'legacy_only' | 'test_only' | 'scripts_only' | 'orphan'
export interface ActiveEngineUnreachableModule {
  file: string
  reason: ActiveEngineUnreachableReason
  importers: string[]
}
export interface ActiveEngineReachabilitySummary {
  zones: string[]
  legacyModules: string[]
  /** Product entrypoint files that seeded the walk. */
  entrypoints: number
  /** Value-bearing, non-test active-zone modules considered. */
  activeModules: number
  reachable: number
  unreachable: ActiveEngineUnreachableModule[]
  /** Unreachable modules NOT in the ratchet baseline (fail). */
  newUnreachable: ActiveEngineUnreachableModule[]
  /** Baseline entries now reachable or deleted (prune NOTE; shrink-only ratchet). */
  staleBaseline: string[]
}
