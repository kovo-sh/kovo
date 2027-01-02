#!/usr/bin/env node
/**
 * Unwired-Export & Runtime Import-Cycle Ratchet (CQ-11).
 *
 * Zero-network, dependency-light static check powered by the local TypeScript compiler API:
 *   1. Runtime (value-level) import cycle check over `src/**` (excluding tests):
 *      - Fails on any NEW cycle not baselined in `scripts/unwired-baseline.json`.
 *      - Explicitly verifies zero cycles between `composite-receipt.ts` and `terminal-oracle-registry.ts`.
 *   2. Unwired / test-only value export ratchet over `src/server/**`:
 *      - Finds declared value exports in `src/server/**` with zero external non-test callers
 *        (resolving direct imports and transitive re-exports across `src/`, `scripts/`, `worker/`, `tools/`).
 *      - Orphan-chain closure: imports made by a `src/server/**` module with no production consumer of its own
 *        (and not side-effect / dynamically loaded) never wire their targets, so baselining an orphan entry
 *        point cannot hide the primitives reachable only through it.
 *      - Drops own-module-only noise (`usedInternallyInModule: true`, i.e. exports called internally
 *        by a production-consumed module) from the unwired metric so only true cross-module dead
 *        primitives are counted.
 *      - Allows explicit `keep-unwired` entries with a measured-gate ticket + reason so
 *        precision-sensitive primitives are never rushed live,
 *        and notes stale `keep-unwired` entries once wired internally/externally or deleted.
 *      - Fails on any NEW un-baselined / un-annotated unwired value export. Resolved baseline entries
 *        (`resolvedBaselineExports`, stale `keep-unwired`) only print a prune NOTE: a branch that wires a baselined
 *        export never fails (or conflicts on the baseline) for it; `--write-baseline` prunes them.
 *      - `--write-baseline` is **removal-only** by default (monotone ratchet): refuses to add new
 *        entries unless `--allow-add-with-ticket` supplies per-entry `{ owner, ticket, expires }`.
 *      - Base-relative (`KOVO_GATE_BASE_REF`, `scripts/lib/ratchet-base-compare.ts`): the committed baseline may not
 *        add a runtime cycle the base tree does not hold (`scripts/lib/unwired-cycle-baseline.ts`), nor a
 *        `baselinedExports` key without a `ticketedAdditions` entry, relative to the base ref's baseline, so
 *        hand-appending keys in the same diff cannot circumvent the removal-only writer; a new
 *        `keepUnwired` row, or a new / widened (later `expires`, swapped `ticket`) `ticketedAdditions` row, needs an
 *        `Allow-unwired-ticket: <ticket>` commit trailer (`scripts/lib/unwired-ticket-gate.mts`).
 *   2c. Move-ledger alias resolution (W0-A, `scripts/path-moves.json` via `scripts/lib/path-aliases.ts`):
 *      - `baselinedExports` / `keepUnwired` / `ticketedAdditions` keys, runtime-cycle baselines, the
 *        proof-kernel cycle pin, and hard-coded entrypoint roots resolve through ledger aliases, so a
 *        ledger-recorded move never shows up as a new unwired export, stale baseline, or new cycle.
 *      - Ledger-recorded pure re-export shims (`isPureReexportShim`) never contribute unwired exports,
 *        and are collapsed onto their canonical target when cycles are compared against the baseline.
 *   2d. Active-engine reachability (T2, Test-Suite v2 Move 4):
 *      - Every value-bearing, non-test module under `ACTIVE_ENGINE_ZONES` (`src/server/engine/`, `src/server/execution.ts`,
 *        `src/server/protocol/`) must be reachable from a PRODUCT entrypoint over runtime
 *        static + dynamic imports WITHOUT transiting a `LEGACY_ENGINE_MODULES` file (`phase0-recon.ts`); imports from
 *        tests or benchmark scripts never make a module live.
 *      - Fails on any NEW unreachable active-zone module not in the shrink-only `ACTIVE_ENGINE_UNREACHABLE_BASELINE`;
 *        baseline entries that became reachable (or were deleted) print a prune NOTE.
 *
 *   2e. Live parts (`scripts/lib/check-unwired-capability-ports.ts`): fails on a field of a `src/server/**` type that holds a
 *      function (a port, journal, sensor or callback) when product code fills it and never reads it, or reads it and never
 *      fills it (also under `--prod-only`). Its exceptions are removal-only. A plain field of what an asynchronous member of
 *      such a type answers fails when product code never reads it; that has no exceptions.
 *
 * This file keeps the scan, `--prod-only`, the monotone baseline writer and the CLI. Siblings in `scripts/lib/`:
 * `unwired-model.ts` (types, entrypoint lists), `unwired-import-cycles.ts`, `unwired-reachability.ts`, and
 * `unwired-ratchet.ts` (baseline loading and comparison).
 *
 * Usage:
 *   node scripts/check-unwired.ts                   # enforce ratchet (exit 0 PASS / exit 1 FAIL)
 *   node scripts/check-unwired.ts --json            # print machine-readable JSON summary
 *   node scripts/check-unwired.ts --prod-only [--json] [--fail-on-test-only]  # report src/ exports/files imported ONLY by tests
 *   node scripts/check-unwired.ts --write-baseline  # removal-only prune of scripts/unwired-baseline.json
 *   node scripts/check-unwired.ts --write-baseline --allow-add-with-ticket --owner <o> --ticket <t> --expires <YYYY-MM-DD>
 */
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  expandKeyAliases,
  expandPathAliases,
  isKovoRepoRoot,
  isPureReexportShim,
  loadLiveShimPooling,
  loadRepoMoveLedger,
} from './lib/path-aliases.ts'
import type { PathMoveLedger } from './lib/path-aliases.ts'
import {
  checkRepoLiveParts,
  type LivePartReport,
  renderLivePartFinding,
  renderOutdatedException,
} from './lib/check-unwired-capability-ports.ts'
import { enforceBaseRatchet } from './lib/ratchet-base-compare.ts'
import type { StaticCheckContext } from './lib/static-program-cache.mts'
import { cyclesOfBaseTree, shrinkOnlyAllowedCycles } from './lib/unwired-cycle-baseline.ts'
import { canonicalizeCycle, cycleNodes, findRuntimeImportCycles } from './lib/unwired-import-cycles.ts'
import {
  aliasSetOf,
  DEFAULT_KEEP_UNWIRED,
  hasAliasedKey,
  isProductionEntrypoint,
  PRODUCTION_ENTRYPOINT_FILES,
  PROOF_KERNEL_CYCLE_PIN,
  TEST_FILE_RE,
  type StaleKeepUnwiredEntry,
  type TicketedBaselineAddition,
  type UnwiredBaseline,
  type UnwiredCheckResult,
} from './lib/unwired-model.ts'
import { createUnwiredParser, type ParsedFileInfo, toRelPosix } from './lib/unwired-parse-cache.ts'
import {
  buildBaselineFromResult,
  findDuplicateBaselineEntries,
  isValidIsoDate,
  loadUnwiredBaseline,
  type NewTicketGate,
  parseUnwiredBaseline,
  raisedUnwiredBaseline,
  todayIsoDate,
} from './lib/unwired-ratchet.ts'
import { analyzeActiveEngineReachability, analyzeProductionReachability, analyzeUnwiredExports } from './lib/unwired-reachability.ts'
import { allowedUnwiredTickets } from './lib/unwired-ticket-gate.mts'

export { canonicalizeCycle, findRuntimeImportCycles } from './lib/unwired-import-cycles.ts'
export {
  ACTIVE_ENGINE_PRODUCT_SCRIPTS,
  ACTIVE_ENGINE_UNREACHABLE_BASELINE,
  ACTIVE_ENGINE_ZONES,
  DEFAULT_KEEP_UNWIRED,
  LEGACY_ENGINE_MODULES,
  PRODUCTION_ENTRYPOINT_FILES,
  PROOF_KERNEL_CYCLE_PIN,
  REACHABILITY_ENTRYPOINT_FILES,
  REACHABILITY_ROOT_SYMBOLS,
} from './lib/unwired-model.ts'
export type {
  ActiveEngineReachabilitySummary,
  ActiveEngineUnreachableModule,
  ActiveEngineUnreachableReason,
  KeepUnwiredEntry,
  ReachabilitySummary,
  StaleKeepUnwiredEntry,
  TicketedBaselineAddition,
  UnwiredBaseline,
  UnwiredCheckResult,
  UnwiredExportFinding,
} from './lib/unwired-model.ts'
export { buildBaselineFromResult, loadUnwiredBaseline, raisedUnwiredBaseline } from './lib/unwired-ratchet.ts'
export type { NewTicketGate } from './lib/unwired-ratchet.ts'
export { analyzeActiveEngineReachability, analyzeProductionReachability } from './lib/unwired-reachability.ts'

const EXCLUDED_DIRS = new Set(['node_modules', '.git', 'dist', '.output', '.nitro', '.vinxi', '.tanstack', 'coverage'])
const TS_EXT_RE = /\.(?:ts|tsx|mts|cts)$/i

function collectTsFiles(rootDir: string, relDirs: readonly string[]): string[] {
  const out: string[] = []
  const walk = (absDir: string) => {
    if (!existsSync(absDir)) return
    const entries = readdirSync(absDir, { withFileTypes: true })
    entries.sort((a, b) => a.name.localeCompare(b.name))
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue
      const full = join(absDir, entry.name)
      if (entry.isDirectory()) {
        if (EXCLUDED_DIRS.has(entry.name)) continue
        walk(full)
      } else if (entry.isFile() && TS_EXT_RE.test(entry.name) && !entry.name.endsWith('.d.ts')) {
        out.push(toRelPosix(rootDir, full))
      }
    }
  }
  for (const rel of relDirs) {
    const abs = join(rootDir, rel)
    if (!existsSync(abs)) continue
    const st = statSync(abs)
    if (st.isFile()) out.push(toRelPosix(rootDir, abs))
    else if (st.isDirectory()) walk(abs)
  }
  return out
}

/** Parse every scanned TS file through the content-hash parse cache (one path for the gate and `--prod-only`). */
function parseRepoFiles(rootDir: string, entryFiles: ReadonlySet<string>): Map<string, ParsedFileInfo> {
  const parser = createUnwiredParser(rootDir)
  const files = new Map<string, ParsedFileInfo>()
  for (const rel of collectTsFiles(rootDir, ['src', 'scripts', 'worker', 'tools', 'tests'])) {
    files.set(rel, parser.parse(rel, TEST_FILE_RE.test(rel), isProductionEntrypoint(rel, entryFiles)))
  }
  parser.finish()
  return files
}

export function runUnwiredCheck(options: {
  rootDir?: string
  baselinePath?: string
  baseline?: UnwiredBaseline
  now?: string
  /** Move-ledger override (default: `loadRepoMoveLedger(rootDir)`; fails closed when malformed). */
  moveLedger?: PathMoveLedger
  /** Fail when a proof-kernel cycle-pin file has no ledger alias in the tree (default: owning repo only). */
  requireCyclePins?: boolean
  /** Active-engine unreachable ratchet baseline override (default: `ACTIVE_ENGINE_UNREACHABLE_BASELINE`). */
  activeEngineBaseline?: readonly string[]
} = {}): UnwiredCheckResult {
  const started = Date.now()
  const rootDir = resolve(options.rootDir ?? join(dirname(fileURLToPath(import.meta.url)), '..'))
  const baselinePath = options.baselinePath ?? join(rootDir, 'scripts/unwired-baseline.json')
  const baseline = options.baseline ?? loadUnwiredBaseline(baselinePath)
  const nowDate = options.now ?? todayIsoDate()
  const ledger = options.moveLedger ?? loadRepoMoveLedger(rootDir)
  const entryFiles = aliasSetOf(PRODUCTION_ENTRYPOINT_FILES, ledger)

  const parsedFiles = parseRepoFiles(rootDir, entryFiles)

  // Ledger-recorded `from` paths that are still present as pure re-export compatibility shims.
  const ledgerShims = new Set<string>()
  for (const move of ledger.moves) {
    if (parsedFiles.has(move.from) && isPureReexportShim(join(rootDir, move.from))) ledgerShims.add(move.from)
  }

  // 1. Runtime import cycles (compared through ledger canonicalization; shims collapse onto targets)
  const cycles = findRuntimeImportCycles(parsedFiles)
  const pooling = loadLiveShimPooling(rootDir, ledger)
  const canon = (c: string) => canonicalizeCycle(c, ledger, pooling)
  const allowedCycleSet = new Set(baseline.allowedCycles.map(canon))
  const currentCycleSet = new Set(cycles.map(canon))
  const newCycles = cycles.filter(c => !allowedCycleSet.has(canon(c)))
  const fixedCycles = baseline.allowedCycles.filter(c => !currentCycleSet.has(canon(c)))
  const [pinA, pinB] = PROOF_KERNEL_CYCLE_PIN.map(p => new Set(expandPathAliases(p, ledger))) as [Set<string>, Set<string>]
  const proofKernelCyclePresent = cycles.some(c => {
    const nodes = cycleNodes(c)
    return nodes.some(n => pinA.has(n)) && nodes.some(n => pinB.has(n))
  })
  const requireCyclePins = options.requireCyclePins ?? isKovoRepoRoot(rootDir)
  const missingCyclePins = requireCyclePins
    ? PROOF_KERNEL_CYCLE_PIN.filter(p => !expandPathAliases(p, ledger).some(a => parsedFiles.has(a)))
    : []

  // 2. Unwired / test-only value exports (with own-module noise filtered out)
  const {
    totalServerValueExports,
    wiredKeys,
    ownModuleUsedKeys,
    unwired: unwiredAll,
    testImportersByKey,
  } = analyzeUnwiredExports(parsedFiles)
  const unwired = ledgerShims.size > 0 ? unwiredAll.filter(u => !ledgerShims.has(u.file)) : unwiredAll
  const unwiredKeySet = new Set(unwired.map(u => u.key))

  // 2b. Production-entrypoint reachability walk (R3-09; warn-only during rollout batch)
  const reachability = analyzeProductionReachability(parsedFiles, testImportersByKey, ledger)

  // 2d. T2 active-engine reachability (legacy / test / script importers never make an active-zone module live)
  const activeEngine = analyzeActiveEngineReachability(parsedFiles, {
    ledger,
    ...(options.activeEngineBaseline ? { baseline: options.activeEngineBaseline } : {}),
  })

  const invalidKeepUnwired: string[] = []
  const staleKeepUnwired: StaleKeepUnwiredEntry[] = []
  const keepSet = new Set<string>()
  for (const entry of baseline.keepUnwired) {
    if (entry.disposition !== 'keep-unwired' || !entry.ticket?.trim() || !entry.reason?.trim()) {
      invalidKeepUnwired.push(entry.key)
    } else {
      keepSet.add(entry.key)
    }
    if (!hasAliasedKey(unwiredKeySet, entry.key, ledger)) {
      const status: StaleKeepUnwiredEntry['status'] = hasAliasedKey(wiredKeys, entry.key, ledger)
        ? 'wired_externally'
        : hasAliasedKey(ownModuleUsedKeys, entry.key, ledger)
          ? 'wired_internally'
          : 'deleted'
      staleKeepUnwired.push({ key: entry.key, status })
    }
  }
  const baselinedSet = new Set(baseline.baselinedExports)

  const newUnwiredExports = unwired.filter(
    u => !hasAliasedKey(keepSet, u.key, ledger) && !hasAliasedKey(baselinedSet, u.key, ledger),
  )
  const resolvedBaselineExports = baseline.baselinedExports.filter(k => !hasAliasedKey(unwiredKeySet, k, ledger))

  // Validate ticketed additions metadata (if present).
  const invalidTicketedAdditions: string[] = []
  for (const ta of baseline.ticketedAdditions ?? []) {
    if (!ta.key?.trim() || !ta.owner?.trim() || !ta.ticket?.trim() || !isValidIsoDate(ta.expires ?? '')) {
      invalidTicketedAdditions.push(`${ta.key || '(missing key)'}: requires non-empty owner, ticket, and YYYY-MM-DD expires`)
    } else if (ta.expires < nowDate) {
      invalidTicketedAdditions.push(`${ta.key}: expired on ${ta.expires} (owner=${ta.owner}, ticket=${ta.ticket})`)
    }
  }

  const duplicateBaselineEntries = findDuplicateBaselineEntries(baseline)

  // Resolved baseline entries (resolvedBaselineExports, staleKeepUnwired) are prune NOTEs, never failures.
  const ok =
    !proofKernelCyclePresent
    && missingCyclePins.length === 0
    && newCycles.length === 0
    && newUnwiredExports.length === 0
    && invalidKeepUnwired.length === 0
    && invalidTicketedAdditions.length === 0
    && duplicateBaselineEntries.length === 0
    && activeEngine.newUnreachable.length === 0

  return {
    ok,
    rootDir,
    filesScanned: parsedFiles.size,
    cycles,
    newCycles,
    fixedCycles,
    proofKernelCyclePresent,
    missingCyclePins,
    ledgerShims: [...ledgerShims].sort(),
    totalServerValueExports,
    wiredExportCount: wiredKeys.size,
    ownModuleOnlyExportCount: ownModuleUsedKeys.size,
    unwiredExports: unwired,
    newUnwiredExports,
    resolvedBaselineExports,
    invalidKeepUnwired,
    staleKeepUnwired,
    invalidTicketedAdditions,
    duplicateBaselineEntries,
    reachability,
    activeEngine,
    durationMs: Date.now() - started,
  }
}

export interface UpdateBaselineOptions {
  rootDir: string
  baselinePath: string
  allowAddWithTicket?: boolean
  defaultTicketMeta?: { owner: string; ticket: string; expires: string } | null
  now?: string
  /** Move-ledger override (default: `loadRepoMoveLedger(rootDir)`). */
  moveLedger?: PathMoveLedger
}

export interface UpdateBaselineResult {
  ok: boolean
  wrote: boolean
  addedExports: string[]
  addedCycles: string[]
  removedExports: string[]
  removedKeepUnwired: string[]
  baseline: UnwiredBaseline | null
  error?: string
}

/**
 * Monotone baseline writer (R2-03):
 * - Default mode is REMOVAL-ONLY: prunes resolved exports, fixed cycles, and stale keepUnwired
 *   entries, and REFUSES to add any new unwired exports or cycles.
 * - With `allowAddWithTicket: true`, new unwired exports are allowed ONLY when every added key
 *   carries valid `{ owner, ticket, expires }` metadata (non-empty owner/ticket, valid future/current
 *   YYYY-MM-DD expiry). New runtime import cycles are always refused.
 */
export function updateBaselineMonotone(opts: UpdateBaselineOptions): UpdateBaselineResult {
  const nowDate = opts.now ?? todayIsoDate()
  const ledger = opts.moveLedger ?? loadRepoMoveLedger(opts.rootDir)
  const existing: UnwiredBaseline = existsSync(opts.baselinePath)
    ? loadUnwiredBaseline(opts.baselinePath)
    : { version: 1, allowedCycles: [], keepUnwired: [...DEFAULT_KEEP_UNWIRED], baselinedExports: [] }
  const mergedKeepRaw = existing.keepUnwired.length > 0 ? existing.keepUnwired : [...DEFAULT_KEEP_UNWIRED]
  const scan = runUnwiredCheck({
    rootDir: opts.rootDir,
    baseline: { version: 1, allowedCycles: [], keepUnwired: [...mergedKeepRaw], baselinedExports: [] },
    now: nowDate,
    moveLedger: ledger,
  })
  // Re-key ledger-moved entries onto the current path so a move never drops or re-adds them.
  const scanUnwiredKeys = scan.unwiredExports.map(u => u.key)
  const rekey = (key: string): string => {
    if (ledger.moves.length === 0) return key
    const variants = new Set(expandKeyAliases(key, ledger))
    return scanUnwiredKeys.find(k => variants.has(k)) ?? key
  }
  const mergedKeep = mergedKeepRaw.map(e => ({ ...e, key: rekey(e.key) }))
  const candidate = buildBaselineFromResult(
    scan,
    mergedKeep,
    (existing.ticketedAdditions ?? []).map(ta => ({ ...ta, key: rekey(ta.key) })),
  )

  const existingExports = new Set(existing.baselinedExports)
  const pooling = loadLiveShimPooling(opts.rootDir, ledger)
  const existingCycles = new Set(existing.allowedCycles.map(c => canonicalizeCycle(c, ledger, pooling)))
  const nextExportsSet = new Set(candidate.baselinedExports)
  const nextKeepSet = new Set(candidate.keepUnwired.map(k => k.key))

  const addedExports = candidate.baselinedExports.filter(k => !hasAliasedKey(existingExports, k, ledger))
  const addedCycles = candidate.allowedCycles.filter(c => !existingCycles.has(canonicalizeCycle(c, ledger, pooling)))
  const removedExports = existing.baselinedExports.filter(k => !hasAliasedKey(nextExportsSet, k, ledger))
  const removedKeepUnwired = existing.keepUnwired.map(k => k.key).filter(k => !hasAliasedKey(nextKeepSet, k, ledger))

  if (addedCycles.length > 0) {
    return {
      ok: false,
      wrote: false,
      addedExports,
      addedCycles,
      removedExports,
      removedKeepUnwired,
      baseline: null,
      error: `Refusing to add ${addedCycles.length} new runtime import cycle(s) to baseline: ${addedCycles.join('; ')}`,
    }
  }

  if (addedExports.length > 0 && !opts.allowAddWithTicket) {
    return {
      ok: false,
      wrote: false,
      addedExports,
      addedCycles: [],
      removedExports,
      removedKeepUnwired,
      baseline: null,
      error:
        `--write-baseline is removal-only by default; refusing to add ${addedExports.length} new unwired export(s): `
        + `${addedExports.slice(0, 8).join(', ')}${addedExports.length > 8 ? ` (+${addedExports.length - 8} more)` : ''}. `
        + `Wire/delete them or pass --allow-add-with-ticket with explicit { owner, ticket, expires } metadata.`,
    }
  }

  if (addedExports.length > 0 && opts.allowAddWithTicket) {
    const byKey = new Map<string, TicketedBaselineAddition>()
    for (const existingTa of candidate.ticketedAdditions ?? []) byKey.set(existingTa.key, existingTa)

    const missingOrInvalid: string[] = []
    for (const key of addedExports) {
      const meta = byKey.get(key) ?? (opts.defaultTicketMeta ? { key, ...opts.defaultTicketMeta } : null)
      if (!meta || !meta.owner?.trim() || !meta.ticket?.trim() || !isValidIsoDate(meta.expires ?? '')) {
        missingOrInvalid.push(`${key} (missing valid { owner, ticket, expires })`)
      } else if (meta.expires < nowDate) {
        missingOrInvalid.push(`${key} (expires ${meta.expires} is in the past vs ${nowDate})`)
      } else {
        byKey.set(key, {
          key,
          owner: meta.owner.trim(),
          ticket: meta.ticket.trim(),
          expires: meta.expires.trim(),
        })
      }
    }
    if (missingOrInvalid.length > 0) {
      return {
        ok: false,
        wrote: false,
        addedExports,
        addedCycles: [],
        removedExports,
        removedKeepUnwired,
        baseline: null,
        error: `--allow-add-with-ticket requires valid { owner, ticket, expires } for every added export: ${missingOrInvalid.join('; ')}`,
      }
    }
    candidate.ticketedAdditions = [...byKey.values()]
      .filter(ta => nextExportsSet.has(ta.key))
      .sort((a, b) => a.key.localeCompare(b.key))
  }
  // Never expand a pooled/grandfathered canonical cycle into its raw members: allowedCycles is shrink-only.
  candidate.allowedCycles = shrinkOnlyAllowedCycles(
    existing.allowedCycles,
    candidate.allowedCycles,
    c => canonicalizeCycle(c, ledger, pooling),
  )

  writeFileSync(opts.baselinePath, `${JSON.stringify(candidate, null, 2)}\n`, 'utf8')
  return {
    ok: true,
    wrote: true,
    addedExports,
    addedCycles: [],
    removedExports,
    removedKeepUnwired,
    baseline: candidate,
  }
}

export interface TestOnlyExport { key: string; file: string; symbol: string; loc: number; testImporters: string[] }
export interface TestOnlyFile { file: string; loc: number; testImporters: string[] }
export interface ProdOnlyReport {
  mode: 'prod-only'
  filesScanned: number
  /** `src/**` value exports with no non-test consumer (tests excluded from reachability) but >=1 test importer. */
  testOnlyExports: TestOnlyExport[]
  /** `src/**` modules whose only importers (runtime, dynamic, or type-only) are test files. */
  testOnlyFiles: TestOnlyFile[]
  /** Sum of LOC over `testOnlyFiles` (the dead-module blindspot size). */
  testOnlyFileLoc: number
  durationMs: number
}

/**
 * Prod-only reachability report (`--prod-only`): treats every test file as a non-consumer and lists `src/**`
 * exports/modules kept alive solely by tests, sorted by file LOC descending. Report-only; the default
 * ratchet in {@link runUnwiredCheck} is unaffected.
 */
export function runProdOnlyReport(options: { rootDir: string }): ProdOnlyReport {
  const started = Date.now()
  const rootDir = resolve(options.rootDir)
  const entryFiles = aliasSetOf(PRODUCTION_ENTRYPOINT_FILES, loadRepoMoveLedger(rootDir))
  const files = parseRepoFiles(rootDir, entryFiles)
  const locCache = new Map<string, number>()
  const locOf = (rel: string): number => {
    let n = locCache.get(rel)
    if (n === undefined) {
      n = readFileSync(join(rootDir, rel), 'utf8').split('\n').length
      locCache.set(rel, n)
    }
    return n
  }

  const testOnlyExports: TestOnlyExport[] = analyzeUnwiredExports(files, 'src/')
    .unwired.filter(u => u.kind === 'test_only')
    .map(u => ({ key: u.key, file: u.file, symbol: u.symbol, loc: locOf(u.file), testImporters: u.testImporters }))
    .sort((a, b) => b.loc - a.loc || a.key.localeCompare(b.key))

  const importers = new Map<string, { prod: boolean; tests: Set<string> }>()
  for (const info of files.values()) {
    const imported = [...info.namedImports.values()].map(i => i.from)
    for (const target of new Set([...info.runtimeDeps, ...info.dynamicImportDeps, ...info.typeOnlyDeps, ...imported])) {
      let entry = importers.get(target)
      if (!entry) {
        entry = { prod: false, tests: new Set() }
        importers.set(target, entry)
      }
      if (info.isTest) entry.tests.add(info.relPath)
      else if (target !== info.relPath) entry.prod = true
    }
  }
  const testOnlyFiles: TestOnlyFile[] = []
  for (const info of files.values()) {
    if (!info.relPath.startsWith('src/') || info.isTest || info.isEntrypoint) continue
    const entry = importers.get(info.relPath)
    if (!entry || entry.prod || entry.tests.size === 0) continue
    testOnlyFiles.push({ file: info.relPath, loc: locOf(info.relPath), testImporters: [...entry.tests].sort() })
  }
  testOnlyFiles.sort((a, b) => b.loc - a.loc || a.file.localeCompare(b.file))

  return {
    mode: 'prod-only',
    filesScanned: files.size,
    testOnlyExports,
    testOnlyFiles,
    testOnlyFileLoc: testOnlyFiles.reduce((sum, f) => sum + f.loc, 0),
    durationMs: Date.now() - started,
  }
}

/** The live-part check over the checkout's production files. */
function liveParts(rootDir: string, ctx: StaticCheckContext | undefined, followExcused: boolean): LivePartReport {
  return checkRepoLiveParts({
    rootDir,
    files: collectTsFiles(rootDir, ['src', 'scripts', 'worker', 'tools']),
    isProduction: rel => !TEST_FILE_RE.test(rel),
    isOwnCheckout: isKovoRepoRoot(rootDir),
    followExcused,
    ctx,
  })
}

function printLiveParts(parts: LivePartReport): void {
  for (const finding of parts.findings) console.error(renderLivePartFinding(finding))
  for (const entry of parts.outdated) console.error(renderOutdatedException(entry))
}

function mainProdOnly(rootDir: string, json: boolean, failOnTestOnly: boolean, parts: LivePartReport): number {
  const report = runProdOnlyReport({ rootDir })
  const found = report.testOnlyExports.length + report.testOnlyFiles.length
  if (json) {
    console.log(JSON.stringify({ ...report, liveParts: parts }, null, 2))
  } else {
    console.log(
      `check-unwired --prod-only: testOnlyFiles=${report.testOnlyFiles.length} (${report.testOnlyFileLoc} LOC), `
      + `testOnlyExports=${report.testOnlyExports.length} (files=${report.filesScanned}, ${report.durationMs}ms)`,
    )
    for (const f of report.testOnlyFiles) {
      console.log(`  [test-only-file] ${f.file} (${f.loc} LOC; tests=[${f.testImporters.slice(0, 3).join(', ')}])`)
    }
    for (const e of report.testOnlyExports) {
      console.log(`  [test-only-export] ${e.key} (${e.loc} LOC; tests=[${e.testImporters.slice(0, 3).join(', ')}])`)
    }
  }
  return parts.findings.length > 0 || (failOnTestOnly && found > 0) ? 1 : 0
}

/**
 * Returns the exit code; callers set `process.exitCode` so piped `--json` stdout is never truncated by `process.exit`.
 * In-process runners pass their per-tree `ctx` (its checkout is the default `--root`); the CLI runs without one.
 */
export function main(argv: readonly string[], ctx?: StaticCheckContext): number {
  let rootDir = resolve(ctx?.tree.root ?? join(dirname(fileURLToPath(import.meta.url)), '..'))
  let baselinePath: string | null = null
  let writeBaseline = false
  let allowAddWithTicket = false
  let allowNewTicketedAddition = false
  let json = false
  let prodOnly = false
  let failOnTestOnly = false
  let nowDate: string | undefined
  let owner = ''
  let ticket = ''
  let expires = ''

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (arg === '--json') { json = true; continue }
    if (arg === '--prod-only') { prodOnly = true; continue }
    if (arg === '--fail-on-test-only') { prodOnly = true; failOnTestOnly = true; continue }
    if (arg === '--write-baseline') { writeBaseline = true; continue }
    if (arg === '--allow-add-with-ticket') { allowAddWithTicket = true; continue }
    if (arg === '--allow-new-ticketed-addition') { allowNewTicketedAddition = true; continue }
    if (arg === '--root') { rootDir = resolve(argv[++i] ?? ''); continue }
    if (arg === '--baseline') { baselinePath = resolve(argv[++i] ?? ''); continue }
    if (arg === '--now') { nowDate = argv[++i] ?? ''; continue }
    if (arg === '--owner') { owner = argv[++i] ?? ''; continue }
    if (arg === '--ticket') { ticket = argv[++i] ?? ''; continue }
    if (arg === '--expires') { expires = argv[++i] ?? ''; continue }
    console.error(`check-unwired: unknown argument '${arg}'`)
    return 2
  }

  if (prodOnly) {
    if (writeBaseline) {
      console.error('check-unwired: --prod-only is report-only and cannot be combined with --write-baseline')
      return 2
    }
    const parts = liveParts(rootDir, ctx, true)
    printLiveParts(parts)
    return mainProdOnly(rootDir, json, failOnTestOnly, parts)
  }

  const resolvedBaselinePath = baselinePath ?? join(rootDir, 'scripts/unwired-baseline.json')

  if (writeBaseline) {
    const defaultTicketMeta = owner || ticket || expires ? { owner, ticket, expires } : null
    const upd = updateBaselineMonotone({
      rootDir,
      baselinePath: resolvedBaselinePath,
      allowAddWithTicket,
      defaultTicketMeta,
      now: nowDate,
    })
    if (json) {
      console.log(JSON.stringify(upd, null, 2))
    } else if (!upd.ok) {
      console.error(`check-unwired --write-baseline: FAIL — ${upd.error}`)
    } else {
      const b = upd.baseline!
      console.log(
        `wrote ${relative(rootDir, resolvedBaselinePath)}: cycles=${b.allowedCycles.length}, `
        + `keepUnwired=${b.keepUnwired.length}, baselinedExports=${b.baselinedExports.length} `
        + `(removed=${upd.removedExports.length}, added=${upd.addedExports.length}, prunedKeep=${upd.removedKeepUnwired.length})`,
      )
    }
    return upd.ok ? 0 : 1
  }

  const ledger = loadRepoMoveLedger(rootDir)
  const gate = enforceBaseRatchet({
    root: rootDir,
    baselineRel: relative(rootDir, resolvedBaselinePath),
    candidate: existsSync(resolvedBaselinePath) ? loadUnwiredBaseline(resolvedBaselinePath) : null,
    parse: parseUnwiredBaseline,
    compare: (base, candidate, baseRef) => {
      // Manual human maintenance only: the merge train and worker gate never pass --allow-new-ticketed-addition.
      const ticketGate: NewTicketGate = allowNewTicketedAddition
        ? { kind: 'cli-override' }
        : { kind: 'trailers', allowed: () => allowedUnwiredTickets(rootDir, baseRef, 'HEAD', process.env) }
      const pooling = loadLiveShimPooling(rootDir, ledger)
      const canon = (c: string) => canonicalizeCycle(c, ledger, pooling)
      const listed = new Set(base.allowedCycles.map(canon))
      const added = candidate.allowedCycles.filter(c => !listed.has(canon(c)))
      // An entry for a cycle the base tree holds raises nothing: the base's scan limit only kept it out of its list.
      const old = new Set(cyclesOfBaseTree(rootDir, baseRef, added, ledger))
      const allowedCycles = candidate.allowedCycles.filter(c => !old.has(c))
      return raisedUnwiredBaseline(base, { ...candidate, allowedCycles }, ticketGate, ledger, pooling)
    },
  })
  for (const m of gate.messages) console.error(`check-unwired: ${m}`)
  if (gate.exitCode !== 0) return gate.exitCode
  // Before the import scan, so the typed program and the parsed files are never both in memory.
  const parts = liveParts(rootDir, ctx, false)
  const res = runUnwiredCheck({ rootDir, baselinePath: resolvedBaselinePath, now: nowDate, moveLedger: ledger })
  printLiveParts(parts)
  const ok = res.ok && parts.findings.length === 0
  if (json) {
    console.log(JSON.stringify({ ...res, ok, liveParts: parts }, null, 2))
    return ok ? 0 : 1
  }

  console.log(
    `check-unwired: ${ok ? 'PASS' : 'FAIL'} `
    + `(files=${res.filesScanned}, cycles=${res.cycles.length}, newCycles=${res.newCycles.length}, `
    + `serverExports=${res.totalServerValueExports}, wired=${res.wiredExportCount}, `
    + `ownModuleOnly=${res.ownModuleOnlyExportCount}, unwired=${res.unwiredExports.length}, `
    + `newUnwired=${res.newUnwiredExports.length}, resolvedBaseline=${res.resolvedBaselineExports.length}, `
    + `staleKeep=${res.staleKeepUnwired.length}, `
    + `reachability=[entrypoints=${res.reachability.entrypoints}, reachable=${res.reachability.reachable}, `
    + `testOnly=${res.reachability.testOnly}, unreachable=${res.reachability.unreachable}], `
    + `activeEngine=[modules=${res.activeEngine.activeModules}, reachable=${res.activeEngine.reachable}, `
    + `unreachable=${res.activeEngine.unreachable.length}, new=${res.activeEngine.newUnreachable.length}], `
    + `liveParts=${parts.partsChecked}, answerFields=${parts.answerFieldsChecked}, ${res.durationMs}ms)`,
  )

  if (res.proofKernelCyclePresent) {
    console.error('FAIL: proof-kernel cycle detected between composite-receipt.ts and terminal-oracle-registry.ts!')
  }
  for (const pin of res.missingCyclePins) {
    console.error(`FAIL [missing-cycle-pin]: ${pin} (or a move-ledger alias) not found — record the move in scripts/path-moves.json`)
  }
  for (const cyc of res.newCycles) {
    console.error(`FAIL [new-cycle]: ${cyc}`)
  }
  for (const inv of res.invalidKeepUnwired) {
    console.error(`FAIL [invalid-keep-unwired]: ${inv} requires disposition="keep-unwired", ticket, and reason`)
  }
  for (const inv of res.invalidTicketedAdditions) {
    console.error(`FAIL [invalid-ticketed-addition]: ${inv}`)
  }
  for (const dup of res.duplicateBaselineEntries) {
    console.error(`FAIL [duplicate-baseline-entry]: ${dup} — dedupe via: node scripts/check-unwired.ts --write-baseline`)
  }
  for (const exp of res.newUnwiredExports) {
    console.error(`FAIL [new-unwired-export]: ${exp.key} (${exp.kind}; tests=[${exp.testImporters.slice(0, 3).join(', ')}])`)
  }
  for (const u of res.activeEngine.newUnreachable) {
    console.error(
      `FAIL [active-engine-unreachable]: ${u.file} (${u.reason}; importers=[${u.importers.join(', ')}]) — wire it from a product path `
      + '(not phase0-recon.ts / tests / scripts) or delete it',
    )
  }
  const resolved = res.resolvedBaselineExports.length + res.staleKeepUnwired.length
  if (resolved > 0) {
    console.log(`NOTE: ${resolved} baselined export(s) / keep-unwired entries are now wired or deleted — prune via: node scripts/check-unwired.ts --write-baseline`)
  }
  if (res.fixedCycles.length > 0) {
    console.log(`NOTE: ${res.fixedCycles.length} baselined cycle(s) resolved and can be removed from scripts/unwired-baseline.json.`)
  }
  for (const stale of res.activeEngine.staleBaseline) {
    console.log(`NOTE: ${stale} is now active-engine reachable (or deleted) — prune it from ACTIVE_ENGINE_UNREACHABLE_BASELINE in scripts/lib/unwired-model.ts.`)
  }
  return ok ? 0 : 1
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  try {
    process.exitCode = main(process.argv.slice(2))
  } catch (err) {
    // Fail closed with an actionable one-liner (e.g. malformed/missing scripts/path-moves.json).
    console.error(`check-unwired: FAIL — ${(err as Error).message}`)
    process.exitCode = 1
  }
}
