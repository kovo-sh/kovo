#!/usr/bin/env node
/**
 * Confirmation-Kernel Manifest Generator (`R3-04`, `plans/claude_quality_3.md` §4).
 *
 * Uses the TypeScript compiler API (`ts.Program` + `ts.TypeChecker`) to derive the
 * canonical confirmation-kernel file manifest semantically rather than relying on a
 * static filename allowlist:
 *   1. Export-signature discovery across `src/server/*.ts`: any module exporting
 *      `assess*`, `verify*Receipt`, `evaluate*Oracle`, or `evaluateV8OracleFamily`
 *      is a kernel root.
 *   2. Explicit confirmation-entry roots: the pure verdict halves of the demoted verification runners —
 *      the W4-A2 core `kernel/receipts/composite-host.ts` (the prod-dead script-replay / composite-script
 *      verdict cores were deleted by BL-DELETE-DEAD-KERNEL-RECEIPTS-AND-RAR).
 *      A root whose file or symbol disappears FAILS `--check` (no silent drop on moves).
 *   3. Call-graph walk from pure verdict/oracle root functions (`verifyReceipt`,
 *      `verifyCompositeReceipt`, `evaluateTerminalOracle`,
 *      `evaluateV8OracleFamily`, `assess*`) via `ts.TypeChecker`,
 *      following resolved callee symbols across `src/server/*.ts` (stopping at
 *      explicitly declared non-verdict infrastructure boundaries). Each root is walked independently
 *      (`scripts/lib/kernel-manifest-callgraph.ts`), so `reachableFrom` lists every reaching root.
 *
 * The manifest is the SINGLE authoritative kernel-membership source: `check-kernel-review.ts`,
 * `check-contract-change.ts`, and `check-kernel-purity.ts` all load it through
 * `loadKernelManifestStrict()` (`./kernel-manifest-membership.ts`), which fails closed on a missing/corrupt/empty manifest.
 *
 * `--check` additionally runs two verdict tripwires (W0-B) over `src/**` outside the manifest:
 *   - `KERNEL_EXPORT_RE`-named exports (assessor / receipt-verifier / oracle / prove-handler names);
 *   - AST hits for `{ confirmed: true }` object literals and exported functions whose explicit return
 *     type references a `*Verdict` type — so a verdict producer (like `verifyScript` was) can never
 *     silently live outside the R3-05 review lane again. Exceptions live in the tight, justified
 *     `VERDICT_TRIPWIRE_ALLOWLIST`.
 *
 * Usage:
 *   node scripts/gen-kernel-manifest.ts --check   # verify manifest freshness + entry roots + verdict tripwires (default)
 *   node scripts/gen-kernel-manifest.ts --write   # regenerate scripts/kernel-manifest.json
 *   node scripts/gen-kernel-manifest.ts --json    # emit manifest JSON to stdout
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { walkKernelCallGraph, type CallGraphRoot } from './lib/kernel-manifest-callgraph.ts'
import { expandPathAliases, loadRepoMoveLedger } from './lib/path-aliases.ts'
import {
  KERNEL_EXPORT_RE,
  KERNEL_MANIFEST_REL_PATH,
  KernelManifestError,
  loadKernelManifestStrict,
  normalizeRelPath,
  parseKernelManifestText,
  readKernelManifestAtGitRef,
  REPO_ROOT,
  type LoadedKernelManifest,
  type LoadKernelManifestOptions,
} from './kernel-manifest-membership.ts'
import {
  formatVerdictTripwireViolation,
  runVerdictTripwire,
  scanSourceForVerdictTripwires,
  VERDICT_TRIPWIRE_ALLOWLIST,
  type VerdictTripwireAllowEntry,
  type VerdictTripwireHit,
  type VerdictTripwireResult,
  type VerdictTripwireRule,
} from './kernel-verdict-tripwire.ts'

export {
  formatVerdictTripwireViolation,
  KERNEL_EXPORT_RE,
  KERNEL_MANIFEST_REL_PATH,
  KernelManifestError,
  loadKernelManifestStrict,
  parseKernelManifestText,
  readKernelManifestAtGitRef,
  runVerdictTripwire,
  scanSourceForVerdictTripwires,
  VERDICT_TRIPWIRE_ALLOWLIST,
}
export type {
  LoadedKernelManifest,
  LoadKernelManifestOptions,
  VerdictTripwireAllowEntry,
  VerdictTripwireHit,
  VerdictTripwireResult,
  VerdictTripwireRule,
}

export type KernelInclusionReason =
  | 'export_signature'
  | 'confirmation_entrypoint'
  | 'call_graph_reachable'
  | 'kernel_directory'
  | 're_export_target'

export interface KernelManifestEntry {
  file: string
  reasons: KernelInclusionReason[]
  matchedExports: string[]
  reachableFrom: string[]
}

export interface KernelManifest {
  version: 1
  generator: 'scripts/gen-kernel-manifest.ts'
  files: string[]
  entries: KernelManifestEntry[]
}

export interface KernelManifestFreshnessResult {
  ok: boolean
  manifestPath: string
  missingFromDisk: boolean
  addedFiles: string[]
  removedFiles: string[]
  differs: boolean
  generated: KernelManifest
}

/**
 * Host-side verification orchestration entry points that own live confirmation/retest
 * dispatch and envelope custody.
 */
export const CONFIRMATION_ENTRY_ROOTS: ReadonlyArray<{
  file: string
  symbols: readonly string[]
}> = Object.freeze([
  // W4-A2: the inline verification shell (`src/server/verify/inline/exec-verify.ts`, layer `verify`) left the
  // kernel; it normalizes verified-terminal method tokens through this pure kernel module (BL-TRIM-COMPOSITE-HOST-
  // AND-STRUCTURAL-DIFF deleted its prod-dead host-origin / persistence-gate exports).
  { file: 'src/server/kernel/receipts/composite-host.ts', symbols: ['normalizeMethodToken'] },
  // Pure structural-diff core (its structured-claim caller left with the deleted `evaluateClaims` engine).
  { file: 'src/server/kernel/support/structural-diff.ts', symbols: ['assessStructuralDifferential'] },
  // W4-A3 pure boolean-pair minting/parity guard (zero I/O, zero purity violations).
  { file: 'src/server/kernel/support/boolean-pair.ts', symbols: ['mintHostBooleanPair', 'verifyBooleanArmBaseParity'] },
  // V10-P2: pure host-minted tenancy-canary and intra-tenant RBAC verdict oracles, bound on the `createKernel()`
  // facade (not dispatched through `terminal-oracle-registry.ts`, so the call-graph walk cannot discover them).
  // C95-S4 strangler: `tenancy-canary.ts` and `intra-tenant-rbac.ts` are `liveShimUntil` re-export shims; each
  // entry lives in its orchestrator.
  { file: 'src/server/kernel/oracles/tenancy-canary-orchestrator.ts', symbols: ['evaluateTenancyCanary'] },
  { file: 'src/server/kernel/oracles/intra-tenant-rbac-orchestrator.ts', symbols: ['evaluateIntraTenantRbac'] },
  // C95-S4 strangler: the secondary-FK write oracle `canaryCore` relays to; `tenancy-secondary-fk.ts` is its live shim.
  { file: 'src/server/kernel/oracles/tenancy-secondary-fk-orchestrator.ts', symbols: ['evaluateSecondaryFkWrite'] },
  // TENANCY-HANDLE-SQUAT S1: pure standalone predictable-handle / key-squat tenancy oracle; S2 binds it on the
  // `createKernel()` facade (never dispatched through `terminal-oracle-registry.ts`, so the call-graph walk cannot find it).
  { file: 'src/server/kernel/oracles/tenancy-handle-squat.ts', symbols: ['evaluateTenancyHandleSquat'] },
  // V11-M4b K2a: pure field-scope differential-mask oracle, bound on the `createKernel()` facade only.
  { file: 'src/server/kernel/oracles/field-scope-rls.ts', symbols: ['evaluateFieldScopeRls'] },
  // Council Option C Move 5: pure byte-level, dialect-free flow-canary oracle, bound on the `createKernel()` facade only.
  { file: 'src/server/kernel/oracles/flow-canary.ts', symbols: ['evaluateFlowCanary'] },
  // C13 S5: the six pure sync non-authz custody oracles, relayed by `src/server/verify/inline/non-authz-dispatch.ts`
  // (layer `verify`, not kernel) from the live `prove.*` seams and the transcript adjudicator.
  { file: 'src/server/kernel/oracles/compute-expr.ts', symbols: ['evaluateComputeExprOracle'] },
  { file: 'src/server/kernel/oracles/query-differential.ts', symbols: ['evaluateQueryDifferentialOracle'] },
  { file: 'src/server/kernel/oracles/oob-custody.ts', symbols: ['evaluateOobCustody'] },
  { file: 'src/server/kernel/oracles/browser-exec.ts', symbols: ['evaluateBrowserExec'] },
  // CSO-R3: the three pure cross-site browser-stack oracles, relayed by the `prove-cross-site-*` settlement modules
  // (layer `verify`) and never dispatched through `terminal-oracle-registry.ts`, so the call-graph walk cannot find them.
  { file: 'src/server/kernel/oracles/browser-csrf.ts', symbols: ['evaluateBrowserCsrf'] },
  { file: 'src/server/kernel/oracles/browser-clickjacking.ts', symbols: ['evaluateBrowserClickjacking'] },
  { file: 'src/server/kernel/oracles/browser-sso.ts', symbols: ['evaluateBrowserSso'] },
  { file: 'src/server/kernel/oracles/protocol-state.ts', symbols: ['evaluateProtocolStateOracle'] },
  { file: 'src/server/kernel/oracles/timing-dose.ts', symbols: ['evaluateTimingDose'] },
  // BLK-P0-XFF-DROP-DELEGATION: pure anti-abuse parity oracle relayed by the v11 claim adjudicator; no longer
  // reached from `evaluateTerminalOracle` once the XFF delegation was deleted.
  { file: 'src/server/kernel/oracles/anti-abuse-parity.ts', symbols: ['evaluateAntiAbuseParity'] },
  // Micro-Kernel v2 Cut C3b: pure EvidenceFactGraph builder & live public-access veto (seeds the protocol codec walk).
  { file: 'src/server/kernel/fact-graph/builder.ts', symbols: ['buildEvidenceFactGraph'] },
  { file: 'src/server/kernel/fact-graph/predicates.ts', symbols: ['hasPublicAccessVeto'] },
  // BH61: economic_conservation readback object binding, called from `hydrateV8OracleInput` (the registry stores
  // `defaultV8FamilyHandler` as a value, so the call-graph walk never descends into v8 hydration).
  { file: 'src/server/kernel/support/econ-binding.ts', symbols: ['refundOn', 'rbPair', 'ctlRead', 'ctlBound'] },
  // QA-6BADE8AAD: the underpaid_fulfillment observed baseline, also called from `hydrateV8OracleInput`.
  { file: 'src/server/kernel/support/observed-baseline.ts', symbols: ['baselineSettlement', 'observedShortfall'] },
])

/**
 * Pure verdict/oracle modules whose internal call graph is walked transitively to discover
 * helper modules participating directly in confirmation verdicts.
 */
const CALL_GRAPH_ROOT_FILES: ReadonlySet<string> = new Set([
  'src/server/proof-receipt.ts',
  'src/server/composite-receipt.ts',
  'src/server/terminal-oracle-registry.ts',
  'src/server/v8-oracle-families.ts',
  'src/server/oracle-invariants.ts',
])

/**
 * Explicit non-verdict infrastructure boundary modules where the verdict call-graph walk
 * stops (transport, storage, regex safety, redaction, budgets, custody utilities).
 */
export const NON_KERNEL_INFRA_BOUNDARY_FILES: ReadonlySet<string> = new Set([
  'src/server/boundary/egress/sanitizer.ts',
  'src/server/boundary/egress/gateway.ts',
  'src/server/boundary/custody/derived.ts',
  'src/server/run-disposers.ts',
  'src/server/run-safety-budgets.ts',
  'src/server/boundary/transport/broker.ts',
  'src/server/store.ts',
  'src/server/storage/schema.ts',
  'src/server/redact.ts',
  'src/server/boundary/custody/vault.ts',
  'src/server/boundary/transport/request-admission.ts',
  'src/server/boundary/browser/scoped-browser.ts',
  'src/server/runtime/sandbox/worker-backend.ts',
  'src/server/runtime/llm/provider.ts',
  'src/server/replay-feedback.ts',
  'src/server/floor-heuristics.ts',
  'src/server/access-policy-checks.ts',
  'src/server/capability-ledger.ts',
  'src/server/evidence-checks.ts',
  'src/server/orchestration/exec-exchange.ts',
  'src/server/core/dedup/finding-fingerprint.ts',
  'src/server/response-checks.ts',
  'src/server/retest-health.ts',
])

/**
 * Kernel sub-trees whose every file is a confirmation-kernel member regardless of call-graph reach: a type-only or
 * constant-only leaf extracted from a manifest file (`kernel/ir/*-types.ts`) is never a callee, yet a pure
 * `Kernel-move:` into it must not demote the moved declarations out of the R3-05 lane.
 */
export const KERNEL_MEMBER_DIRS: readonly string[] = Object.freeze(
  ['ir', 'evidence-view', 'fact-graph', 'support', 'invariants', 'oracles', 'receipts', 'causal'].map(d => `src/server/kernel/${d}/`),
)

const TEST_FILE_RE = /(?:\.test|\.spec)\.[^./\\]+$/i

function isServerSource(relPath: string): boolean {
  if (!relPath.startsWith('src/server/')) return false
  // `src/server/probes/**` holds scanner probe generators/context helpers, not confirmation-kernel verifiers.
  if (relPath.startsWith('src/server/probes/')) return false
  if (!relPath.endsWith('.ts')) return false
  if (TEST_FILE_RE.test(relPath)) return false
  return true
}

function listServerFiles(rootDir: string): string[] {
  const serverDir = join(rootDir, 'src', 'server')
  if (!existsSync(serverDir)) return []
  const out: string[] = []
  const walk = (dir: string): void => {
    const entries = readdirSync(dir, { withFileTypes: true })
    entries.sort((a, b) => a.name.localeCompare(b.name))
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue
      const full = join(dir, entry.name)
      if (entry.isDirectory()) {
        walk(full)
      } else if (entry.isFile() && entry.name.endsWith('.ts') && !TEST_FILE_RE.test(entry.name)) {
        out.push(full)
      }
    }
  }
  walk(serverDir)
  return out
}

function extractValueExportNames(sf: ts.SourceFile): Map<string, ts.Node> {
  const out = new Map<string, ts.Node>()
  ts.forEachChild(sf, node => {
    const mods = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined
    const isExported = mods?.some(m => m.kind === ts.SyntaxKind.ExportKeyword) ?? false
    if (isExported) {
      if ((ts.isFunctionDeclaration(node) || ts.isClassDeclaration(node)) && node.name) {
        out.set(node.name.text, node)
      } else if (ts.isVariableStatement(node)) {
        for (const decl of node.declarationList.declarations) {
          if (ts.isIdentifier(decl.name)) {
            out.set(decl.name.text, decl)
          }
        }
      }
      return
    }
    if (ts.isExportDeclaration(node) && !node.isTypeOnly && node.exportClause && ts.isNamedExports(node.exportClause)) {
      for (const spec of node.exportClause.elements) {
        if (!spec.isTypeOnly) {
          out.set(spec.name.text, spec)
        }
      }
    }
  })
  return out
}

/**
 * Value exports of a module as the checker sees them (`export *` / `export { x } from` included), each resolved through
 * its alias chain to the declaring node. A call-graph root file that became a live re-export shim therefore still roots
 * its walk at the moved declaration (`verifyReceipt` in its extracted leaf), never at an inert `ExportSpecifier`.
 */
function resolvedModuleValueExports(checker: ts.TypeChecker, sf: ts.SourceFile): Map<string, ts.Node> {
  const out = new Map<string, ts.Node>()
  const moduleSymbol = checker.getSymbolAtLocation(sf)
  if (!moduleSymbol) return out
  for (const sym of checker.getExportsOfModule(moduleSymbol)) {
    const target = (sym.flags & ts.SymbolFlags.Alias) === 0 ? sym : checker.getAliasedSymbol(sym)
    if ((target.flags & ts.SymbolFlags.Value) === 0) continue
    const decl = target.valueDeclaration ?? target.declarations?.[0]
    if (decl) out.set(sym.name, decl)
  }
  return out
}

/** Source files named by `export … from '<spec>'` statements (value, `export type`, and `export *` forms alike). */
function reExportTargetFiles(checker: ts.TypeChecker, sf: ts.SourceFile): ts.SourceFile[] {
  const out: ts.SourceFile[] = []
  for (const stmt of sf.statements) {
    if (!ts.isExportDeclaration(stmt) || !stmt.moduleSpecifier) continue
    const decl = checker.getSymbolAtLocation(stmt.moduleSpecifier)?.valueDeclaration
    if (decl && ts.isSourceFile(decl)) out.push(decl)
  }
  return out
}

/**
 * A file can export a `KERNEL_EXPORT_RE` name only if that name occurs in its text: literally (the unanchored pattern)
 * or spelled with `\u` identifier escapes. Every other file is skipped without a parse.
 */
const KERNEL_EXPORT_TEXT_RE = new RegExp(`${KERNEL_EXPORT_RE.source.replace(/^\^|\$$/g, '')}|\\\\u`)

/**
 * Scan all `src/server/*.ts` files and return every file exporting a symbol matching `KERNEL_EXPORT_RE` (useful for
 * export-staleness verification). The match is purely syntactic (`extractValueExportNames` reads one file's own AST),
 * so each listed file is parsed on its own: no `ts.Program` over the import closure, no module resolution. Only files
 * whose text can hold such a name (`KERNEL_EXPORT_TEXT_RE`) are parsed at all.
 */
export function scanKernelExportFiles(rootDir: string = REPO_ROOT): Map<string, string[]> {
  const absRoot = resolve(rootDir)
  const moveLedger = loadRepoMoveLedger(absRoot)
  const isInfraBoundary = (rel: string): boolean =>
    expandPathAliases(rel, moveLedger).some(alias => NON_KERNEL_INFRA_BOUNDARY_FILES.has(alias))
  const matched = new Map<string, string[]>()
  for (const file of listServerFiles(absRoot)) {
    const rel = normalizeRelPath(absRoot, file)
    if (!isServerSource(rel) || isInfraBoundary(rel)) continue
    const text = readFileSync(file, 'utf8')
    if (!KERNEL_EXPORT_TEXT_RE.test(text)) continue
    const sf = ts.createSourceFile(file, text, ts.ScriptTarget.ESNext)
    const hits = [...extractValueExportNames(sf).keys()].filter(name => KERNEL_EXPORT_RE.test(name)).sort()
    if (hits.length > 0) {
      matched.set(rel, hits)
    }
  }
  return matched
}

/**
 * Generate the canonical confirmation-kernel manifest for `rootDir` using `ts.Program`
 * export discovery and `ts.TypeChecker` call-graph traversal.
 */
export function generateKernelManifest(rootDir: string = REPO_ROOT): KernelManifest {
  const absRoot = resolve(rootDir)
  // A ledger-moved (`scripts/path-moves.json`) infra boundary module stays a walk stop at its canonical path.
  const moveLedger = loadRepoMoveLedger(absRoot)
  const isInfraBoundary = (rel: string): boolean =>
    expandPathAliases(rel, moveLedger).some(alias => NON_KERNEL_INFRA_BOUNDARY_FILES.has(alias))
  const files = listServerFiles(absRoot)
  const program = ts.createProgram(files, {
    target: ts.ScriptTarget.ESNext,
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    allowImportingTsExtensions: true,
    noEmit: true,
    skipLibCheck: true,
  })
  const checker = program.getTypeChecker()

  const sourceByRel = new Map<string, ts.SourceFile>()
  const exportsByRel = new Map<string, Map<string, ts.Node>>()
  for (const sf of program.getSourceFiles()) {
    const rel = normalizeRelPath(absRoot, sf.fileName)
    if (!isServerSource(rel)) continue
    sourceByRel.set(rel, sf)
    exportsByRel.set(rel, extractValueExportNames(sf))
  }

  const reasonsByFile = new Map<string, Set<KernelInclusionReason>>()
  const matchedExportsByFile = new Map<string, Set<string>>()
  const reachableFromByFile = new Map<string, Set<string>>()

  const ensureFile = (rel: string): void => {
    if (!reasonsByFile.has(rel)) reasonsByFile.set(rel, new Set())
    if (!matchedExportsByFile.has(rel)) matchedExportsByFile.set(rel, new Set())
    if (!reachableFromByFile.has(rel)) reachableFromByFile.set(rel, new Set())
  }

  // Seed 1: AST export-signature roots across all top-level src/server/*.ts files.
  const roots: CallGraphRoot[] = []

  for (const [rel, exportsMap] of [...exportsByRel.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    if (isInfraBoundary(rel)) continue
    const hits = [...exportsMap.keys()].filter(name => KERNEL_EXPORT_RE.test(name)).sort()
    if (hits.length === 0) continue
    ensureFile(rel)
    reasonsByFile.get(rel)!.add('export_signature')
    for (const symName of hits) matchedExportsByFile.get(rel)!.add(symName)
  }
  // Root files walk from every resolved value export (local or re-exported), so a live-shim split keeps its roots.
  for (const rel of [...CALL_GRAPH_ROOT_FILES].sort()) {
    const sf = sourceByRel.get(rel)
    if (!sf || isInfraBoundary(rel)) continue
    const resolvedExports = resolvedModuleValueExports(checker, sf)
    const hits = [...resolvedExports.keys()].filter(name => KERNEL_EXPORT_RE.test(name)).sort()
    if (hits.length === 0) continue
    ensureFile(rel)
    reasonsByFile.get(rel)!.add('export_signature')
    for (const symName of hits) {
      matchedExportsByFile.get(rel)!.add(symName)
      roots.push({ node: resolvedExports.get(symName)!, originLabel: `${rel}::${symName}` })
    }
  }

  // Seed 2: Explicit confirmation-entry roots (verified to exist in ts.Program).
  for (const entry of CONFIRMATION_ENTRY_ROOTS) {
    const exportsMap = exportsByRel.get(entry.file)
    if (!exportsMap) continue
    const presentSymbols = entry.symbols.filter(s => exportsMap.has(s))
    if (presentSymbols.length === 0) continue
    ensureFile(entry.file)
    reasonsByFile.get(entry.file)!.add('confirmation_entrypoint')
    for (const symName of presentSymbols) {
      matchedExportsByFile.get(entry.file)!.add(symName)
      const decl = exportsMap.get(symName)
      if (decl) {
        roots.push({ node: decl, originLabel: `${entry.file}::${symName}` })
      }
    }
  }

  // Seed 3: Transitive call-graph walk from every root independently (no first-visitor-wins attribution).
  const reached = walkKernelCallGraph({ checker, absRoot, roots, isServerSource, isInfraBoundary })
  for (const [targetRel, origins] of [...reached].sort((x, y) => x[0].localeCompare(y[0]))) {
    ensureFile(targetRel)
    reasonsByFile.get(targetRel)!.add('call_graph_reachable')
    for (const origin of origins) reachableFromByFile.get(targetRel)!.add(origin)
  }

  // Seed 4: Include pure star-re-export kernel barrels (`export * from './x'`) whose targets
  // are confirmation-kernel files (e.g. `src/server/proof-kernel/index.ts`).
  for (const [rel, sf] of sourceByRel) {
    if (reasonsByFile.has(rel) || isInfraBoundary(rel)) continue
    for (const stmt of sf.statements) {
      if (!ts.isExportDeclaration(stmt) || stmt.isTypeOnly || stmt.exportClause || !stmt.moduleSpecifier || !ts.isStringLiteral(stmt.moduleSpecifier)) continue
      const specText = stmt.moduleSpecifier.text
      if (!specText.startsWith('.')) continue
      const resolved = normalizeRelPath(absRoot, resolve(join(absRoot, rel, '..'), specText))
      if (reasonsByFile.has(resolved)) {
        ensureFile(rel)
        reasonsByFile.get(rel)!.add('call_graph_reachable')
        reachableFromByFile.get(rel)!.add(`${resolved}::re-export`)
      }
    }
  }

  // Seeds 5-6 only record their reason on files no earlier seed reached (fallback inclusion, stable metadata).
  const seeded = new Set(reasonsByFile.keys())

  // Seed 5: Every file under a kernel member sub-tree (type/constant leaves included).
  for (const rel of [...sourceByRel.keys()].sort()) {
    if (seeded.has(rel) || isInfraBoundary(rel) || !KERNEL_MEMBER_DIRS.some(dir => rel.startsWith(dir))) continue
    ensureFile(rel)
    reasonsByFile.get(rel)!.add('kernel_directory')
  }

  // Seed 6: Re-export closure: a manifest file's `export … from` targets (types and `export *` included) are kernel
  // files too, so a declaration moved behind a manifest shim never drops out of the manifest.
  const pending = [...reasonsByFile.keys()]
  while (pending.length > 0) {
    const rel = pending.pop()!
    const sf = sourceByRel.get(rel)
    if (!sf) continue
    for (const target of reExportTargetFiles(checker, sf)) {
      const targetRel = normalizeRelPath(absRoot, target.fileName)
      if (seeded.has(targetRel) || targetRel === rel || !isServerSource(targetRel) || isInfraBoundary(targetRel)) continue
      if (!reasonsByFile.has(targetRel)) pending.push(targetRel)
      ensureFile(targetRel)
      reasonsByFile.get(targetRel)!.add('re_export_target')
      reachableFromByFile.get(targetRel)!.add(`${rel}::re-export`)
    }
  }

  const sortedFiles = [...reasonsByFile.keys()].sort()
  const entries: KernelManifestEntry[] = sortedFiles.map(file => ({
    file,
    reasons: [...reasonsByFile.get(file)!].sort() as KernelInclusionReason[],
    matchedExports: [...matchedExportsByFile.get(file)!].sort(),
    reachableFrom: [...reachableFromByFile.get(file)!].sort(),
  }))

  return {
    version: 1,
    generator: 'scripts/gen-kernel-manifest.ts',
    files: sortedFiles,
    entries,
  }
}

export function serializeKernelManifest(manifest: KernelManifest): string {
  return `${JSON.stringify(manifest, null, 2)}\n`
}

export function checkKernelManifestFreshness(
  rootDir: string = REPO_ROOT,
  manifestRelPath = 'scripts/kernel-manifest.json',
): KernelManifestFreshnessResult {
  const absRoot = resolve(rootDir)
  const manifestPath = join(absRoot, manifestRelPath)
  const generated = generateKernelManifest(absRoot)
  if (!existsSync(manifestPath)) {
    return {
      ok: false,
      manifestPath,
      missingFromDisk: true,
      addedFiles: [...generated.files],
      removedFiles: [],
      differs: true,
      generated,
    }
  }
  const existingRaw = readFileSync(manifestPath, 'utf8')
  const expectedRaw = serializeKernelManifest(generated)
  let existingFiles: string[] = []
  try {
    const parsed = JSON.parse(existingRaw) as { files?: unknown }
    if (Array.isArray(parsed.files)) {
      existingFiles = parsed.files.filter((x): x is string => typeof x === 'string')
    }
  } catch {
    existingFiles = []
  }
  const existingSet = new Set(existingFiles)
  const generatedSet = new Set(generated.files)
  const addedFiles = generated.files.filter(f => !existingSet.has(f))
  const removedFiles = existingFiles.filter(f => !generatedSet.has(f))
  const differs = existingRaw !== expectedRaw
  return {
    ok: !differs,
    manifestPath,
    missingFromDisk: false,
    addedFiles,
    removedFiles,
    differs,
    generated,
  }
}


export interface ConfirmationEntryRootIssue {
  file: string
  fileMissing: boolean
  missingSymbols: string[]
}

/**
 * Every `CONFIRMATION_ENTRY_ROOTS` file/symbol must still exist. Without this, moving e.g.
 * `verifyScript` to a new module would silently drop it from the manifest.
 */
export function checkConfirmationEntryRoots(rootDir: string = REPO_ROOT): ConfirmationEntryRootIssue[] {
  const absRoot = resolve(rootDir)
  const issues: ConfirmationEntryRootIssue[] = []
  for (const entry of CONFIRMATION_ENTRY_ROOTS) {
    const abs = join(absRoot, entry.file)
    if (!existsSync(abs)) {
      issues.push({ file: entry.file, fileMissing: true, missingSymbols: [...entry.symbols] })
      continue
    }
    const sf = ts.createSourceFile(abs, readFileSync(abs, 'utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
    const exportsMap = extractValueExportNames(sf)
    const missingSymbols = entry.symbols.filter(s => !exportsMap.has(s))
    if (missingSymbols.length > 0) issues.push({ file: entry.file, fileMissing: false, missingSymbols })
  }
  return issues
}


const usage = `Kovo Confirmation-Kernel Manifest Generator (R3-04 / W0-B)

--check verifies manifest freshness, CONFIRMATION_ENTRY_ROOTS presence, and the verdict tripwires.

Usage:
  node scripts/gen-kernel-manifest.ts --check [--root <dir>]
  node scripts/gen-kernel-manifest.ts --write [--root <dir>]
  node scripts/gen-kernel-manifest.ts --json  [--root <dir>]
`

export function main(argv: string[] = process.argv.slice(2)): number {
  let rootDir = REPO_ROOT
  let mode: 'check' | 'write' | 'json' = 'check'
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (arg === '-h' || arg === '--help') {
      process.stdout.write(usage)
      return 0
    }
    if (arg === '--check') { mode = 'check'; continue }
    if (arg === '--write') { mode = 'write'; continue }
    if (arg === '--json') { mode = 'json'; continue }
    if (arg === '--root') {
      const next = argv[i + 1]
      if (!next) { process.stderr.write('error: --root requires a directory\n'); return 2 }
      rootDir = resolve(next); i += 1; continue
    }
    process.stderr.write(`error: unknown argument '${arg}'\n`)
    return 2
  }

  if (mode === 'json') {
    const manifest = generateKernelManifest(rootDir)
    process.stdout.write(serializeKernelManifest(manifest))
    return 0
  }

  if (mode === 'write') {
    const manifest = generateKernelManifest(rootDir)
    const outPath = join(rootDir, 'scripts', 'kernel-manifest.json')
    writeFileSync(outPath, serializeKernelManifest(manifest), 'utf8')
    process.stdout.write(`kernel-manifest: WROTE ${manifest.files.length} confirmation-kernel files to scripts/kernel-manifest.json\n`)
    return 0
  }

  const res = checkKernelManifestFreshness(rootDir)
  let failed = false
  if (!res.ok) {
    failed = true
    if (res.missingFromDisk) {
      process.stderr.write('kernel-manifest: FAIL (scripts/kernel-manifest.json missing; run "node scripts/gen-kernel-manifest.ts --write")\n')
    } else {
      const parts: string[] = []
      if (res.addedFiles.length > 0) parts.push(`missing=${res.addedFiles.join(',')}`)
      if (res.removedFiles.length > 0) parts.push(`extra=${res.removedFiles.join(',')}`)
      if (parts.length === 0) parts.push('manifest metadata drifted')
      process.stderr.write(
        `kernel-manifest: FAIL (scripts/kernel-manifest.json is stale: ${parts.join('; ')}; run "node scripts/gen-kernel-manifest.ts --write")\n`,
      )
    }
  }

  const rootIssues = checkConfirmationEntryRoots(rootDir)
  for (const issue of rootIssues) {
    failed = true
    process.stderr.write(
      issue.fileMissing
        ? `kernel-manifest: FAIL (confirmation-entry root file ${issue.file} is missing; update CONFIRMATION_ENTRY_ROOTS in the same reviewed kernel batch)\n`
        : `kernel-manifest: FAIL (confirmation-entry root ${issue.file} no longer exports ${issue.missingSymbols.join(', ')}; update CONFIRMATION_ENTRY_ROOTS in the same reviewed kernel batch)\n`,
    )
  }

  let tripwire: VerdictTripwireResult | null = null
  try {
    tripwire = runVerdictTripwire(rootDir, res.missingFromDisk ? { kernelFiles: new Set(res.generated.files) } : {})
  } catch (err) {
    failed = true
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`)
  }
  if (tripwire) {
    for (const hit of tripwire.violations) {
      failed = true
      process.stderr.write(`kernel-manifest: FAIL (verdict tripwire) ${formatVerdictTripwireViolation(hit)}\n`)
    }
    for (const stale of tripwire.staleAllowlist) {
      process.stderr.write(`kernel-manifest: WARN stale VERDICT_TRIPWIRE_ALLOWLIST entry ${stale.file} [${stale.rule}] ${stale.context} — prune it\n`)
    }
  }

  if (failed) return 1
  process.stdout.write(
    `kernel-manifest: PASS (${res.generated.files.length} confirmation-kernel files fresh; ${CONFIRMATION_ENTRY_ROOTS.length} entry roots present; ` +
      `verdict tripwire clean over ${tripwire?.scannedFiles ?? 0} non-kernel src files, ${tripwire?.allowlisted.length ?? 0} allowlisted relay/display hits)\n`,
  )
  return 0
}

const isMain = process.argv[1] ? import.meta.url === pathToFileURL(resolve(process.argv[1])).href : false
if (isMain) {
  process.exit(main())
}
