#!/usr/bin/env node
/**
 * R3-08 Security-Optional & Test-Seam Boundary Ratchet (`scripts/check-security-optional.ts`).
 *
 * TypeScript AST lint over `src/server/**` enforcing that security-critical guard inputs
 * cannot quietly regress into opt-in optional parameters, fail-open early returns, or
 * test-only safety-circumvention switches reachable from production code:
 *
 *   1. ZERO-TOLERANCE FORBIDDEN TEST SEAMS (`forbidden_test_seam`):
 *      Rejects any parameter/property matching `allowUnscoped*`, `*ForTest` safety switches,
 *      `bypass(Scope|Approval|Egress|Auth|Guard|Security)*`, `skip(Scope|Approval|Egress|Auth|Guard|Security)*`,
 *      `disable(Scope|Approval|Egress|Auth|Guard|Security)*`, or `unsafeSkip*`/`insecureSkip*`, and the caller-asserted
 *      booleans `requireScopePolicy` / `verifyPathModifiedByRun` that `AdmittedRefreshTarget` replaced.
 *   2. ZERO-TOLERANCE FAIL-OPEN EARLY RETURNS (`fail_open_early_return`):
 *      Rejects `if (!x) return false` / `if (!x) return true` / `if (!x) return { allowed: true }` /
 *      `if (x == null) return false` where `x` is a registered security guard input.
 *   3. ZERO-TOLERANCE PRODUCTION -> TEST-HELPER IMPORT BOUNDARY (`test_helper_import_in_src`):
 *      Rejects any `import` / `export ... from` / `import(...)` / `require(...)` from `src/**`
 *      that targets `tests/**` (including `tests/helpers/browser-session-test-factory.ts`) or
 *      any `*.test.*` / `*.spec.*` module.
 *   4. MONOTONE REMOVAL-ONLY BASELINE FOR OPTIONAL SECURITY INPUTS (`optional_security_input`,
 *      `permissive_flag`):
 *      Flags optional (`?:`) or default-undefined/false declarations of security-critical names
 *      in `SECURITY_OPTION_REGISTRY` across `src/server/**`. Pre-existing debt is frozen in
 *      `scripts/security-optional-baseline.json` by stable structural key
 *      (`<file>::<container>::<name>`); ZERO new optional security inputs are allowed, and
 *      `--write-baseline` is strictly removal-only.
 *   5. PRODUCTION-ENTRY GUARD TEST COVERAGE (`missing_entry_guard_test`):
 *      Verifies that every security guard family in `SECURITY_GUARD_ENTRY_REGISTRY` has at
 *      least one production-entry test under `tests/security-entry-*.test.ts`.
 *
 * Move ledger (W0-A2, `scripts/path-moves.json` via `scripts/lib/path-aliases.ts`):
 *   Baselined `<file>::<container>::<name>` keys match hits through the file's LINEAGE
 *   (`expandKeyAliases`), ONE-TO-ONE: every baseline key absorbs at most one current hit, so a 1:N
 *   split that duplicates a baselined optional input into several targets still fails closed on the
 *   extra copies (allowances never multiply), and sibling split targets never alias each other.
 *   `--write-baseline` re-keys matched entries onto their current paths (still refusing additions).
 *   Ledger-recorded `from` paths that are still pure re-export shims are skipped in the server scan.
 *   Zero-tolerance kinds are never baselined, so they fail closed in moved/split files too.
 *
 * Base-relative ratchet: with `KOVO_GATE_BASE_REF` set, every committed baseline key must match a key of the base
 * ref's baseline (same one-to-one lineage rule; `scripts/lib/ratchet-base-compare.ts`), so a branch cannot baseline
 * a new optional security input in the same diff that adds it.
 *
 * Usage:
 *   node scripts/check-security-optional.ts
 *   node scripts/check-security-optional.ts --json
 *   node scripts/check-security-optional.ts --write-baseline   # removal-only prune
 */
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join, posix, relative, resolve, sep } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { expandKeyAliases, isPureReexportShim, loadRepoMoveLedger, resolveCanonicalPath } from './lib/path-aliases.ts'
import type { PathMoveLedger } from './lib/path-aliases.ts'
import { enforceBaseRatchet } from './lib/ratchet-base-compare.ts'
import {
  scanRelativeImports,
  scanSecurityInputs,
  SECURITY_OPTIONAL_SCAN_MODULE_URL,
  type SecurityOptionalHit,
} from './lib/security-optional-scan.ts'
import { perFileFindingsCache } from './lib/static-check-file-cache.mts'

export * from './lib/security-optional-scan.ts'

const EXCLUDED_DIRS = new Set(['node_modules', '.git', 'dist', '.output', '.nitro', '.vinxi', '.tanstack', 'coverage'])
const TEST_FILE_RE = /(?:^|\/)(?:tests?|__tests__)\/|(?:\.test|\.spec)\.[^./\\]+$/i
const TS_EXT_RE = /\.(?:ts|tsx|mts|cts)$/i

export const BASELINE_REL_PATH = 'scripts/security-optional-baseline.json'

/**
 * Security guard families that MUST each have at least one production-entry test
 * in `tests/security-entry-*.test.ts`.
 */
export interface SecurityGuardEntrySpec {
  readonly id: string
  readonly symbol: string
  readonly file: string
  readonly entryPoint: string
}

export const SECURITY_GUARD_ENTRY_REGISTRY: readonly SecurityGuardEntrySpec[] = Object.freeze([
  {
    id: 'browser-session-refresher',
    symbol: 'admitRefreshTarget',
    file: 'src/server/boundary/auth/browser-session-auth-refresh.ts',
    entryPoint: 'PersonaAuthManager.authenticatePersona',
  },
  {
    id: 'scope-origin-admission',
    symbol: 'assertOriginsWithinProjectScope',
    file: 'src/server/boundary/custody/vault.ts',
    entryPoint: 'createBrowserSessionPersona / registerBrowserSessionPersonaFromAction',
  },
  {
    id: 'state-change-approval-authority',
    symbol: 'authorizeStateChange',
    file: 'src/server/boundary/transport/approval-judge.ts',
    entryPoint: 'authorizeStateChange',
  },
  {
    id: 'provider-stream-sanitizer',
    symbol: 'sanitizeProviderStream',
    file: 'src/server/runtime/llm/provider-stream.ts',
    entryPoint: 'sanitizeProviderStream / scrubOutboundProviderRequest',
  },
  {
    id: 'persona-secret-needles',
    symbol: 'buildPersonaSecretNeedles',
    file: 'src/server/boundary/custody/vault.ts',
    entryPoint: 'VerifyRpcServer / createEgressSanitizer',
  },
  {
    id: 'host-minted-oracle-stamps',
    symbol: 'verifyReceipt',
    file: 'src/server/kernel/receipts/proof-receipt-8.ts',
    entryPoint: 'verifyReceipt / HostMintedOracle',
  },
])

export interface SecurityOptionalBaseline {
  version: 1
  description: string
  baselinedKeys: string[]
}

export interface SecurityOptionalAuditResult {
  ok: boolean
  rootDir: string
  filesScanned: number
  srcFilesScannedForTestImports: number
  hits: SecurityOptionalHit[]
  zeroToleranceHits: SecurityOptionalHit[]
  newBaselinedViolations: SecurityOptionalHit[]
  baselinedHitsCount: number
  baselineTotal: number
  resolvedBaselineKeys: string[]
  /** Current hit key -> baseline key it consumed through a ledger alias (re-keyed moves only). */
  aliasedBaselineMatches: Record<string, string>
  /** Ledger-recorded `from` paths still present as pure re-export shims (skipped in the server scan). */
  ledgerShims: string[]
  entryGuardCoverage: Array<{ id: string; covered: boolean; testFiles: string[] }>
  regressions: string[]
  durationMs: number
}

function toPosix(p: string): string {
  return sep === '/' ? p : p.split(sep).join(posix.sep)
}

function collectTsFiles(rootDir: string, relDir: string, includeTests: boolean): string[] {
  const absDir = join(rootDir, relDir)
  if (!existsSync(absDir)) return []
  const out: string[] = []
  const walk = (dir: string) => {
    const entries = readdirSync(dir, { withFileTypes: true })
    entries.sort((a, b) => a.name.localeCompare(b.name))
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue
      const full = join(dir, entry.name)
      if (entry.isDirectory()) {
        if (EXCLUDED_DIRS.has(entry.name)) continue
        walk(full)
      } else if (entry.isFile() && TS_EXT_RE.test(entry.name) && !entry.name.endsWith('.d.ts')) {
        const rel = toPosix(relative(rootDir, full))
        if (includeTests || !TEST_FILE_RE.test(rel)) out.push(rel)
      }
    }
  }
  walk(absDir)
  return out
}

function isTestImportSpecifier(rootDir: string, fromRel: string, spec: string): boolean {
  if (!spec.startsWith('.')) return false
  const resolvedAbs = resolve(rootDir, dirname(fromRel), spec)
  const resolvedRel = toPosix(relative(rootDir, resolvedAbs))
  if (resolvedRel === 'tests' || resolvedRel.startsWith('tests/') || resolvedRel.includes('/tests/')) {
    return true
  }
  if (TEST_FILE_RE.test(resolvedRel)) return true
  return false
}

const fileCache = perFileFindingsCache(SECURITY_OPTIONAL_SCAN_MODULE_URL)

export function scanSourceForTestHelperImports(rootDir: string): {
  filesScanned: number
  hits: SecurityOptionalHit[]
} {
  const srcFiles = collectTsFiles(rootDir, 'src', false)
  const hits: SecurityOptionalHit[] = []

  for (const rel of srcFiles) {
    const abs = join(rootDir, rel)
    const src = readFileSync(abs, 'utf8')
    // Whether a specifier lands in a test tree depends on the checkout path, so that part is never cached.
    for (const { spec, line } of fileCache.findings('relative-imports', rel, src, scanRelativeImports)) {
      if (!isTestImportSpecifier(rootDir, rel, spec)) continue
      hits.push({
        key: `${rel}::import::${spec}`,
        file: rel,
        line,
        kind: 'test_helper_import_in_src',
        name: spec,
        container: '<module>',
        detail: `Production source file "${rel}" must never import test helper/module "${spec}".`,
      })
    }
  }

  return { filesScanned: srcFiles.length, hits }
}

export function scanEntryGuardTestCoverage(rootDir: string): Array<{
  id: string
  covered: boolean
  testFiles: string[]
}> {
  const testsDir = join(rootDir, 'tests')
  const entryTestFiles: Array<{ rel: string; text: string }> = []
  if (existsSync(testsDir)) {
    for (const entry of readdirSync(testsDir, { withFileTypes: true })) {
      if (!entry.isFile()) continue
      if (!/^security-entry-.*\.test\.ts$/.test(entry.name)) continue
      const rel = `tests/${entry.name}`
      entryTestFiles.push({ rel, text: readFileSync(join(testsDir, entry.name), 'utf8') })
    }
  }

  return SECURITY_GUARD_ENTRY_REGISTRY.map(spec => {
    const matchedFiles = entryTestFiles
      .filter(f => f.text.includes(spec.id) && f.text.includes(spec.symbol))
      .map(f => f.rel)
      .sort()
    return {
      id: spec.id,
      covered: matchedFiles.length > 0,
      testFiles: matchedFiles,
    }
  })
}

function parseBaselineKeys(text: string): Set<string> {
  const raw = JSON.parse(text) as Partial<SecurityOptionalBaseline>
  const keys = Array.isArray(raw.baselinedKeys) ? raw.baselinedKeys.filter((k): k is string => typeof k === 'string') : []
  return new Set(keys)
}

export function loadBaseline(rootDir: string, baselinePath = join(rootDir, BASELINE_REL_PATH)): Set<string> {
  if (!existsSync(baselinePath)) return new Set()
  return parseBaselineKeys(readFileSync(baselinePath, 'utf8'))
}

/** Candidate baseline keys with no one-to-one lineage match in the base ref's baseline (base-relative additions). */
export function addedSecurityOptionalKeys(
  base: ReadonlySet<string>,
  candidate: ReadonlySet<string>,
  ledger: PathMoveLedger,
): string[] {
  const matches = matchBaselinedKeys([...candidate], base, ledger)
  return [...candidate].filter(k => !matches.has(k)).sort().map(k => `${k} added to the removal-only baseline`)
}

/**
 * One-to-one, lineage-aware baseline matching. Exact keys are consumed first; each remaining hit then
 * consumes at most one still-unconsumed baseline key among its ledger lineage aliases
 * (`expandKeyAliases`). Returns hit key -> consumed baseline key. Identity with an empty ledger.
 */
export function matchBaselinedKeys(
  hitKeys: readonly string[],
  baselineKeys: ReadonlySet<string>,
  ledger: PathMoveLedger,
): Map<string, string> {
  const matched = new Map<string, string>()
  const consumed = new Set<string>()
  const ordered = [...new Set(hitKeys)].sort()
  for (const key of ordered) {
    if (baselineKeys.has(key)) {
      matched.set(key, key)
      consumed.add(key)
    }
  }
  if (ledger.moves.length === 0) return matched
  for (const key of ordered) {
    if (matched.has(key)) continue
    const alias = expandKeyAliases(key, ledger).slice(1).find(k => baselineKeys.has(k) && !consumed.has(k))
    if (alias === undefined) continue
    matched.set(key, alias)
    consumed.add(alias)
  }
  return matched
}

export interface ScanSecurityOptionalOptions {
  baselinePath?: string
  skipEntryCoverage?: boolean
  /** Move-ledger override (default: `loadRepoMoveLedger(rootDir)`; fails closed when malformed). */
  moveLedger?: PathMoveLedger
}

export function scanSecurityOptional(
  rootDir: string,
  options: ScanSecurityOptionalOptions = {},
): SecurityOptionalAuditResult {
  const t0 = Date.now()
  const ledger = options.moveLedger ?? loadRepoMoveLedger(rootDir)
  const shimSources = new Set(ledger.moves.map(m => m.from))
  const ledgerShims: string[] = []
  const serverFiles = collectTsFiles(rootDir, 'src/server', false)
  const hits: SecurityOptionalHit[] = []

  for (const rel of serverFiles) {
    const abs = join(rootDir, rel)
    if (!statSync(abs).isFile()) continue
    if (shimSources.has(rel) && isPureReexportShim(abs)) {
      ledgerShims.push(rel)
      continue
    }
    const src = readFileSync(abs, 'utf8')
    hits.push(...fileCache.findings('server-inputs', rel, src, scanSecurityInputs))
  }

  // 2. Scan all production `src/**` for forbidden imports of `tests/**` helpers.
  const testImportScan = scanSourceForTestHelperImports(rootDir)
  hits.push(...testImportScan.hits)

  // 3. Verify every security guard family has at least one production-entry test.
  const entryGuardCoverage = options.skipEntryCoverage
    ? SECURITY_GUARD_ENTRY_REGISTRY.map(spec => ({ id: spec.id, covered: true, testFiles: [] as string[] }))
    : scanEntryGuardTestCoverage(rootDir)
  for (const cov of entryGuardCoverage) {
    if (!cov.covered) {
      const spec = SECURITY_GUARD_ENTRY_REGISTRY.find(s => s.id === cov.id)!
      hits.push({
        key: `entry-coverage::${cov.id}`,
        file: resolveCanonicalPath(spec.file, ledger),
        line: 1,
        kind: 'missing_entry_guard_test',
        name: spec.symbol,
        container: spec.entryPoint,
        detail: `Security guard "${cov.id}" (${spec.file}::${spec.symbol} via ${spec.entryPoint}) has no production-entry test in tests/security-entry-*.test.ts.`,
      })
    }
  }

  const baselineKeys = loadBaseline(rootDir, options.baselinePath)
  const zeroToleranceHits: SecurityOptionalHit[] = []
  const newBaselinedViolations: SecurityOptionalHit[] = []
  const currentBaselinedSet = new Set<string>()
  const aliasedBaselineMatches: Record<string, string> = {}
  let baselinedHitsCount = 0

  const isZeroTolerance = (hit: SecurityOptionalHit): boolean =>
    hit.kind === 'forbidden_test_seam'
    || hit.kind === 'fail_open_early_return'
    || hit.kind === 'test_helper_import_in_src'
    || hit.kind === 'missing_entry_guard_test'
  const baselineMatches = matchBaselinedKeys(hits.filter(h => !isZeroTolerance(h)).map(h => h.key), baselineKeys, ledger)

  for (const hit of hits) {
    const consumed = baselineMatches.get(hit.key)
    if (isZeroTolerance(hit)) {
      zeroToleranceHits.push(hit)
    } else if (consumed !== undefined) {
      baselinedHitsCount += 1
      currentBaselinedSet.add(consumed)
      if (consumed !== hit.key) aliasedBaselineMatches[hit.key] = consumed
    } else {
      newBaselinedViolations.push(hit)
    }
  }

  const resolvedBaselineKeys = [...baselineKeys].filter(k => !currentBaselinedSet.has(k)).sort()
  const regressions: string[] = []
  for (const hit of zeroToleranceHits) {
    regressions.push(`[ZERO-TOLERANCE:${hit.kind}] ${hit.detail}`)
  }
  for (const hit of newBaselinedViolations) {
    regressions.push(`[NEW-SECURITY-OPTIONAL:${hit.kind}] ${hit.detail} (key: ${hit.key})`)
  }

  return {
    ok: regressions.length === 0,
    rootDir,
    filesScanned: serverFiles.length,
    srcFilesScannedForTestImports: testImportScan.filesScanned,
    hits,
    zeroToleranceHits,
    newBaselinedViolations,
    baselinedHitsCount,
    baselineTotal: baselineKeys.size,
    resolvedBaselineKeys,
    aliasedBaselineMatches,
    ledgerShims,
    entryGuardCoverage,
    regressions,
    durationMs: Date.now() - t0,
  }
}

export function writeRemovalOnlyBaseline(
  rootDir: string,
  options: { baselinePath?: string; moveLedger?: PathMoveLedger } = {},
): { writtenKeys: string[]; prunedCount: number } {
  const baselinePath = options.baselinePath ?? join(rootDir, BASELINE_REL_PATH)
  const ledger = options.moveLedger ?? loadRepoMoveLedger(rootDir)
  const result = scanSecurityOptional(rootDir, { baselinePath, skipEntryCoverage: true, moveLedger: ledger })

  if (result.zeroToleranceHits.length > 0) {
    throw new Error(
      `Cannot write baseline while ${result.zeroToleranceHits.length} zero-tolerance violation(s) exist:\n`
      + result.zeroToleranceHits.map(h => `  - ${h.detail}`).join('\n'),
    )
  }

  const currentBaselinedCandidates = result.hits
    .filter(h => h.kind === 'optional_security_input' || h.kind === 'permissive_flag')
    .map(h => h.key)
    .sort()

  const existing = loadBaseline(rootDir, baselinePath)
  // Strictly removal-only: refuse to add keys not already present in the baseline (a ledger-aliased
  // match re-keys its consumed entry onto the current path; allowances never multiply).
  const matches = matchBaselinedKeys(currentBaselinedCandidates, existing, ledger)
  const additions = currentBaselinedCandidates.filter(k => !matches.has(k))
  if (additions.length > 0) {
    throw new Error(
      `Refusing to add ${additions.length} new optional security input(s) to removal-only baseline:\n`
      + additions.map(k => `  - ${k}`).join('\n'),
    )
  }
  const nextKeys = [...new Set(currentBaselinedCandidates)].sort()

  const prunedCount = Math.max(0, existing.size - nextKeys.length)
  const payload: SecurityOptionalBaseline = {
    version: 1,
    description: 'R3-08 removal-only baseline of pre-existing optional security parameters/permissive flags in src/server/**. Zero new entries allowed; prune as debt is removed.',
    baselinedKeys: nextKeys,
  }
  writeFileSync(baselinePath, `${JSON.stringify(payload, null, 2)}\n`, 'utf8')
  return { writtenKeys: nextKeys, prunedCount }
}

export function main(): void {
  const args = process.argv.slice(2)
  const jsonMode = args.includes('--json')
  const writeBaseline = args.includes('--write-baseline')
  const rootDir = resolve(fileURLToPath(new URL('..', import.meta.url)))

  if (writeBaseline) {
    try {
      const res = writeRemovalOnlyBaseline(rootDir)
      process.stdout.write(
        `Wrote ${BASELINE_REL_PATH}: ${res.writtenKeys.length} baselined key(s) (${res.prunedCount} pruned)\n`,
      )
      process.exit(0)
    } catch (err) {
      process.stderr.write(`FAIL: ${err instanceof Error ? err.message : String(err)}\n`)
      process.exit(1)
    }
  }

  const ledger = loadRepoMoveLedger(rootDir)
  const baselinePath = join(rootDir, BASELINE_REL_PATH)
  const gate = enforceBaseRatchet({
    root: rootDir,
    baselineRel: BASELINE_REL_PATH,
    candidate: existsSync(baselinePath) ? loadBaseline(rootDir, baselinePath) : null,
    parse: parseBaselineKeys,
    compare: (base, candidate) => addedSecurityOptionalKeys(base, candidate, ledger),
  })
  for (const m of gate.messages) process.stderr.write(`security-optional: ${m}\n`)
  if (gate.exitCode !== 0) process.exit(gate.exitCode)

  const result = scanSecurityOptional(rootDir, { moveLedger: ledger })
  if (jsonMode) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
  } else if (result.ok) {
    const pruneHint = result.resolvedBaselineKeys.length > 0
      ? ` (${result.resolvedBaselineKeys.length} resolved baseline entry(ies) ready to prune via --write-baseline)`
      : ''
    process.stdout.write(
      `security-optional: PASS (${result.filesScanned} server files, ${result.srcFilesScannedForTestImports} src import-boundary files, `
      + `${result.baselinedHitsCount}/${result.baselineTotal} baselined debt, 0 new optional security inputs, `
      + `0 forbidden test seams, 0 fail-open early returns, `
      + `${result.entryGuardCoverage.filter(c => c.covered).length}/${result.entryGuardCoverage.length} entry guards covered in ${result.durationMs}ms)${pruneHint}\n`,
    )
  } else {
    process.stderr.write(`security-optional: FAIL (${result.regressions.length} violation(s)):\n`)
    for (const r of result.regressions) {
      process.stderr.write(`  - ${r}\n`)
    }
  }
  process.exit(result.ok ? 0 : 1)
}

const isEntrypoint = Boolean(process.argv[1]) && import.meta.url === pathToFileURL(resolve(process.argv[1])).href
if (isEntrypoint) {
  main()
}
