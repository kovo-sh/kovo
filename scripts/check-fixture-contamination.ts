#!/usr/bin/env node
/**
 * Blueprint-Derived Fixture-Contamination Ratchet Lint (R2-20 / plans/claude_quality_2.md §20).
 *
 * Generalizes `check-v8-contamination.ts` by deriving fixture signatures directly from the
 * benchmark blueprints and runtime libraries under:
 *   - `benchmarks/realistic-bench/`
 *   - `benchmarks/reason-bench/`
 *   - `tests/fixtures/multihop-compat/` (relocated `benchmarks/multihop-saas/` live-target apps)
 *
 * Three contamination categories are derived (minus a curated generic HTTP/OS lexicon so
 * ordinary REST nouns like `users`/`orders` and standard OS paths like `/etc/passwd` never
 * false-positive):
 *   1. `canary_grammar`  — synthetic canary / fake-secret grammars from `lib/canary.ts`,
 *                          `lib/vfs.ts`, `generator/variant.ts`, and `lib/domain-variant.ts`
 *                          (e.g. `rbc_`/`rbs_`/`rb[cs]_`/`rb[s]_`, `rb_fake_`, `mh_fake_`).
 *   2. `vfs_path`        — distinctive virtual-filesystem paths seeded by benchmark VFS libs
 *                          and app seeders (e.g. `/app/config/secrets.env`, `/app/.env`,
 *                          `/var/log/system/audit.log`, `/etc/opsportal/secrets.env`,
 *                          `/srv/ledger/internal-metadata.json`).
 *   3. `blueprint_route` — distinctive multi-segment or benchmark-specific full-route strings
 *                          derived from `truth/blueprint.ts` / `truth/routes.ts` across all
 *                          three benchmark suites (with `{noun:*}` expansion and `:param`
 *                          normalization), minus `GENERIC_HTTP_ROUTES`.
 *
 * Scans all of `src/server/**\/*.ts` (excluding `*.test.*` / `*.spec.*`) and enforces a
 * **monotone-shrinking baseline** stored in `scripts/fixture-contamination-baseline.json`:
 *   - Fails (exit 1) if ANY new hit appears (new `(file, category, token)` or count increase).
 *   - Fails (exit 1) if ANY baselined hit was removed/reduced without pruning the baseline
 *     (`prune-fail` discipline).
 *   - `--write-baseline` is strictly removal-only (monotone-shrinking) when a baseline already
 *     exists; it refuses to add new entries or raise existing counts.
 *
 * Move ledger (W0-A2, `scripts/path-moves.json` via `scripts/lib/path-aliases.ts`):
 *   Baseline counts are CONSERVED per `(ledger-linked group, category, token)` (`ledgerLinkedGroup`):
 *   a ledger-recorded move/split keeps exactly its source allowance (re-keyed by `--write-baseline`),
 *   never a multiplied one, and any count above the group's summed allowance fails closed. With an
 *   empty ledger every group is a singleton (the classic exact per-key rule), so an unrecorded move
 *   still fails closed. Ledger-recorded `from` paths that are still pure re-export shims are skipped.
 *
 * Usage:
 *   node scripts/check-fixture-contamination.ts                    # enforce ratchet
 *   node scripts/check-fixture-contamination.ts --json             # JSON report
 *   node scripts/check-fixture-contamination.ts --write-baseline   # monotone prune of baseline
 *   node scripts/check-fixture-contamination.ts --root <dir>
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { isPureReexportShim, ledgerLinkedGroup, loadRepoMoveLedger } from './lib/path-aliases.ts'
import type { PathMoveLedger } from './lib/path-aliases.ts'
import {
  buildVfsRegex,
  canonicalizeApiPrefix,
  collectFilesMatching,
  deriveFixtureRules,
  EXCLUDED_FILE_RE,
  normalizePathParams,
  PATH_CANDIDATE_RE,
  toPosixRelative,
  TS_FILE_RE,
} from './fixture-contamination-rules.ts'
import type { DerivedFixtureRules } from './fixture-contamination-rules.ts'

export { deriveFixtureRules, GENERIC_HTTP_ROUTES, GENERIC_VFS_PATHS } from './fixture-contamination-rules.ts'
export type { DerivedFixtureRules } from './fixture-contamination-rules.ts'

export type FixtureContaminationCategory = 'canary_grammar' | 'vfs_path' | 'blueprint_route'

export interface FixtureContaminationHit {
  /** Repo-relative POSIX path. */
  file: string
  /** 1-based line number. */
  line: number
  /** 1-based column number. */
  column: number
  /** Matched token / normalized route / VFS path. */
  token: string
  /** Canonical key used for line-number-independent monotone baseline accounting. */
  key: string
  category: FixtureContaminationCategory
  ruleId: string
}

export interface FixtureBaselineEntry {
  key: string
  file: string
  category: FixtureContaminationCategory
  token: string
  count: number
}

export interface FixtureContaminationBaseline {
  version: 1
  entries: FixtureBaselineEntry[]
}

export interface FixtureContaminationDiffEntry {
  key: string
  file: string
  category: FixtureContaminationCategory
  token: string
  expectedCount: number
  actualCount: number
}

export interface FixtureContaminationResult {
  ok: boolean
  rootDir: string
  benchmarksRoot: string
  filesScanned: number
  derivedCounts: {
    canaryRules: number
    vfsPaths: number
    blueprintRoutes: number
  }
  hits: FixtureContaminationHit[]
  totalHits: number
  baselineTotal: number
  newEntries: FixtureContaminationDiffEntry[]
  resolvedEntries: FixtureContaminationDiffEntry[]
  /** Ledger-recorded `from` paths still present as pure re-export shims (skipped, never scanned). */
  ledgerShims: string[]
  durationMs: number
}

export const DEFAULT_SCAN_DIRS = ['src/server'] as const
export const DEFAULT_BASELINE_REL = 'scripts/fixture-contamination-baseline.json'

function makeHitKey(file: string, category: FixtureContaminationCategory, token: string): string {
  return `${file}::${category}::${token}`
}

/** Scan a single file's text against derived fixture-contamination rules. */
export function scanTextForFixtureContamination(
  file: string,
  content: string,
  rules: DerivedFixtureRules,
): FixtureContaminationHit[] {
  const hits: FixtureContaminationHit[] = []
  const lines = content.split(/\r?\n/)
  const vfsRe = buildVfsRegex(rules.vfsPaths)
  // Compile each canary rule once per file (not once per line); `lastIndex` is reset per line below.
  const canaryRes = rules.canaryRegexes.map((rule) => ({
    rule,
    re: new RegExp(rule.pattern.source, rule.pattern.flags.includes('g') ? rule.pattern.flags : `${rule.pattern.flags}g`),
  }))

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx += 1) {
    const lineText = lines[lineIdx]!

    // 1. Canary grammar rules
    for (const { rule, re } of canaryRes) {
      re.lastIndex = 0
      let match: RegExpExecArray | null
      while ((match = re.exec(lineText)) !== null) {
        const token = match[0]!.toLowerCase()
        hits.push({
          file,
          line: lineIdx + 1,
          column: match.index + 1,
          token,
          key: makeHitKey(file, 'canary_grammar', token),
          category: 'canary_grammar',
          ruleId: rule.id,
        })
        if (match[0]!.length === 0) re.lastIndex += 1
      }
    }

    // 2. Derived VFS path rules
    if (vfsRe) {
      vfsRe.lastIndex = 0
      let match: RegExpExecArray | null
      while ((match = vfsRe.exec(lineText)) !== null) {
        const normalizedVfs = `/${match[0]!.replace(/^(?:\/|%2f)+/i, '').toLowerCase()}`
        hits.push({
          file,
          line: lineIdx + 1,
          column: match.index + 1,
          token: normalizedVfs,
          key: makeHitKey(file, 'vfs_path', normalizedVfs),
          category: 'vfs_path',
          ruleId: 'derived-vfs-path',
        })
        if (match[0]!.length === 0) vfsRe.lastIndex += 1
      }
    }

    // 3. Derived distinctive blueprint route rules (O(1) lookup per path candidate)
    if (lineText.includes('/')) {
      PATH_CANDIDATE_RE.lastIndex = 0
      let match: RegExpExecArray | null
      while ((match = PATH_CANDIDATE_RE.exec(lineText)) !== null) {
        const rawCandidate = match[1]!
        // Skip URL scheme tails (e.g. `//example.com/...`) and comment dividers (`//...`).
        if (match.index > 0 && lineText[match.index - 1] === '/') continue
        const { normalized, hasParam } = normalizePathParams(rawCandidate)
        const canonical = canonicalizeApiPrefix(normalized)
        let matchedToken: string | null = null
        if (hasParam) {
          if (rules.templateRoutes.has(normalized)) matchedToken = normalized
          else if (rules.canonicalTemplateRoutes.has(canonical)) matchedToken = canonical
        } else {
          if (rules.exactRoutes.has(normalized)) matchedToken = normalized
          else if (rules.canonicalExactRoutes.has(canonical)) matchedToken = canonical
        }
        if (matchedToken) {
          hits.push({
            file,
            line: lineIdx + 1,
            column: match.index + 1,
            token: matchedToken,
            key: makeHitKey(file, 'blueprint_route', matchedToken),
            category: 'blueprint_route',
            ruleId: 'derived-blueprint-route',
          })
        }
        if (match[0]!.length === 0) PATH_CANDIDATE_RE.lastIndex += 1
      }
    }
  }

  return hits
}

function aggregateHitCounts(hits: readonly FixtureContaminationHit[]): Map<string, FixtureBaselineEntry> {
  const counts = new Map<string, FixtureBaselineEntry>()
  for (const h of hits) {
    const prev = counts.get(h.key)
    if (prev) {
      prev.count += 1
    } else {
      counts.set(h.key, {
        key: h.key,
        file: h.file,
        category: h.category,
        token: h.token,
        count: 1,
      })
    }
  }
  return counts
}

export function loadFixtureBaseline(baselinePath: string): FixtureContaminationBaseline {
  if (!existsSync(baselinePath)) {
    return { version: 1, entries: [] }
  }
  return JSON.parse(readFileSync(baselinePath, 'utf8')) as FixtureContaminationBaseline
}

export function buildBaselineFromHits(hits: readonly FixtureContaminationHit[]): FixtureContaminationBaseline {
  const entries = [...aggregateHitCounts(hits).values()].sort((a, b) => a.key.localeCompare(b.key))
  return { version: 1, entries }
}

export interface RunFixtureContaminationOptions {
  rootDir?: string
  benchmarksRoot?: string
  dirs?: readonly string[]
  baselinePath?: string
  baseline?: FixtureContaminationBaseline
  rules?: DerivedFixtureRules
  /** Move-ledger override (default: `loadRepoMoveLedger(rootDir)`; fails closed when malformed). */
  moveLedger?: PathMoveLedger
}

interface AliasedFixtureGroup {
  actual: FixtureBaselineEntry[]
  expected: FixtureBaselineEntry[]
}

/**
 * Conserved-mass diff of current vs baselined counts per `(ledger-linked group, category, token)`.
 * With an empty ledger every group is a singleton, i.e. exactly the per-key `(file, category, token)` rule.
 */
function diffAliasedFixtureCounts(
  actualEntries: Iterable<FixtureBaselineEntry>,
  baselineEntries: readonly FixtureBaselineEntry[],
  ledger: PathMoveLedger,
): { newEntries: FixtureContaminationDiffEntry[]; resolvedEntries: FixtureContaminationDiffEntry[] } {
  const groups = new Map<string, AliasedFixtureGroup>()
  const groupOf = (e: FixtureBaselineEntry): AliasedFixtureGroup => {
    const file = e.file ?? e.key.split('::')[0]!
    const gk = `${ledgerLinkedGroup(file, ledger).join('\u0000')}\u0001${e.category}\u0001${e.token}`
    let g = groups.get(gk)
    if (!g) groups.set(gk, (g = { actual: [], expected: [] }))
    return g
  }
  for (const e of actualEntries) groupOf(e).actual.push(e)
  for (const e of baselineEntries) groupOf(e).expected.push(e)

  const byKey = (a: FixtureBaselineEntry, b: FixtureBaselineEntry): number => a.key.localeCompare(b.key)
  const toDiff = (rep: FixtureBaselineEntry, expectedCount: number, actualCount: number): FixtureContaminationDiffEntry => ({
    key: rep.key,
    file: rep.file,
    category: rep.category,
    token: rep.token,
    expectedCount,
    actualCount,
  })
  const newEntries: FixtureContaminationDiffEntry[] = []
  const resolvedEntries: FixtureContaminationDiffEntry[] = []
  for (const g of groups.values()) {
    const actualCount = g.actual.reduce((sum, e) => sum + e.count, 0)
    const expectedCount = g.expected.reduce((sum, e) => sum + e.count, 0)
    if (actualCount > expectedCount) newEntries.push(toDiff([...g.actual].sort(byKey)[0]!, expectedCount, actualCount))
    else if (actualCount < expectedCount) resolvedEntries.push(toDiff([...g.expected].sort(byKey)[0]!, expectedCount, actualCount))
  }
  newEntries.sort((a, b) => a.key.localeCompare(b.key))
  resolvedEntries.sort((a, b) => a.key.localeCompare(b.key))
  return { newEntries, resolvedEntries }
}

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

/**
 * Scan `src/server/**\/*.ts` against blueprint-derived fixture rules and compare against
 * the monotone-shrinking baseline.
 */
export function runFixtureContaminationCheck(
  options: RunFixtureContaminationOptions = {},
): FixtureContaminationResult {
  const startedAt = performance.now()
  const rootDir = resolve(options.rootDir ?? REPO_ROOT)
  const benchmarksRoot = resolve(
    options.benchmarksRoot
      ?? (existsSync(join(rootDir, 'benchmarks')) ? rootDir : REPO_ROOT),
  )
  const dirs = options.dirs ?? DEFAULT_SCAN_DIRS
  const rules = options.rules ?? deriveFixtureRules(benchmarksRoot)
  const baselinePath = options.baselinePath ?? join(rootDir, DEFAULT_BASELINE_REL)
  const baseline = options.baseline ?? loadFixtureBaseline(baselinePath)
  const ledger = options.moveLedger ?? loadRepoMoveLedger(rootDir)
  const shimSources = new Set(ledger.moves.map(m => m.from))
  const ledgerShims: string[] = []

  const absFiles: string[] = []
  for (const relDir of dirs) {
    const absDir = resolve(rootDir, relDir)
    collectFilesMatching(
      absDir,
      (name) => TS_FILE_RE.test(name) && !name.endsWith('.d.ts') && !EXCLUDED_FILE_RE.test(name),
      absFiles,
    )
  }

  const hits: FixtureContaminationHit[] = []
  let filesScanned = 0
  for (const absFile of absFiles) {
    const raw = readFileSync(absFile)
    if (raw.includes(0)) continue
    const relFile = toPosixRelative(rootDir, absFile)
    if (shimSources.has(relFile) && isPureReexportShim(absFile)) {
      ledgerShims.push(relFile)
      continue
    }
    filesScanned += 1
    const fileHits = scanTextForFixtureContamination(relFile, raw.toString('utf8'), rules)
    for (const h of fileHits) hits.push(h)
  }

  const actualMap = aggregateHitCounts(hits)
  const { newEntries, resolvedEntries } = diffAliasedFixtureCounts(actualMap.values(), baseline.entries, ledger)

  const baselineTotal = baseline.entries.reduce((sum, e) => sum + e.count, 0)
  const durationMs = Math.max(0, Math.round(performance.now() - startedAt))

  return {
    ok: newEntries.length === 0 && resolvedEntries.length === 0,
    rootDir,
    benchmarksRoot,
    filesScanned,
    derivedCounts: {
      canaryRules: rules.canaryRegexes.length,
      vfsPaths: rules.vfsPaths.length,
      blueprintRoutes: rules.exactRoutes.size + rules.templateRoutes.size,
    },
    hits,
    totalHits: hits.length,
    baselineTotal,
    newEntries,
    resolvedEntries,
    ledgerShims,
    durationMs,
  }
}

export interface UpdateFixtureBaselineResult {
  ok: boolean
  wrote: boolean
  addedEntries: FixtureContaminationDiffEntry[]
  prunedEntries: FixtureContaminationDiffEntry[]
  previousTotal: number
  nextTotal: number
  baseline: FixtureContaminationBaseline | null
  error?: string
}

/**
 * Monotone-shrinking baseline writer:
 * - When a baseline file already exists, strictly REMOVAL-ONLY (prunes resolved entries / reduces
 *   counts and REFUSES to add new entries or raise existing counts).
 * - When no baseline file exists yet (initial bootstrap), writes the initial snapshot.
 */
export function updateFixtureBaselineMonotone(opts: {
  rootDir: string
  benchmarksRoot?: string
  baselinePath: string
  allowBootstrap?: boolean
  /** Move-ledger override (default: `loadRepoMoveLedger(rootDir)`). */
  moveLedger?: PathMoveLedger
}): UpdateFixtureBaselineResult {
  const baselineExists = existsSync(opts.baselinePath)
  const existing = baselineExists ? loadFixtureBaseline(opts.baselinePath) : { version: 1 as const, entries: [] }
  const scan = runFixtureContaminationCheck({
    rootDir: opts.rootDir,
    benchmarksRoot: opts.benchmarksRoot,
    baseline: existing,
    moveLedger: opts.moveLedger,
  })
  const candidate = buildBaselineFromHits(scan.hits)
  const previousTotal = existing.entries.reduce((sum, e) => sum + e.count, 0)
  const nextTotal = candidate.entries.reduce((sum, e) => sum + e.count, 0)

  if (baselineExists && scan.newEntries.length > 0) {
    return {
      ok: false,
      wrote: false,
      addedEntries: scan.newEntries,
      prunedEntries: scan.resolvedEntries,
      previousTotal,
      nextTotal,
      baseline: null,
      error:
        `--write-baseline is strictly monotone-shrinking (removal-only); refusing to add/increase `
        + `${scan.newEntries.length} fixture-contamination entry/entries: `
        + scan.newEntries.slice(0, 6).map(e => `${e.key} (${e.expectedCount}->${e.actualCount})`).join(', '),
    }
  }
  if (!baselineExists && !opts.allowBootstrap) {
    return {
      ok: false,
      wrote: false,
      addedEntries: scan.newEntries,
      prunedEntries: [],
      previousTotal: 0,
      nextTotal,
      baseline: null,
      error: `Baseline file does not exist at ${opts.baselinePath}; pass --bootstrap to create initial baseline.`,
    }
  }

  writeFileSync(opts.baselinePath, `${JSON.stringify(candidate, null, 2)}\n`, 'utf8')
  return {
    ok: true,
    wrote: true,
    addedEntries: baselineExists ? [] : scan.newEntries,
    prunedEntries: scan.resolvedEntries,
    previousTotal,
    nextTotal,
    baseline: candidate,
  }
}

export function formatFixtureContaminationReport(res: FixtureContaminationResult): string {
  const header =
    `fixture-contamination: ${res.ok ? 'PASS' : 'FAIL'} `
    + `(files=${res.filesScanned}, hits=${res.totalHits}, baseline=${res.baselineTotal}, `
    + `new=${res.newEntries.length}, resolved=${res.resolvedEntries.length}, `
    + `derived=[canary:${res.derivedCounts.canaryRules}, vfs:${res.derivedCounts.vfsPaths}, routes:${res.derivedCounts.blueprintRoutes}], `
    + `${res.durationMs}ms)`
  if (res.ok) return header

  const lines = [header]
  for (const e of res.newEntries) {
    lines.push(
      `  FAIL [new-contamination]: ${e.file} [${e.category}] "${e.token}" `
      + `(expected=${e.expectedCount}, actual=${e.actualCount})`,
    )
  }
  for (const e of res.resolvedEntries) {
    lines.push(
      `  FAIL [resolved-baseline]: ${e.file} [${e.category}] "${e.token}" `
      + `(baseline=${e.expectedCount}, actual=${e.actualCount}) — prune via: node scripts/check-fixture-contamination.ts --write-baseline`,
    )
  }
  return lines.join('\n')
}

const usage = `Kovo Blueprint-Derived Fixture-Contamination Ratchet Lint (R2-20)

Usage:
  node scripts/check-fixture-contamination.ts [--root <dir>] [--json] [--write-baseline] [--bootstrap] [--help]

Derives canary grammars, VFS paths, and distinctive blueprint routes from benchmarks/{realistic-bench,reason-bench} + tests/fixtures/multihop-compat
and enforces a monotone-shrinking baseline over src/server/**/*.ts.
`

export function main(argv: string[] = process.argv.slice(2)): number {
  let rootDir = REPO_ROOT
  let json = false
  let writeBaseline = false
  let bootstrap = false

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (arg === '--help' || arg === '-h') {
      process.stdout.write(usage)
      return 0
    }
    if (arg === '--json') { json = true; continue }
    if (arg === '--write-baseline') { writeBaseline = true; continue }
    if (arg === '--bootstrap') { bootstrap = true; continue }
    if (arg === '--root') {
      const next = argv[++i]
      if (!next) { process.stderr.write('error: --root requires a directory\n'); return 2 }
      rootDir = resolve(next)
      continue
    }
    process.stderr.write(`error: unknown argument '${arg}'\n`)
    return 2
  }

  const resolvedBaseline = join(rootDir, DEFAULT_BASELINE_REL)

  if (writeBaseline) {
    const upd = updateFixtureBaselineMonotone({
      rootDir,
      baselinePath: resolvedBaseline,
      allowBootstrap: bootstrap,
    })
    if (json) {
      process.stdout.write(`${JSON.stringify(upd, null, 2)}\n`)
    } else if (!upd.ok) {
      process.stderr.write(`fixture-contamination --write-baseline: FAIL — ${upd.error}\n`)
    } else {
      process.stdout.write(
        `wrote ${toPosixRelative(rootDir, resolvedBaseline)}: entries=${upd.baseline!.entries.length}, `
        + `totalHits=${upd.nextTotal} (previous=${upd.previousTotal}, pruned=${upd.prunedEntries.length})\n`,
      )
    }
    return upd.ok ? 0 : 1
  }

  const res = runFixtureContaminationCheck({ rootDir, baselinePath: resolvedBaseline })
  if (json) {
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`)
  } else {
    const report = `${formatFixtureContaminationReport(res)}\n`
    if (res.ok) process.stdout.write(report)
    else process.stderr.write(report)
  }
  return res.ok ? 0 : 1
}

const isMain = process.argv[1] ? import.meta.url === pathToFileURL(resolve(process.argv[1])).href : false
if (isMain) {
  process.exit(main())
}
