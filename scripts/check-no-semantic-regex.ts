#!/usr/bin/env node
/**
 * Semantic-Regex Ban + Monotonic Ratchet (Council 6 Phase 1, Move 3).
 *
 * Fast (<1.5s), parser-only (`ts.createSourceFile`, no typechecker) AST scan over `src/server/**\/*.ts`
 * (excluding `*.test.ts` / `*.spec.ts` / `*.d.ts`). Authorization semantics must come from structure
 * (CFG, AST, receipts), never from matching app vocabulary (`admin`, `owner`, `tenant`, ...) with regexes or
 * word lists: a renamed guard / cookie / role defeats every such shortcut. Four invariants:
 *
 *   - `NO-SEMANTIC-REGEX` — a regex literal or `RegExp(...)` / `new RegExp(...)` whose pattern contains
 *     >= 2 distinct stems of the locked `SEMANTIC_LEXICON`. Identifier / string arguments of `RegExp(...)` are
 *     resolved through same-file `const` initializers (bounded depth) so building the pattern elsewhere in the
 *     file does not launder it.
 *   - `NO-SEMANTIC-WORDLIST-MATCHER` (anti-laundering) — an array literal (incl. `new Set([...])` /
 *     `new Map([...])` bodies) holding >= 4 string literals, an object literal with >= 4 `UPPER_SNAKE` keys
 *     (`{ UNAUTHORIZED: 1, PERMISSION_DENIED: 2, ... }`), or a split string (any non-identifier delimiter), whose
 *     words carry >= 3 distinct lexicon stems (`CATEGORY_TOKENS`, `AUTH_CHECK_TOKENS`, ...).
 *   - Laundering closures for rule 1: `\x` / `\u` escapes decode and single-letter classes (`[e]`) collapse before
 *     the stem search; `RegExp` reached through parens, casts, or a same-file `const` alias still counts; an exported
 *     regex-source string (`export const X = 'admin|owner'`: alternation, no whitespace) counts at its declaration.
 *   - `MONOTONIC-RATCHET` — per-file, per-rule counts are compared against `scripts/semantic-regex-ratchet.json`:
 *     a file absent from the ratchet must have 0 violations; a count above its baseline fails. Decreases pass
 *     (lower the baseline with `--update-baseline`).
 *   - `TOMBSTONE` — retired identifiers (`tombstones` in the ratchet JSON) may never reappear as an identifier,
 *     property name, or string literal anywhere in the scanned tree. Absolute, never ratcheted.
 *   - Base-relative ratchet — with `KOVO_GATE_BASE_REF` set, the committed ratchet may not raise any allowance (ledger
 *     conserved mass) or drop any tombstone relative to the base ref's ratchet (`scripts/lib/ratchet-base-compare.ts`).
 *
 * Exemption: a regex / word list tagged `// @syntactic-regex: <rfc|wire-grammar|canary|redaction|lexer> <citation>
 * [— reason]` in a real comment (same line or the contiguous comment block directly above; grammar shared with the
 * Bitter-Lesson ratchet in `scripts/lib/syntactic-tag.mts`) is exempt ONLY inside `SYNTACTIC_ALLOWLIST_FILES` (exact
 * codec, redaction, lexer, and grammar-only files; no directory waivers). A free-text tag (unknown kind, bare kind, prose
 * citation) is rejected; a rejected or out-of-allowlist tag is ignored and reported in the reason. A word list of an
 * AST-verified closed enum (`scripts/lib/bl-vocabulary-source.mts`: same-file literal-union pin, exact membership only,
 * not exported) is a discriminant set, never a hit.
 *
 * Usage:
 *   node scripts/check-no-semantic-regex.ts [--root <repo>] [--json]
 *   node scripts/check-no-semantic-regex.ts --update-baseline [--force-init]
 *     `--update-baseline` rewrites the ratchet with the current counts, refusing any increase or new file
 *     unless `--force-init` (initial bootstrap only). Tombstones are preserved.
 *
 * Exit codes: 0 = PASS, 1 = violations / refused update, 2 = usage/IO error.
 */
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { listRepoTree, readRepoTreeFile } from './lib/fast-test-repo-snapshot.mts'
import { comparePooledRuleCounts, loadLiveShimPooling, loadRepoMoveLedger, pooledGroupLabel } from './lib/path-aliases.ts'
import type { PathMoveLedger } from './lib/path-aliases.ts'
import { enforceBaseRatchet, raisedCountTables } from './lib/ratchet-base-compare.ts'
import { perFileFindingsCache, type PerFileFindingsCache } from './lib/static-check-file-cache.mts'
import type { StaticCheckContext } from './lib/static-program-cache.mts'
import {
  scanSemanticSource,
  SEMANTIC_REGEX_SCAN_MODULE_URL,
  type SemanticRuleId,
  type SemanticViolation,
  type Tombstone,
} from './lib/semantic-regex-scan.ts'

export * from './lib/semantic-regex-scan.ts'

export interface SemanticRatchet {
  readonly version: 1
  readonly description?: string
  readonly tombstones: readonly Tombstone[]
  /** `src/server`-relative POSIX path -> per-rule violation count (only non-zero rules / files listed). */
  readonly files: Readonly<Record<string, Readonly<Partial<Record<SemanticRuleId, number>>>>>
}

export interface SemanticCheckReport {
  readonly ok: boolean
  readonly root: string
  readonly filesScanned: number
  /** Every rule-1/rule-2 hit (ratcheted ones included). */
  readonly hits: readonly SemanticViolation[]
  /** Failing violations: ratchet overruns, new-file hits, tombstones. */
  readonly violations: readonly SemanticViolation[]
  readonly counts: Readonly<Record<string, Partial<Record<SemanticRuleId, number>>>>
  /** Files whose current count is below the baseline (ratchet can be lowered). */
  readonly lowerable: readonly string[]
  readonly durationMs: number
}

// ---------------------------------------------------------------------------------------------------------------
// Tree walk + ratchet
// ---------------------------------------------------------------------------------------------------------------

/** Thrown when the `src/server` walk cannot read a subtree; `main` maps it to exit 2. */
class IncompleteScanError extends Error {
  constructor(detail: string) {
    super(`incomplete scan: unreadable subtree src/server/${detail}`)
    this.name = 'IncompleteScanError'
  }
}

const SKIP_FILE_RE = /(?:\.test|\.spec)\.[^./\\]+$|\.d\.ts$/i

function collectTsFiles(dirPath: string, relPrefix: string, out: string[]): void {
  let entries
  try {
    entries = [...listRepoTree(dirPath)]
  } catch (err) {
    // Fail closed: an unreadable subtree is an incomplete scan, never a silent pass.
    throw new IncompleteScanError(`${relPrefix || './'}: ${err instanceof Error ? err.message : String(err)}`)
  }
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
  for (const entry of entries) {
    const rel = `${relPrefix}${entry.name}`
    if (entry.kind === 'directory') {
      if (entry.name === 'node_modules') continue
      collectTsFiles(join(dirPath, entry.name), `${rel}/`, out)
    } else if (entry.kind === 'file' && entry.name.endsWith('.ts') && !SKIP_FILE_RE.test(entry.name)) {
      out.push(rel)
    }
  }
}

export const DEFAULT_BASELINE_REL = 'scripts/semantic-regex-ratchet.json'
export const EMPTY_RATCHET: SemanticRatchet = Object.freeze({ version: 1, tombstones: [], files: {} })

function parseRatchet(text: string, label: string): SemanticRatchet {
  const parsed = JSON.parse(text) as Partial<SemanticRatchet>
  if (parsed.version !== 1 || typeof parsed.files !== 'object' || parsed.files === null) {
    throw new Error(`malformed semantic regex ratchet: ${label}`)
  }
  return { version: 1, description: parsed.description, tombstones: decodeTombstones(parsed.tombstones, label), files: parsed.files }
}

function decodeTombstones(raw: unknown, label: string): Tombstone[] {
  if (!Array.isArray(raw)) throw new Error(`malformed semantic regex ratchet: ${label}: 'tombstones' must be an array`)
  return raw.map((entry: unknown, i): Tombstone => {
    if (typeof entry !== 'object' || entry === null) {
      throw new Error(`malformed semantic regex ratchet: ${label}: tombstones[${i}] must be an object`)
    }
    const { identifier, reason } = entry as Record<string, unknown>
    if (typeof identifier !== 'string' || identifier.length === 0 || typeof reason !== 'string') {
      throw new Error(`malformed semantic regex ratchet: ${label}: tombstones[${i}] needs string 'identifier' and 'reason'`)
    }
    return { identifier, reason }
  })
}

export function loadRatchet(path: string): SemanticRatchet | null {
  return existsSync(path) ? parseRatchet(readFileSync(path, 'utf8'), path) : null
}

/** Per-rule count tables keyed by repo-relative path (ledger-resolvable) for the base-relative comparison. */
function ratchetCountTable(ratchet: SemanticRatchet): Record<string, Record<string, number>> {
  return Object.fromEntries(RULES.map(rule => [
    rule,
    Object.fromEntries(
      Object.entries(ratchet.files).flatMap(([rel, perRule]) => (perRule[rule] ? [[`src/server/${rel}`, perRule[rule]]] : [])),
    ),
  ]))
}

/** Allowances raised (and absolute tombstones dropped) by the branch's ratchet relative to the base ref's ratchet. */
function raisedAboveBase(base: SemanticRatchet, candidate: SemanticRatchet, ledger: PathMoveLedger): string[] {
  const kept = new Set(candidate.tombstones.map(t => t.identifier))
  return [
    ...base.tombstones.filter(t => !kept.has(t.identifier)).map(t => `tombstone '${t.identifier}' removed (tombstones are absolute)`),
    ...raisedCountTables(ratchetCountTable(base), ratchetCountTable(candidate), ledger),
  ]
}

const RULES: readonly SemanticRuleId[] = ['NO-SEMANTIC-REGEX', 'NO-SEMANTIC-WORDLIST-MATCHER']

/**
 * Served from the per-file findings store: the scan reads only the file and the tombstones its raw text mentions (the
 * same `includes` filter `scanSemanticSource` applies), and those are the scan id, so a tombstone edit misses exactly
 * the files that mention it.
 */
function scanCached(cache: PerFileFindingsCache, rel: string, source: string, tombstones: readonly Tombstone[]) {
  const mentioned = tombstones.filter(t => source.includes(t.identifier))
  const scanId = `semantic-regex\0${JSON.stringify(mentioned)}`
  return cache.findings(scanId, rel, source, (r, text) => scanSemanticSource(text, { rel: r, tombstones: mentioned }))
}

export function runSemanticRegexCheck(root: string, ratchet: SemanticRatchet, cache: PerFileFindingsCache): SemanticCheckReport {
  const started = Date.now()
  const serverDir = join(resolve(root), 'src', 'server')
  const files: string[] = []
  collectTsFiles(serverDir, '', files)
  const hits: SemanticViolation[] = []
  const violations: SemanticViolation[] = []
  const counts: Record<string, Partial<Record<SemanticRuleId, number>>> = {}
  for (const rel of files) {
    const source = readRepoTreeFile(join(serverDir, rel))
    const res = scanCached(cache, rel, source, ratchet.tombstones)
    violations.push(...res.tombstones)
    if (res.hits.length === 0) continue
    hits.push(...res.hits)
    const perRule: Partial<Record<SemanticRuleId, number>> = {}
    for (const hit of res.hits) perRule[hit.invariant as SemanticRuleId] = (perRule[hit.invariant as SemanticRuleId] ?? 0) + 1
    counts[rel] = perRule
  }
  // Conserved mass: a validated live-shim split (`liveShimUntil`) is one pooled group; every other file is per-file.
  const toServerRel = (p: string) => (p.startsWith('src/server/') ? p.slice('src/server/'.length) : null)
  const pooling = loadLiveShimPooling(resolve(root), loadRepoMoveLedger(resolve(root)), toServerRel)
  const deltas = comparePooledRuleCounts(counts, ratchet.files, RULES, pooling)
  for (const d of deltas.filter(x => x.current > x.baseline)) {
    const fileHits = hits.filter(h => d.files.includes(h.file) && h.invariant === d.rule)
    const header = d.files.every(f => ratchet.files[f] === undefined)
      ? `new file ${d.key} has ${d.current} ${d.rule} violation(s); files absent from the ratchet must have 0`
      : `${pooledGroupLabel(d)} ${d.rule} count rose ${d.baseline} -> ${d.current}; the ratchet only moves down`
    const at = { file: fileHits[0]?.file ?? d.key, line: fileHits[0]?.line ?? 1 }
    violations.push({ invariant: 'MONOTONIC-RATCHET', ...at, stems: [], reason: header })
    violations.push(...fileHits)
  }
  const lowerable = [...new Set(deltas.filter(d => d.current < d.baseline).map(pooledGroupLabel))]
  return {
    ok: violations.length === 0,
    root: resolve(root),
    filesScanned: files.length,
    hits,
    violations,
    counts,
    lowerable: lowerable.sort(),
    durationMs: Date.now() - started,
  }
}

/**
 * Next ratchet from the current counts. Without `forceInit`, any count above the baseline (or a new file with hits)
 * is refused and listed in `refused`; decreases and deletions always apply.
 */
export function nextRatchet(prev: SemanticRatchet, counts: SemanticCheckReport['counts'], forceInit: boolean): { ratchet: SemanticRatchet; refused: string[] } {
  const refused: string[] = []
  const files: Record<string, Partial<Record<SemanticRuleId, number>>> = {}
  for (const rel of Object.keys(counts).sort()) {
    const base = prev.files[rel]
    const entry: Partial<Record<SemanticRuleId, number>> = {}
    for (const rule of RULES) {
      const cur = counts[rel]![rule] ?? 0
      const allowed = base?.[rule] ?? 0
      if (cur > allowed && !forceInit) {
        refused.push(`${rel} ${rule} ${allowed} -> ${cur}`)
        if (allowed > 0) entry[rule] = allowed
        continue
      }
      if (cur > 0) entry[rule] = cur
    }
    if (Object.keys(entry).length > 0) files[rel] = entry
  }
  return {
    ratchet: {
      version: 1,
      description: prev.description ?? 'Generated by scripts/check-no-semantic-regex.ts --update-baseline. Counts only move down.',
      tombstones: prev.tombstones,
      files,
    },
    refused,
  }
}

/** Stable JSON with one line per file entry (small, reviewable diffs when the ratchet moves down). */
export function serializeRatchet(ratchet: SemanticRatchet): string {
  const head = JSON.stringify({ version: ratchet.version, description: ratchet.description, tombstones: ratchet.tombstones }, null, 2)
  const entries = Object.keys(ratchet.files).sort().map(rel => `    ${JSON.stringify(rel)}: ${JSON.stringify(ratchet.files[rel]).replace(/,"/g, ', "').replace(/":/g, '": ')}`)
  const files = entries.length === 0 ? '{}' : `{\n${entries.join(',\n')}\n  }`
  return `${head.slice(0, -2)},\n  "files": ${files}\n}\n`
}

// ---------------------------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------------------------

export function main(argv: readonly string[] = process.argv.slice(2), ctx?: StaticCheckContext): number {
  const args = [...argv]
  if (args.includes('-h') || args.includes('--help')) {
    console.log('usage: node scripts/check-no-semantic-regex.ts [--root <repo>] [--json] [--update-baseline [--force-init]]')
    return 0
  }
  const valueOf = (flag: string): string | undefined => {
    const i = args.indexOf(flag)
    return i >= 0 ? args[i + 1] : undefined
  }
  const root = resolve(valueOf('--root') ?? process.cwd())
  const baselinePath = resolve(root, DEFAULT_BASELINE_REL)
  const json = args.includes('--json')
  const update = args.includes('--update-baseline')
  const forceInit = args.includes('--force-init')
  if (!existsSync(join(root, 'src', 'server')) || !statSync(join(root, 'src', 'server')).isDirectory()) {
    console.error(`check-no-semantic-regex: src/server not found under ${root}`)
    return 2
  }
  let ratchet: SemanticRatchet | null
  try {
    ratchet = loadRatchet(baselinePath)
  } catch (err) {
    console.error(`check-no-semantic-regex: ${err instanceof Error ? err.message : String(err)}`)
    return 2
  }
  if (!update) {
    let ledger: PathMoveLedger
    try {
      ledger = loadRepoMoveLedger(root)
    } catch (err) {
      console.error(`check-no-semantic-regex: ${err instanceof Error ? err.message : String(err)}`)
      return 2
    }
    const gate = enforceBaseRatchet({
      root,
      baselineRel: relative(root, baselinePath),
      candidate: ratchet,
      parse: parseRatchet,
      compare: (base, candidate) => raisedAboveBase(base, candidate, ledger),
    })
    for (const m of gate.messages) console.error(`check-no-semantic-regex: ${m}`)
    if (gate.exitCode !== 0) return gate.exitCode
  }
  if (ratchet === null && !(update && forceInit)) {
    console.error(`check-no-semantic-regex: ratchet ${baselinePath} missing (bootstrap with --update-baseline --force-init)`)
    return 2
  }
  let report: SemanticCheckReport
  try {
    // Standalone CLIs build the same store the runner's context hands out.
    const cache = (ctx?.findings ?? perFileFindingsCache)(SEMANTIC_REGEX_SCAN_MODULE_URL)
    report = runSemanticRegexCheck(root, ratchet ?? EMPTY_RATCHET, cache)
  } catch (err) {
    if (!(err instanceof IncompleteScanError)) throw err
    console.error(`check-no-semantic-regex: ${err.message}`)
    return 2
  }

  if (update) {
    // Validate tombstones before any write: an outstanding violation exits 1 with the baseline untouched.
    const tombstoneHits = report.violations.filter(v => v.invariant === 'TOMBSTONE')
    if (tombstoneHits.length > 0) {
      for (const v of tombstoneHits) console.error(`src/server/${v.file}:${v.line} [${v.invariant}] ${v.reason}`)
      console.error('check-no-semantic-regex: tombstone violation(s) outstanding; ratchet not written')
      return 1
    }
    const { ratchet: next, refused } = nextRatchet(ratchet ?? EMPTY_RATCHET, report.counts, forceInit)
    if (refused.length > 0) {
      for (const r of refused.slice(0, 25)) console.error(`check-no-semantic-regex: refusing to raise ${r}`)
      if (refused.length > 25) console.error(`check-no-semantic-regex: ... and ${refused.length - 25} more`)
      console.error('check-no-semantic-regex: the ratchet only moves down (--force-init is for the initial bootstrap / reviewed file moves only)')
      return 1
    }
    mkdirSync(dirname(baselinePath), { recursive: true })
    writeFileSync(baselinePath, serializeRatchet(next))
    console.log(`check-no-semantic-regex: ratchet written (${Object.keys(next.files).length} files, ${report.hits.length} hits) -> ${baselinePath}`)
    return 0
  }

  if (json) {
    console.log(JSON.stringify(report, null, 2))
  } else if (report.ok) {
    const lower = report.lowerable.length > 0 ? `; ${report.lowerable.length} file(s) below baseline — lower it with --update-baseline` : ''
    console.log(`check-no-semantic-regex: PASS (${report.filesScanned} files, ${report.hits.length} ratcheted hits, ${report.durationMs}ms${lower})`)
  } else {
    for (const v of report.violations) console.error(`src/server/${v.file}:${v.line} [${v.invariant}] ${v.reason}`)
    console.error(`check-no-semantic-regex: FAIL (${report.filesScanned} files, ${report.violations.length} violation(s), ${report.durationMs}ms)`)
  }
  return report.ok ? 0 : 1
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  process.exit(main())
}
