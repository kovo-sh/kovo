/**
 * `$0` Bitter-Lesson subsystem debt scanner + audit ledger for `scripts/next-council-gate.mjs`
 * (`AUTO_BL_AUDIT`). Scans each `src/server/<subdir>` cluster (non-test `.ts` files, LOC,
 * AST regex-heuristic line hits, frozen string/regex wordlists), routes routable clusters to `BL_AUDIT_ROUTE`,
 * and compares against `bl-audit-ledger.json` (`{ subdirs: { <subdir>: { lastAuditedSha, auditedAt } } }`).
 *
 * The same per-file scan (`scanBlHeuristicFiles`) feeds the pain-weighted cluster ranker (`rankBlClusters`,
 * cross-joined read-only with live Gate-2 veto codes) and the shrink-only ratchet
 * (`scripts/check-bl-heuristic-ratchet.mts`) used by `scripts/bitter-lesson-factory.mts`.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, relative, sep } from 'node:path'
import ts from 'typescript-v6'
import { unwrapExpression } from './ts-unwrap-expression.mts'
import { atomicWriteJsonSync } from './atomic-json.mts'
import { isWhitespaceOnlyRegexLiteral } from './bl-whitespace-regex.mts'
import {
  BL_HEURISTIC_BASELINE_SCHEMA,
  BL_ROOT_CLUSTER,
  blSubdirOf,
  decodeBlHeuristicBaseline,
} from './bl-baseline-format.mts'

export { BL_HEURISTIC_BASELINE_SCHEMA, BL_ROOT_CLUSTER, blSubdirOf }

export const BL_AUDIT_LEDGER_SCHEMA = 'kovo.bl-audit-ledger/v1'
export const BL_AUDIT_THRESHOLDS = Object.freeze({
  minRegexHits: 250,
  minLoc: 10_000,
  /** Non-test commits touching the cluster since `lastAuditedSha` that make an audit stale. */
  staleCommits: 50,
})
/**
 * `AUTO_BL_AUDIT` route: the persistent Research rooms are retired (`DECISION: RETIRE-RESEARCH-ROOMS`);
 * `@coordinator` spawns a fresh ephemeral Gemini subagent per audit synthesis and kills it on completion.
 */
export const BL_AUDIT_ROUTE = '@coordinator'
/** `src/server/<subdir>` clusters eligible for `AUTO_BL_AUDIT`; unlisted dirs are never routed. */
const BL_AUDIT_ROUTABLE_SUBDIRS: ReadonlySet<string> = new Set([
  ...['discovery', 'boundary', 'engine', 'orchestration', 'verify'],
  ...['core', 'protocol', 'kernel', 'runtime', 'remediation'],
])
/** Test files never count toward a cluster's debt (same exclusions as `commitsSinceAudit`). */
const isTestPath = (name: string) => name.endsWith('.test.ts') || name === '__tests__'

export interface BlAuditEntry {
  lastAuditedSha: string
  auditedAt: string
}
export interface BlAuditLedger {
  schema: string
  subdirs: Record<string, BlAuditEntry>
}
export interface BlHeuristicCounts {
  /** Distinct lines hosting a `regexDefinitions` node or a `_RE`-named reference (`BL_REGEX_AGGREGATION`). */
  regexHits: number
  /** Frozen string/regex wordlists: `new Set([...])` / `Object.freeze([...])` over literals only. */
  wordlistSets: number
}
/** How `regexHits` is aggregated (recorded as scan provenance beside `commit` / `timestamp`). */
export const BL_REGEX_AGGREGATION = 'ast-regex-definitions-and-references'
/**
 * Structured regex inventory behind the line metric (`regexHits` stays the ratchet signal):
 * `regexDefinitions` = AST regex literals + `RegExp(...)` / `new RegExp(...)` constructions;
 * `regexReferences` = identifier uses (never declaration / import / export names) of a binding initialised
 * with a regex definition in the same file, or of a `_RE`-named binding (the historical metric's convention).
 */
export interface BlRegexInventory {
  regexDefinitions: number
  regexReferences: number
}
export interface BlFileScan extends BlHeuristicCounts, BlRegexInventory {
  /** Scan-root-relative posix path (`discovery/audit/x.ts`). */
  file: string
  loc: number
}
export interface BlClusterScan extends BlHeuristicCounts {
  subdir: string
  files: number
  loc: number
}
export interface BlAuditCandidate extends BlClusterScan {
  /** Audit route handle (always `BL_AUDIT_ROUTE`); field name kept for JSON-shape compatibility. */
  researchRoom: string
  lastAuditedSha: string | null
  auditedAt: string | null
  /** `null` when never audited; otherwise non-test commits since `lastAuditedSha`. */
  commitsSinceAudit: number | null
  reason: 'never_audited' | 'stale_audit' | 'audit_sha_unreachable'
}

const failWith = (message: string, exitCode: number) =>
  Object.assign(new Error(message), { exitCode })
const isRecord = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && !Array.isArray(v)

function walkTs(dir: string, acc: string[]): string[] {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name)
    if (isTestPath(e.name)) continue
    if (e.isDirectory()) walkTs(p, acc)
    else if (e.isFile() && e.name.endsWith('.ts')) acc.push(p)
  }
  return acc
}

const byKey = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)
/** An adjacent `// @syntactic-regex: <reason>` (same line or the line above) exempts a wire-syntax regex / list. */
const SYNTACTIC_TAG = '// @syntactic-regex:'
const WORDLIST_HINT = /\bnew\s+Set\b|\bObject\.freeze\s*\(/

const unwrapExpr = unwrapExpression

/** Literal-only array (string / template / regex literals, spreads allowed): the number of literals, else -1. */
function literalArrayCount(arr: ts.ArrayLiteralExpression): number {
  let n = 0
  for (const el of arr.elements) {
    if (ts.isSpreadElement(el)) {
      const inner = unwrapExpr(el.expression)
      if (ts.isArrayLiteralExpression(inner)) {
        const k = literalArrayCount(inner)
        if (k < 0) return -1
        n += k
      }
      continue
    }
    const v = unwrapExpr(el)
    if (ts.isStringLiteral(v) || ts.isNoSubstitutionTemplateLiteral(v)) n += 1
    else if (ts.isRegularExpressionLiteral(v)) n += 1
    else return -1
  }
  return n
}

/** `new Set([...])` / `Object.freeze([...])` whose array holds only string or regex literals (>= 1). */
function isFrozenWordlist(node: ts.Node): boolean {
  let arg: ts.Expression | undefined
  if (
    ts.isNewExpression(node) &&
    ts.isIdentifier(node.expression) &&
    node.expression.text === 'Set'
  )
    arg = node.arguments?.[0]
  else if (
    ts.isCallExpression(node) &&
    ts.isPropertyAccessExpression(node.expression) &&
    ts.isIdentifier(node.expression.expression) &&
    node.expression.expression.text === 'Object' &&
    node.expression.name.text === 'freeze'
  )
    arg = node.arguments[0]
  if (!arg) return false
  const inner = unwrapExpr(arg)
  return ts.isArrayLiteralExpression(inner) && literalArrayCount(inner) > 0
}

/** First line (1-based) of the statement / member / property that hosts `node`. */
function anchorLine(sf: ts.SourceFile, node: ts.Node): number {
  let cur: ts.Node = node
  while (
    cur.parent &&
    !ts.isSourceFile(cur.parent) &&
    !ts.isBlock(cur.parent) &&
    !ts.isModuleBlock(cur.parent) &&
    !ts.isClassLike(cur.parent) &&
    !ts.isObjectLiteralExpression(cur.parent)
  )
    cur = cur.parent
  return sf.getLineAndCharacterOfPosition(cur.getStart(sf)).line + 1
}

const REGEX_CTOR = 'RegExp'
const RE_NAME_SUFFIX = '_RE'

/** `RegExp(...)` / `new RegExp(...)` (also `globalThis.RegExp`). */
function isRegexConstruction(node: ts.Node): boolean {
  if (!ts.isNewExpression(node) && !ts.isCallExpression(node)) return false
  const callee = unwrapExpr(node.expression)
  if (ts.isIdentifier(callee)) return callee.text === REGEX_CTOR
  return ts.isPropertyAccessExpression(callee) && callee.name.text === REGEX_CTOR
}
const isRegexDefinition = (node: ts.Node) =>
  (ts.isRegularExpressionLiteral(node) && !isWhitespaceOnlyRegexLiteral(node.text)) ||
  isRegexConstruction(node)

/** Identifier occupies a binding / module-specifier / member-name slot rather than reading a value. */
function isNonReferenceSlot(id: ts.Identifier): boolean {
  const p = id.parent
  if (ts.isVariableDeclaration(p) || ts.isParameter(p) || ts.isBindingElement(p))
    return p.name === id
  if (ts.isFunctionDeclaration(p) || ts.isClassDeclaration(p)) return p.name === id
  if (ts.isImportSpecifier(p) || ts.isExportSpecifier(p) || ts.isImportClause(p)) return true
  if (ts.isNamespaceImport(p) || ts.isImportEqualsDeclaration(p)) return true
  if (ts.isPropertyAccessExpression(p)) return p.name === id
  if (ts.isPropertyAssignment(p) || ts.isPropertyDeclaration(p) || ts.isMethodDeclaration(p))
    return p.name === id
  return ts.isPropertySignature(p) || ts.isQualifiedName(p) || ts.isTypeReferenceNode(p)
}

/** Definition vs reference inventory over one parsed source; `exempt(line)` mirrors `@syntactic-regex`. */
function regexInventory(
  sf: ts.SourceFile,
  exempt: (line: number) => boolean,
): BlRegexInventory & { regexHits: number } {
  const lineOf = (n: ts.Node) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const regexBound = new Set<string>()
  const collect = (node: ts.Node) => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer)
      if (isRegexDefinition(unwrapExpr(node.initializer))) regexBound.add(node.name.text)
    ts.forEachChild(node, collect)
  }
  collect(sf)
  let regexDefinitions = 0
  let regexReferences = 0
  const hitLines = new Set<number>()
  const visit = (node: ts.Node) => {
    if (isRegexDefinition(node) && !exempt(lineOf(node))) {
      regexDefinitions += 1
      hitLines.add(lineOf(node))
    } else if (
      ts.isIdentifier(node) &&
      node.text !== REGEX_CTOR &&
      (regexBound.has(node.text) || node.text.endsWith(RE_NAME_SUFFIX)) &&
      !isNonReferenceSlot(node) &&
      !exempt(lineOf(node))
    ) {
      regexReferences += 1
      if (node.text.endsWith(RE_NAME_SUFFIX)) hitLines.add(lineOf(node))
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return { regexDefinitions, regexReferences, regexHits: hitLines.size }
}

/** Heuristic counts for one source text: tagged regex lines and tagged wordlists are exempt. */
function countHeuristics(
  name: string,
  text: string,
): BlHeuristicCounts & BlRegexInventory & { loc: number } {
  const lines = text.split('\n')
  const tagged = new Set<number>()
  if (text.includes(SYNTACTIC_TAG))
    lines.forEach((l, i) => {
      if (l.includes(SYNTACTIC_TAG)) tagged.add(i + 1)
    })
  // Template literals (`${a}/b/`), path strings and comments never parse as regex nodes, so they never count.
  const sf = ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  let wordlistSets = 0
  if (WORDLIST_HINT.test(text)) {
    const visit = (node: ts.Node) => {
      if (isFrozenWordlist(node)) {
        const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
        let exempt = false
        for (let l = anchorLine(sf, node) - 1; l <= line && !exempt; l += 1) exempt = tagged.has(l)
        if (!exempt) wordlistSets += 1
      }
      ts.forEachChild(node, visit)
    }
    visit(sf)
  }
  const inventory = regexInventory(sf, l => tagged.has(l) || tagged.has(l - 1))
  return { loc: lines.length, wordlistSets, ...inventory }
}

/** Quoted identifier-like literals in a source text (the join keys for live Gate-2 reject codes). */
const QUOTED_LITERAL = /(['"`])([A-Za-z][A-Za-z0-9_.:-]{2,})\1/g
interface BlFileScanWithLiterals extends BlFileScan {
  literals: ReadonlySet<string>
}

function scanFiles(root: string, withLiterals: boolean): BlFileScanWithLiterals[] {
  if (!existsSync(root)) return []
  return walkTs(root, [])
    .map(abs => {
      const file = relative(root, abs).split(sep).join('/')
      const text = readFileSync(abs, 'utf8')
      const literals = new Set<string>()
      if (withLiterals) for (const m of text.matchAll(QUOTED_LITERAL)) literals.add(m[2]!)
      return { file, ...countHeuristics(file, text), literals }
    })
    .sort((a, b) => byKey(a.file, b.file))
}

/** Per-file heuristic scan of every non-test `.ts` under `root` (top-level files included); sorted by path. */
export function scanBlHeuristicFiles(root: string): BlFileScan[] {
  return scanFiles(root, false).map(({ literals: _l, ...f }) => f)
}

/** Per-`<root>/<subdir>` debt scan; a missing root yields no clusters. */
export function scanBlDebt(root: string): BlClusterScan[] {
  if (!existsSync(root)) return []
  const dirs = readdirSync(root, { withFileTypes: true }).filter(e => e.isDirectory())
  const byDir = new Map<string, BlClusterScan>(
    dirs.map(d => [d.name, { subdir: d.name, files: 0, loc: 0, regexHits: 0, wordlistSets: 0 }]),
  )
  for (const f of scanBlHeuristicFiles(root)) {
    const slash = f.file.indexOf('/')
    const c = slash < 0 ? undefined : byDir.get(f.file.slice(0, slash))
    if (!c) continue
    c.files += 1
    c.loc += f.loc
    c.regexHits += f.regexHits
    c.wordlistSets += f.wordlistSets
  }
  return [...byDir.values()].sort((a, b) => byKey(a.subdir, b.subdir))
}

export function loadBlAuditLedger(path: string): BlAuditLedger {
  if (!existsSync(path)) return { schema: BL_AUDIT_LEDGER_SCHEMA, subdirs: {} }
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw failWith(`bl-audit ledger ${path} is corrupt (${(err as Error).message})`, 2)
  }
  if (!isRecord(raw) || !isRecord(raw.subdirs))
    throw failWith(`bl-audit ledger ${path}: expected { subdirs: {...} }`, 2)
  const subdirs: Record<string, BlAuditEntry> = {}
  for (const [k, v] of Object.entries(raw.subdirs)) {
    if (!isRecord(v) || typeof v.lastAuditedSha !== 'string' || typeof v.auditedAt !== 'string')
      throw failWith(`bl-audit ledger ${path}: malformed entry for '${k}'`, 2)
    subdirs[k] = { lastAuditedSha: v.lastAuditedSha, auditedAt: v.auditedAt }
  }
  return { schema: BL_AUDIT_LEDGER_SCHEMA, subdirs }
}

const git = (repo: string, args: string[]) =>
  execFileSync('git', ['-C', repo, ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim()

/** Non-test, non-merge commits touching `src/server/<subdir>` since `sha`. Throws when unreachable. */
export function commitsSinceAudit(repo: string, subdir: string, sha: string): number {
  const out = git(repo, [
    ...['rev-list', '--no-merges', `${sha}..HEAD`, '--', `src/server/${subdir}`],
    ...[':(exclude,glob)**/*.test.ts', ':(exclude,glob)**/__tests__/**'],
  ])
  return out ? out.split('\n').length : 0
}

/** Mark `subdir` audited at `sha` (default: repo HEAD). Returns the written entry. */
export function recordBlAudit(o: {
  ledgerPath: string
  repo: string
  subdir: string
  sha?: string
  now: string
}): { recorded: string } & BlAuditEntry & { ledger: string } {
  const subdir = o.subdir.trim()
  if (!/^[A-Za-z0-9_.-]+$/.test(subdir) || subdir.startsWith('.'))
    throw failWith(`--record-bl-audit: invalid subdir '${o.subdir}'`, 1)
  let sha = o.sha
  if (sha === undefined) {
    try {
      sha = git(o.repo, ['rev-parse', 'HEAD'])
    } catch (err) {
      throw failWith(`--record-bl-audit: cannot resolve HEAD (${(err as Error).message})`, 2)
    }
  }
  if (!/^[0-9a-f]{7,64}$/i.test(sha))
    throw failWith(`--sha: expected a commit sha, got '${sha}'`, 1)
  const ledger = loadBlAuditLedger(o.ledgerPath)
  const entry = { lastAuditedSha: sha, auditedAt: o.now }
  ledger.subdirs[subdir] = entry
  mkdirSync(dirname(o.ledgerPath), { recursive: true })
  atomicWriteJsonSync(o.ledgerPath, ledger)
  return { recorded: subdir, ...entry, ledger: o.ledgerPath }
}

/**
 * Ranked (regex hits, then LOC) routable hotspots that are never audited or stale. An unreachable
 * `lastAuditedSha` counts as stale (fail toward auditing) and is surfaced via `probeErrors`.
 */
export function collectBlAuditCandidates(o: {
  repo: string
  root: string
  ledgerPath: string
  probeErrors: string[]
}): BlAuditCandidate[] {
  const t = BL_AUDIT_THRESHOLDS
  const ledger = loadBlAuditLedger(o.ledgerPath)
  // A missing scan root (e.g. the gate run outside the repo) is surfaced, never an empty clean bill.
  if (!existsSync(o.root)) o.probeErrors.push(`bl_audit_root_missing:${o.root}`)
  const out: BlAuditCandidate[] = []
  for (const c of scanBlDebt(o.root)) {
    if (!BL_AUDIT_ROUTABLE_SUBDIRS.has(c.subdir)) continue
    if (c.regexHits < t.minRegexHits && c.loc < t.minLoc) continue
    const prior = ledger.subdirs[c.subdir]
    const base = {
      ...c,
      researchRoom: BL_AUDIT_ROUTE,
      lastAuditedSha: prior?.lastAuditedSha ?? null,
      auditedAt: prior?.auditedAt ?? null,
    }
    if (!prior) {
      out.push({ ...base, commitsSinceAudit: null, reason: 'never_audited' })
      continue
    }
    let commits: number
    try {
      commits = commitsSinceAudit(o.repo, c.subdir, prior.lastAuditedSha)
    } catch {
      o.probeErrors.push(`bl_audit_sha_unreachable:${c.subdir}`)
      out.push({ ...base, commitsSinceAudit: null, reason: 'audit_sha_unreachable' })
      continue
    }
    if (commits >= t.staleCommits)
      out.push({ ...base, commitsSinceAudit: commits, reason: 'stale_audit' })
  }
  return out.sort(
    (a, b) => b.regexHits - a.regexHits || b.loc - a.loc || (a.subdir < b.subdir ? -1 : 1),
  )
}

/** `AUTO_BL_AUDIT` routing for a full council pipeline: the top candidate when headroom allows, else null. */
export function autoBlAudit(
  candidates: BlAuditCandidate[],
  headroomPct: number | null | undefined,
  minHeadroomPct: number,
): {
  recommendedCluster: string
  researchRoom: string
  blAuditCandidates: BlAuditCandidate[]
} | null {
  const [top] = candidates
  if (!top || headroomPct === null || headroomPct === undefined || headroomPct < minHeadroomPct)
    return null
  return {
    recommendedCluster: top.subdir,
    researchRoom: top.researchRoom,
    blAuditCandidates: candidates,
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Pain-weighted cluster ranker: heuristic weight x live Gate-2 veto pressure (read-only cross-join).
// ---------------------------------------------------------------------------------------------------------------

/** Gate-2 digest / autopsy summary files scanned under `runsDir` (bench-trajectory digests, autopsy queues, cells). */
export const BL_GATE2_SUMMARY_FILES: readonly string[] = Object.freeze([
  ...['overview.json', 'gate2-autopsy-queue.json', 'summary.json'],
])
/** Bounds for the read-only `runsDir` walk (`--max-age-days` overrides the age window). */
export const BL_VETO_SCAN = Object.freeze({ maxDepth: 6, maxAgeDays: 30 })
/** Keys whose string value is a Gate-2 reject / veto code (a sibling numeric `count` weights it, else 1). */
const VETO_CODE_KEYS: ReadonlySet<string> = new Set(['reasonCode', 'rejectCode', 'rejectedBy'])
const SERVER_PATH_REF = /src\/server\/([A-Za-z0-9_.\/-]+\.ts)\b/g
/** Cluster key for files directly under the scan root. */

export interface BlGate2Vetoes {
  runsDir: string | null
  summaryFiles: number
  /** reject code -> weighted hits across the scanned summaries. */
  codes: Record<string, number>
  /** scan-root-relative `.ts` path -> direct `src/server/...` references. */
  paths: Record<string, number>
  totalHits: number
  /** Unreadable / unparsable summaries (surfaced, never silently dropped). */
  errors: string[]
}

/** `$HOME/runs` when it exists, else null (hermetic: no live vetoes). */
export function defaultBlRunsDir(home: string): string | null {
  const dir = join(home, 'runs')
  return existsSync(dir) ? dir : null
}

function harvestVetoes(v: unknown, out: BlGate2Vetoes): void {
  if (typeof v === 'string') {
    for (const m of v.matchAll(SERVER_PATH_REF)) {
      out.paths[m[1]!] = (out.paths[m[1]!] ?? 0) + 1
      out.totalHits += 1
    }
    return
  }
  if (Array.isArray(v)) {
    for (const x of v) harvestVetoes(x, out)
    return
  }
  if (!isRecord(v)) return
  const count =
    typeof v.count === 'number' && Number.isSafeInteger(v.count) && v.count > 0 ? v.count : 1
  for (const [k, x] of Object.entries(v)) {
    if (VETO_CODE_KEYS.has(k) && typeof x === 'string' && x.trim()) {
      out.codes[x] = (out.codes[x] ?? 0) + count
      out.totalHits += count
    } else harvestVetoes(x, out)
  }
}

/**
 * Read-only scan of recent Gate-2 summaries under `runsDir` (depth- and age-bounded). A null / missing
 * `runsDir` yields zero vetoes so tests stay hermetic.
 */
export function collectGate2Vetoes(
  runsDir: string | null,
  o: { nowMs: number; maxAgeDays?: number },
): BlGate2Vetoes {
  const out: BlGate2Vetoes = {
    ...{ runsDir, summaryFiles: 0, codes: {}, paths: {} },
    ...{ totalHits: 0, errors: [] },
  }
  if (runsDir === null || !existsSync(runsDir)) return out
  const minMtime = o.nowMs - (o.maxAgeDays ?? BL_VETO_SCAN.maxAgeDays) * 86_400_000
  const walk = (dir: string, depth: number) => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name)
      if (e.isDirectory()) {
        if (depth < BL_VETO_SCAN.maxDepth && e.name !== 'node_modules' && !e.name.startsWith('.'))
          walk(p, depth + 1)
        continue
      }
      if (!e.isFile() || !BL_GATE2_SUMMARY_FILES.includes(e.name)) continue
      if (statSync(p).mtimeMs < minMtime) continue
      let doc: unknown
      try {
        doc = JSON.parse(readFileSync(p, 'utf8'))
      } catch (err) {
        out.errors.push(
          `gate2_summary_unparsable:${relative(runsDir, p)}:${(err as Error).message}`,
        )
        continue
      }
      out.summaryFiles += 1
      harvestVetoes(doc, out)
    }
  }
  walk(runsDir, 1)
  return out
}

export interface BlRankedFile extends BlHeuristicCounts {
  file: string
  liveVetoHits: number
}
export interface BlRankedCluster extends BlHeuristicCounts, BlRegexInventory {
  cluster: string
  files: number
  loc: number
  heuristicWeight: number
  liveVetoHits: number
  /** Top live reject codes whose literal is declared in this cluster (code -> hits). */
  vetoCodes: Array<{ code: string; hits: number }>
  painScore: number
  topFiles: BlRankedFile[]
}

/** `a/b/c.ts` -> `a/b`; `a/x.ts` -> `a`; `x.ts` -> `<root>` (logical module cluster). */
export function blClusterOf(file: string): string {
  const parts = file.split('/')
  if (parts.length === 1) return BL_ROOT_CLUSTER
  return parts.slice(0, Math.min(2, parts.length - 1)).join('/')
}
/** How live veto hits attach to clusters: a reject code counts toward every cluster whose files declare it. */
export const BL_VETO_AGGREGATION_METHOD = 'literal-associated-pressure'
/** Transparent pain score: `heuristicWeight * (1 + log2(1 + liveVetoHits))`. */
export function blPainScore(heuristicWeight: number, liveVetoHits: number): number {
  return heuristicWeight * (1 + Math.log2(1 + liveVetoHits))
}

/** Ranked inversion clusters (pain desc, weight desc, name); zero-weight clusters never rank. */
export function rankBlClusters(o: { root: string; vetoes: BlGate2Vetoes }): BlRankedCluster[] {
  const codes = Object.entries(o.vetoes.codes)
  type Group = { files: BlRankedFile[]; loc: number; codes: Map<string, number> } & BlRegexInventory
  const groups = new Map<string, Group>()
  for (const f of scanFiles(o.root, codes.length > 0)) {
    let fileHits = o.vetoes.paths[f.file] ?? 0
    const key = blClusterOf(f.file)
    const g = groups.get(key) ?? {
      ...{ files: [], loc: 0, codes: new Map<string, number>() },
      ...{ regexDefinitions: 0, regexReferences: 0 },
    }
    groups.set(key, g)
    for (const [code, hits] of codes) {
      if (!f.literals.has(code)) continue
      fileHits += hits
      g.codes.set(code, hits)
    }
    g.loc += f.loc
    g.files.push({
      file: f.file,
      regexHits: f.regexHits,
      wordlistSets: f.wordlistSets,
      liveVetoHits: fileHits,
    })
    g.regexDefinitions += f.regexDefinitions
    g.regexReferences += f.regexReferences
  }
  const ranked: BlRankedCluster[] = []
  for (const [cluster, g] of groups) {
    const regexHits = g.files.reduce((n, f) => n + f.regexHits, 0)
    const wordlistSets = g.files.reduce((n, f) => n + f.wordlistSets, 0)
    const heuristicWeight = regexHits + wordlistSets
    if (heuristicWeight === 0) continue
    // A code counts once per cluster however many of its files declare it; direct path refs add per file.
    const pathHits = g.files.reduce((n, f) => n + (o.vetoes.paths[f.file] ?? 0), 0)
    const codeHits = [...g.codes.values()].reduce((n, h) => n + h, 0)
    const liveVetoHits = codeHits + pathHits
    const weightOf = (f: BlRankedFile) => f.regexHits + f.wordlistSets
    ranked.push({
      ...{ cluster, files: g.files.length, loc: g.loc, regexHits, wordlistSets },
      ...{ regexDefinitions: g.regexDefinitions, regexReferences: g.regexReferences },
      ...{ heuristicWeight, liveVetoHits, painScore: blPainScore(heuristicWeight, liveVetoHits) },
      vetoCodes: [...g.codes]
        .map(([code, hits]) => ({ code, hits }))
        .sort((a, b) => b.hits - a.hits || byKey(a.code, b.code))
        .slice(0, 5),
      topFiles: g.files
        .filter(f => weightOf(f) > 0)
        .sort(
          (a, b) =>
            weightOf(b) - weightOf(a) || b.liveVetoHits - a.liveVetoHits || byKey(a.file, b.file),
        )
        .slice(0, 3),
    })
  }
  return ranked.sort(
    (a, b) =>
      b.painScore - a.painScore ||
      b.heuristicWeight - a.heuristicWeight ||
      byKey(a.cluster, b.cluster),
  )
}

// ---------------------------------------------------------------------------------------------------------------
// Shrink-only heuristic baseline (`scripts/bl-heuristic-baseline.json`).
// ---------------------------------------------------------------------------------------------------------------

export const BL_HEURISTIC_BASELINE_REL = 'scripts/bl-heuristic-baseline.json'
export type BlFileCountTable = Record<keyof BlHeuristicCounts, Record<string, number>>
export interface BlHeuristicBaseline {
  schema: string
  /** Repo-relative scan root the keys below are relative to. */
  root: string
  total: BlHeuristicCounts
  subdirs: Record<string, BlHeuristicCounts>
  /** `metric -> file -> count`, non-zero entries only (used for exact file:delta lines on growth). */
  files: BlFileCountTable
}

const addCounts = (a: BlHeuristicCounts, b: BlHeuristicCounts): BlHeuristicCounts => ({
  regexHits: a.regexHits + b.regexHits,
  wordlistSets: a.wordlistSets + b.wordlistSets,
})
const ZERO: BlHeuristicCounts = Object.freeze({ regexHits: 0, wordlistSets: 0 })

export function buildBlHeuristicBaseline(
  rootLabel: string,
  files: BlFileScan[],
): BlHeuristicBaseline {
  const subdirs: Record<string, BlHeuristicCounts> = {}
  const perFile: BlFileCountTable = { regexHits: {}, wordlistSets: {} }
  let total = ZERO
  for (const f of files) {
    const sub = blSubdirOf(f.file)
    subdirs[sub] = addCounts(subdirs[sub] ?? ZERO, f)
    total = addCounts(total, f)
    if (f.regexHits > 0) perFile.regexHits[f.file] = f.regexHits
    if (f.wordlistSets > 0) perFile.wordlistSets[f.file] = f.wordlistSets
  }
  const sorted = Object.fromEntries(Object.entries(subdirs).sort(([a], [b]) => byKey(a, b)))
  return {
    schema: BL_HEURISTIC_BASELINE_SCHEMA,
    root: rootLabel,
    total,
    subdirs: sorted,
    files: perFile,
  }
}

/** Strict decode + integrity recomputation (`bl-baseline-format.mts`); any invalid input throws (exitCode 2). */
export function parseBlHeuristicBaseline(text: string, label: string): BlHeuristicBaseline {
  const decoded = decodeBlHeuristicBaseline(text, label)
  if (decoded.kind === 'invalid_input') throw failWith(decoded.reason, 2)
  return decoded.baseline
}

/** `metric -> subdir -> count` view for the shared base-ref ratchet comparator. */
export function blBaselineCountTable(
  b: BlHeuristicBaseline,
): Record<string, Record<string, number>> {
  const t: Record<string, Record<string, number>> = { regexHits: {}, wordlistSets: {} }
  for (const [k, v] of Object.entries(b.subdirs)) {
    t.regexHits![k] = v.regexHits
    t.wordlistSets![k] = v.wordlistSets
  }
  return t
}

/**
 * Ratchet outcome. `growth` carries one line per grown subdir followed by its exact `file: delta` lines (never empty);
 * `shrunk` lists subdirs below their allowance (tighten with `--write-baseline`); `invalid_input` is an unreadable or
 * integrity-failing baseline. Exit codes: `blRatchetExitCode`.
 */
export type BlRatchetVerdict =
  | { readonly kind: 'pass'; readonly shrunk: readonly string[] }
  | {
      readonly kind: 'growth'
      readonly growth: readonly [string, ...string[]]
      readonly shrunk: readonly string[]
    }
  | { readonly kind: 'invalid_input'; readonly reason: string }

function assertNever(x: never): never {
  throw new Error(`unhandled BlRatchetVerdict ${JSON.stringify(x)}`)
}
export function blRatchetExitCode(v: BlRatchetVerdict): 0 | 1 | 2 {
  switch (v.kind) {
    case 'pass':
      return 0
    case 'growth':
      return 1
    case 'invalid_input':
      return 2
    default:
      return assertNever(v)
  }
}

const fmtDelta = (n: number) => (n > 0 ? `+${n}` : `${n}`)

/** Shrink-only check: fails iff any subdir's regexHits or wordlistSets exceeds its baseline (absent = 0). */
export function compareBlHeuristicBaseline(
  baseline: BlHeuristicBaseline,
  current: BlHeuristicBaseline,
): Exclude<BlRatchetVerdict, { kind: 'invalid_input' }> {
  const growth: string[] = []
  const shrunk: string[] = []
  const names = new Set([...Object.keys(baseline.subdirs), ...Object.keys(current.subdirs)])
  for (const sub of [...names].sort(byKey)) {
    const was = baseline.subdirs[sub] ?? ZERO
    const now = current.subdirs[sub] ?? ZERO
    const dr = now.regexHits - was.regexHits
    const dw = now.wordlistSets - was.wordlistSets
    if (dr > 0 || dw > 0) {
      growth.push(
        `${current.root}/${sub === BL_ROOT_CLUSTER ? '' : `${sub}/`}: regexHits ${was.regexHits} -> ${now.regexHits} ` +
          `(${fmtDelta(dr)}), wordlistSets ${was.wordlistSets} -> ${now.wordlistSets} (${fmtDelta(dw)})`,
      )
      const fileNames = new Set(
        [baseline.files, current.files].flatMap(t => [
          ...Object.keys(t.regexHits),
          ...Object.keys(t.wordlistSets),
        ]),
      )
      for (const f of [...fileNames].sort(byKey)) {
        if (blSubdirOf(f) !== sub) continue
        const [br, bw] = [baseline.files.regexHits[f] ?? 0, baseline.files.wordlistSets[f] ?? 0]
        const [cr, cw] = [current.files.regexHits[f] ?? 0, current.files.wordlistSets[f] ?? 0]
        if (cr > br || cw > bw)
          growth.push(
            `  ${current.root}/${f}: regexHits ${fmtDelta(cr - br)}, wordlistSets ${fmtDelta(cw - bw)}`,
          )
      }
    } else if (dr < 0 || dw < 0) {
      shrunk.push(`${sub}: regexHits ${fmtDelta(dr)}, wordlistSets ${fmtDelta(dw)}`)
    }
  }
  const [first, ...rest] = growth
  return first === undefined
    ? { kind: 'pass', shrunk }
    : { kind: 'growth', growth: [first, ...rest], shrunk }
}

/** Counts of the files in `cluster` (`<root>` = top-level files; else the path prefix `cluster/`). */
export function blClusterCounts(files: BlFileCountTable, cluster: string): BlHeuristicCounts {
  const inCluster = (f: string) =>
    cluster === BL_ROOT_CLUSTER ? !f.includes('/') : f.startsWith(`${cluster}/`)
  const sum = (t: Record<string, number>) =>
    Object.entries(t).reduce((n, [f, c]) => (inCluster(f) ? n + c : n), 0)
  return { regexHits: sum(files.regexHits), wordlistSets: sum(files.wordlistSets) }
}
