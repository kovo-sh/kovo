/**
 * `$0` Bitter-Lesson subsystem debt scanner + audit ledger for `scripts/next-council-gate.mjs`
 * (`AUTO_BL_AUDIT`). Scans each `src/server/<subdir>` cluster (non-test `.ts` files, LOC,
 * AST regex-heuristic line hits, frozen string/regex wordlists), routes routable clusters to `BL_AUDIT_ROUTE`,
 * and compares against `bl-audit-ledger.json` (`{ subdirs: { <subdir>: { lastAuditedSha, auditedAt } } }`).
 *
 * The same per-file scan (`scanBlHeuristicFiles`) feeds the pain-weighted cluster ranker (`rankBlClusters`,
 * cross-joined read-only with live Gate-2 veto codes) of `scripts/bitter-lesson-factory.mts` and the shrink-only
 * ratchet (`scripts/check-bl-heuristic-ratchet.mts`), which scans its gate base with it too (`bl-base-scan.mts`).
 */
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, relative, sep } from 'node:path'
import ts from 'typescript-v6'
import { unwrapExpression } from './ts-unwrap-expression.mts'
import { collectSyntacticTags } from './syntactic-tag.mts'
import type { SyntacticTagKind, SyntacticTagRejection } from './syntactic-tag.mts'
import { countVocabulary, scanVocabularySources } from './bl-vocabulary-source.mts'
import type { VocabularyCounts, VocabularyVariant } from './bl-vocabulary-source.mts'
import { atomicWriteJsonSync } from './atomic-json.mts'
import { type PerFileFindingsCache, perFileFindingsCache } from './static-check-file-cache.mts'
import { blDebtOfScan, compareBlDebt } from './bl-debt-totals.mts'
import type { BlDebt } from './bl-debt-totals.mts'
import { isWhitespaceOnlyRegexLiteral } from './bl-whitespace-regex.mts'

/** Cluster key for files directly under the scan root. */
export const BL_ROOT_CLUSTER = '<root>'

/** Ratchet subdir: the first path segment, or `<root>` for top-level files. */
export function blSubdirOf(file: string): string {
  const slash = file.indexOf('/')
  return slash < 0 ? BL_ROOT_CLUSTER : file.slice(0, slash)
}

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
/** Is this scan-root-relative posix path a file the scan reads (`walkTs`'s rule, for a tree listed by git)? */
export const isBlScannedPath = (file: string) =>
  file.endsWith('.ts') && !file.split('/').some(isTestPath)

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
  /**
   * Frozen string/regex wordlists: `new Set([...])` / `Object.freeze([...])` over literals only. Literal lookup
   * Records (`{ a: true, .. }` probed by key or rebuilt via `Object.keys`) ratchet as `debt.lookup_record`.
   */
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
/** Why a regex line / vocabulary source did not count (`check-bl-heuristic-ratchet.mts --json` `exemptions[]`). */
export type BlExemption =
  | {
      kind: 'syntactic_tag'
      file: string
      line: number
      tagKind: SyntacticTagKind
      citation: string
    }
  | {
      kind: 'rejected_syntactic_tag'
      file: string
      line: number
      rejection: SyntacticTagRejection
      raw: string
    }
  | {
      kind: 'closed_enum'
      file: string
      line: number
      binding: string | null
      pinnedType: string
      variant: VocabularyVariant
    }
interface BlHeuristicScan extends BlHeuristicCounts, BlRegexInventory {
  loc: number
  /** Counted vocabulary sources per variant (`V1_frozen_list` is the ratcheted `wordlistSets`). */
  vocabulary: VocabularyCounts
  exemptions: BlExemption[]
}
export interface BlFileScan extends BlHeuristicScan {
  /** Scan-root-relative posix path (`discovery/audit/x.ts`). */
  file: string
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
const unwrapExpr = unwrapExpression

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

/**
 * Heuristic counts for one source text. A `@syntactic-regex` tag in a real comment (same line or the line above)
 * exempts a regex line or a frozen wordlist; a free-text tag the shared grammar rejects (`syntactic-tag.mts`) is still
 * honoured here until the hard-fenced kernel tags are retagged, but surfaces as `rejected_syntactic_tag` in
 * `exemptions` and counts toward the shrink-only `debt.rejectedSyntacticTags` cap (`bl-debt-totals.mts`). An
 * AST-verified closed enum (`bl-vocabulary-source.mts`) never counts as a wordlist.
 */
function countHeuristics(name: string, text: string): BlHeuristicScan {
  // Template literals (`${a}/b/`), path strings and comments never parse as regex nodes, so they never count.
  const sf = ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const tagged = new Set<number>()
  const exemptions: BlExemption[] = []
  for (const { line, tag } of collectSyntacticTags(sf)) {
    tagged.add(line)
    exemptions.push(
      tag.kind === 'valid'
        ? { kind: 'syntactic_tag', file: name, line, tagKind: tag.tagKind, citation: tag.citation }
        : {
            kind: 'rejected_syntactic_tag',
            file: name,
            line,
            rejection: tag.rejection,
            raw: tag.raw,
          },
    )
  }
  const findings = scanVocabularySources(sf, l => tagged.has(l))
  for (const f of findings)
    if (f.status === 'closed_enum')
      exemptions.push({
        kind: 'closed_enum',
        file: name,
        line: f.line,
        binding: f.binding,
        ...{ pinnedType: f.pinnedType, variant: f.variant },
      })
  const vocabulary = countVocabulary(findings)
  const inventory = regexInventory(sf, l => tagged.has(l) || tagged.has(l - 1))
  return {
    loc: text.split('\n').length,
    wordlistSets: vocabulary.V1_frozen_list,
    vocabulary,
    exemptions,
    ...inventory,
  }
}

/** Quoted identifier-like literals in a source text (the join keys for live Gate-2 reject codes). */
const QUOTED_LITERAL = /(['"`])([A-Za-z][A-Za-z0-9_.:-]{2,})\1/g
interface BlFileScanWithLiterals extends BlFileScan {
  literals: ReadonlySet<string>
}

/** One source the scan reads: scan-root-relative posix path and text (a worktree file or a base-tree blob). */
export interface BlSource {
  readonly file: string
  readonly text: string
}

/** Every non-test `.ts` under `root` (top-level files included); a missing root yields none. */
export function readBlSources(root: string): BlSource[] {
  if (!existsSync(root)) return []
  return walkTs(root, []).map(abs => ({
    file: relative(root, abs).split(sep).join('/'),
    text: readFileSync(abs, 'utf8'),
  }))
}

let findingsCache: PerFileFindingsCache | null = null
/** `countHeuristics` through the shared content-addressed findings store (keyed by path, bytes and scanner code). */
function cachedCounts(file: string, text: string): BlHeuristicScan {
  findingsCache ??= perFileFindingsCache(import.meta.url)
  return findingsCache.findings('bl-heuristics', file, text, countHeuristics)
}

function scanSources(
  sources: readonly BlSource[],
  withLiterals: boolean,
): BlFileScanWithLiterals[] {
  return sources
    .map(({ file, text }) => {
      const literals = new Set<string>()
      if (withLiterals) for (const m of text.matchAll(QUOTED_LITERAL)) literals.add(m[2]!)
      return { file, ...cachedCounts(file, text), literals }
    })
    .sort((a, b) => byKey(a.file, b.file))
}

/** Per-file heuristic scan of `sources`, sorted by path: the one scanner of the current tree and of a base tree. */
export function scanBlSources(sources: readonly BlSource[]): BlFileScan[] {
  return scanSources(sources, false).map(({ literals: _l, ...f }) => f)
}

/** Per-file heuristic scan of every non-test `.ts` under `root`; sorted by path. */
export const scanBlHeuristicFiles = (root: string): BlFileScan[] =>
  scanBlSources(readBlSources(root))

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
  for (const f of scanSources(readBlSources(o.root), codes.length > 0)) {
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
// Shrink-only heuristic totals of one tree (current or gate base) and their comparison.
// ---------------------------------------------------------------------------------------------------------------

export type BlFileCountTable = Record<keyof BlHeuristicCounts, Record<string, number>>
export interface BlHeuristicTotals {
  /** Repo-relative scan root the keys below are relative to. */
  root: string
  total: BlHeuristicCounts
  subdirs: Record<string, BlHeuristicCounts>
  /** `metric -> file -> count`, non-zero entries only (used for exact file:delta lines on growth). */
  files: BlFileCountTable
  /** Shrink-only whole-root totals: rejected tags + V2..V5 / lookup_record (`bl-debt-totals.mts`). */
  debt: BlDebt
}

const addCounts = (a: BlHeuristicCounts, b: BlHeuristicCounts): BlHeuristicCounts => ({
  regexHits: a.regexHits + b.regexHits,
  wordlistSets: a.wordlistSets + b.wordlistSets,
})
const ZERO: BlHeuristicCounts = Object.freeze({ regexHits: 0, wordlistSets: 0 })

export function buildBlHeuristicTotals(
  rootLabel: string,
  files: readonly BlFileScan[],
): BlHeuristicTotals {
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
    root: rootLabel,
    total,
    subdirs: sorted,
    files: perFile,
    debt: blDebtOfScan(files),
  }
}

/**
 * Ratchet outcome. `growth` carries one line per grown subdir followed by its exact `file: delta` lines (never empty);
 * `shrunk` lists subdirs below their allowance; `no_base` is a base tree that could not be resolved or read
 * (`bl-base-scan.mts`), never a pass. Exit codes: `blRatchetExitCode`.
 */
export type BlRatchetVerdict =
  | { readonly kind: 'pass'; readonly shrunk: readonly string[] }
  | {
      readonly kind: 'growth'
      readonly growth: readonly [string, ...string[]]
      readonly shrunk: readonly string[]
    }
  | { readonly kind: 'no_base'; readonly reason: string }

function assertNever(x: never): never {
  throw new Error(`unhandled BlRatchetVerdict ${JSON.stringify(x)}`)
}
export function blRatchetExitCode(v: BlRatchetVerdict): 0 | 1 | 2 {
  switch (v.kind) {
    case 'pass':
      return 0
    case 'growth':
      return 1
    case 'no_base':
      return 2
    default:
      return assertNever(v)
  }
}

const fmtDelta = (n: number) => (n > 0 ? `+${n}` : `${n}`)

/**
 * Shrink-only check: fails iff any subdir's regexHits or wordlistSets exceeds its allowance (absent = 0), or any
 * debt total (`compareBlDebt`) exceeds its allowance.
 */
export function compareBlHeuristicTotals(
  allowance: BlHeuristicTotals,
  current: BlHeuristicTotals,
): Exclude<BlRatchetVerdict, { kind: 'no_base' }> {
  const growth: string[] = []
  const shrunk: string[] = []
  const names = new Set([...Object.keys(allowance.subdirs), ...Object.keys(current.subdirs)])
  for (const sub of [...names].sort(byKey)) {
    const was = allowance.subdirs[sub] ?? ZERO
    const now = current.subdirs[sub] ?? ZERO
    const dr = now.regexHits - was.regexHits
    const dw = now.wordlistSets - was.wordlistSets
    if (dr > 0 || dw > 0) {
      growth.push(
        `${current.root}/${sub === BL_ROOT_CLUSTER ? '' : `${sub}/`}: regexHits ${was.regexHits} -> ${now.regexHits} ` +
          `(${fmtDelta(dr)}), wordlistSets ${was.wordlistSets} -> ${now.wordlistSets} (${fmtDelta(dw)})`,
      )
      const fileNames = new Set(
        [allowance.files, current.files].flatMap(t => [
          ...Object.keys(t.regexHits),
          ...Object.keys(t.wordlistSets),
        ]),
      )
      for (const f of [...fileNames].sort(byKey)) {
        if (blSubdirOf(f) !== sub) continue
        const [br, bw] = [allowance.files.regexHits[f] ?? 0, allowance.files.wordlistSets[f] ?? 0]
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
  const debt = compareBlDebt(allowance.debt, current.debt, current.root)
  const [first, ...rest] = [...growth, ...debt.growth]
  return first === undefined
    ? { kind: 'pass', shrunk: [...shrunk, ...debt.shrunk] }
    : { kind: 'growth', growth: [first, ...rest], shrunk: [...shrunk, ...debt.shrunk] }
}

/** Counts of the files in `cluster` (`<root>` = top-level files; else the path prefix `cluster/`). */
export function blClusterCounts(files: BlFileCountTable, cluster: string): BlHeuristicCounts {
  const inCluster = (f: string) =>
    cluster === BL_ROOT_CLUSTER ? !f.includes('/') : f.startsWith(`${cluster}/`)
  const sum = (t: Record<string, number>) =>
    Object.entries(t).reduce((n, [f, c]) => (inCluster(f) ? n + c : n), 0)
  return { regexHits: sum(files.regexHits), wordlistSets: sum(files.wordlistSets) }
}
