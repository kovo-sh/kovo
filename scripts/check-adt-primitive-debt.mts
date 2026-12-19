#!/usr/bin/env node
/**
 * check-adt-primitive-debt — `$0` parser-only primitive-obsession scanner + shrink-only ratchet
 * (ADT-SYSTEMATIC-PROGRAM: a).
 *
 * Scans every non-test `src/server/**\/*.ts` file with `ts.createSourceFile` (no typecheck) for four concrete
 * primitive-obsession shapes that should be explicit ADTs / branded types:
 *   - `truncated-body-pair`: an interface / type literal declaring both `body: string` and
 *     `bodyTruncated: boolean` / `truncated: boolean` (use `CompleteOrTruncatedBody`).
 *   - `raw-header-record`: an exported function / interface / type under `src/server/{kernel,verify,boundary}/`
 *     taking, returning or declaring a raw `Record<string, string>` named `*header*` (use a lossless header plane).
 *   - `optional-flag-data-pair`: an interface / type literal pairing an optional boolean `isX?` / `x?` with an
 *     optional `xReason?: string`, or `ok: boolean` with optional `error` / `value` / `reason` / `data`
 *     (use a discriminated union).
 *   - `raw-string-security-sink`: an exported `src/server/{kernel,boundary}/` function taking a raw unbranded
 *     `origin: string` / `ip: string` (use `CanonicalOrigin` / `ValidatedIpLiteral`).
 *
 * Counts are grouped per top-level `src/server/<subdir>` (`(root)` for files directly under `src/server/`).
 * Conserved mass: every file of a validated `liveShimUntil` split (`scripts/path-moves.json`) is scoped and counted as
 * its monolith `from` while the shim is live, so a verbatim split into `src/server/kernel/**` moves no subdir count
 * (and surfaces no newly path-scoped kind); +1 hit in any target still grows `from`'s subdir and the total.
 *
 *   node scripts/check-adt-primitive-debt.mts [--root <dir>] [--json]
 *       Shrink-only ratchet: fails closed (exit 1) when the total or any subdir count exceeds
 *       `scripts/adt-primitive-debt-baseline.json`; a missing / malformed baseline exits 2.
 *   node scripts/check-adt-primitive-debt.mts --write-baseline [--root <dir>]
 *       Writes the current per-subdir + total counts to the baseline (refuses, exit 1, if any count grew).
 *   node scripts/check-adt-primitive-debt.mts --rank [--limit <n>] [--json] [--root <dir>]
 *       Ranked cluster leaderboard (cluster = first two directory segments under `src/server/`).
 *
 * Exit: 0 ok, 1 ratchet exceeded, 2 usage / IO / corrupt baseline.
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import ts from 'typescript-v6'
import { canonicalLiveShimGroup, loadLiveShimPooling } from './lib/path-aliases.ts'

const TAG = 'check-adt-primitive-debt'
const BASELINE_REL = 'scripts/adt-primitive-debt-baseline.json'
const SCAN_DIR = 'src/server'
const ROOT_BUCKET = '(root)'
const HEADER_SCOPE = new Set(['kernel', 'verify', 'boundary'])
const SINK_SCOPE = new Set(['kernel', 'boundary'])
const SINK_PARAMS = new Set(['origin', 'ip'])
const OK_COMPANIONS = new Set(['error', 'value', 'reason', 'data'])
const USAGE = `Usage: node scripts/${TAG}.mts [--root <dir>] (--write-baseline | --rank [--limit <n>] [--json] | [--json])`

export const PRIMITIVE_DEBT_KINDS = [
  'truncated-body-pair',
  'raw-header-record',
  'optional-flag-data-pair',
  'raw-string-security-sink',
] as const
export type PrimitiveDebtKind = (typeof PRIMITIVE_DEBT_KINDS)[number]

export interface PrimitiveDebtHit {
  kind: PrimitiveDebtKind
  /** Repo-relative path. */
  file: string
  line: number
  /** `<TypeOrFunction>[.<member>]` — the offending declaration. */
  symbol: string
}

export interface PrimitiveDebtCounts {
  total: number
  subdirs: Record<string, number>
}

export interface PrimitiveDebtBaseline extends PrimitiveDebtCounts {
  version: 1
  generator: string
  description: string
}

export interface PrimitiveDebtExcess {
  scope: string
  baseline: number
  current: number
}

export interface PrimitiveDebtCluster {
  cluster: string
  count: number
  files: number
  byKind: Record<PrimitiveDebtKind, number>
}

const isTestFile = (rel: string): boolean =>
  /\.(?:test|spec)\.ts$/.test(rel) || /(?:^|\/)(?:__tests__|tests?)\//.test(rel)

function listServerTsFiles(rootDir: string): string[] {
  const out: string[] = []
  const walk = (dir: string): void => {
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      if (ent.name === 'node_modules' || ent.name.startsWith('.')) continue
      const abs = join(dir, ent.name)
      if (ent.isDirectory()) walk(abs)
      else if (ent.isFile() && ent.name.endsWith('.ts') && !ent.name.endsWith('.d.ts')) {
        const rel = relative(rootDir, abs).split('\\').join('/')
        if (!isTestFile(rel)) out.push(rel)
      }
    }
  }
  const base = join(rootDir, SCAN_DIR)
  if (existsSync(base)) walk(base)
  return out.sort()
}

/** Path segments below `src/server/` (directories only). */
function serverDirSegments(rel: string): string[] {
  const parts = rel.slice(SCAN_DIR.length + 1).split('/')
  return parts.slice(0, -1)
}

export const subdirOf = (rel: string): string => serverDirSegments(rel)[0] ?? ROOT_BUCKET
export const clusterOf = (rel: string): string => {
  const segs = serverDirSegments(rel).slice(0, 2)
  return segs.length === 0 ? ROOT_BUCKET : segs.join('/')
}

const isExported = (node: ts.Node): boolean =>
  ts.canHaveModifiers(node) &&
  (ts.getModifiers(node) ?? []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)

const nameText = (name: ts.PropertyName | ts.BindingName): string | null =>
  ts.isIdentifier(name) || ts.isStringLiteral(name) ? name.text : null

const refName = (ref: ts.TypeReferenceNode): string | null =>
  ts.isIdentifier(ref.typeName) ? ref.typeName.text : null

/** Strip parentheses, `readonly`, and `| null` / `| undefined` arms; `null` when a real union remains. */
function coreType(type: ts.TypeNode | undefined): ts.TypeNode | null {
  if (!type) return null
  if (ts.isParenthesizedTypeNode(type)) return coreType(type.type)
  if (ts.isUnionTypeNode(type)) {
    const arms = type.types.filter(
      t =>
        t.kind !== ts.SyntaxKind.UndefinedKeyword &&
        !(ts.isLiteralTypeNode(t) && t.literal.kind === ts.SyntaxKind.NullKeyword),
    )
    return arms.length === 1 ? coreType(arms[0]) : null
  }
  if (
    ts.isTypeReferenceNode(type) &&
    refName(type) === 'Readonly' &&
    type.typeArguments?.length === 1
  )
    return coreType(type.typeArguments[0])
  return type
}

const isKeyword = (type: ts.TypeNode | undefined, kind: ts.SyntaxKind): boolean =>
  coreType(type)?.kind === kind
const isStringType = (t: ts.TypeNode | undefined): boolean =>
  isKeyword(t, ts.SyntaxKind.StringKeyword)
const isBooleanType = (t: ts.TypeNode | undefined): boolean =>
  isKeyword(t, ts.SyntaxKind.BooleanKeyword)

function isStringRecord(type: ts.TypeNode | undefined): boolean {
  const core = coreType(type)
  if (!core || !ts.isTypeReferenceNode(core) || refName(core) !== 'Record') return false
  const args = core.typeArguments ?? []
  return args.length === 2 && args.every(isStringType)
}

const isHeaderName = (name: string): boolean => /header/i.test(name)

interface Member {
  name: string
  optional: boolean
  type: ts.TypeNode | undefined
  node: ts.Node
}

function propertyMembers(members: readonly ts.TypeElement[]): Member[] {
  const out: Member[] = []
  for (const m of members) {
    if (!ts.isPropertySignature(m) || !m.name) continue
    const name = nameText(m.name)
    if (name !== null)
      out.push({ name, optional: m.questionToken !== undefined, type: m.type, node: m })
  }
  return out
}

/** Type literals forming an alias body directly (through unions, intersections, parentheses). */
function topLevelTypeLiterals(type: ts.TypeNode): ts.TypeLiteralNode[] {
  if (ts.isTypeLiteralNode(type)) return [type]
  if (ts.isParenthesizedTypeNode(type)) return topLevelTypeLiterals(type.type)
  if (ts.isUnionTypeNode(type) || ts.isIntersectionTypeNode(type))
    return type.types.flatMap(topLevelTypeLiterals)
  return []
}

const lowerFirst = (s: string): string => s.charAt(0).toLowerCase() + s.slice(1)

/** Optional-boolean stems: `isFoo?` → `foo`, `foo?` → `foo`. */
function flagStems(name: string): string[] {
  const m = /^is([A-Z].*)$/.exec(name)
  return m ? [lowerFirst(m[1] as string), name] : [name]
}

/** Shape-level findings on one property bag (interface body or type literal). */
function shapeFindings(members: Member[]): Array<{ kind: PrimitiveDebtKind; member: Member }> {
  const out: Array<{ kind: PrimitiveDebtKind; member: Member }> = []
  const byName = new Map(members.map(m => [m.name, m]))
  const body = byName.get('body')
  if (body && isStringType(body.type)) {
    const flag = [byName.get('bodyTruncated'), byName.get('truncated')].find(
      m => m && isBooleanType(m.type),
    )
    if (flag) out.push({ kind: 'truncated-body-pair', member: body })
  }
  for (const m of members) {
    if (!m.optional || !isBooleanType(m.type)) continue
    const paired = flagStems(m.name)
      .map(stem => byName.get(`${stem}Reason`))
      .find(r => r && r.optional && isStringType(r.type))
    if (paired) out.push({ kind: 'optional-flag-data-pair', member: m })
  }
  const ok = byName.get('ok')
  if (ok && isBooleanType(ok.type) && members.some(m => m.optional && OK_COMPANIONS.has(m.name)))
    out.push({ kind: 'optional-flag-data-pair', member: ok })
  return out
}

/** Cheap textual pre-filter (a superset of every AST shape) so only candidate files are parsed. */
function mayHaveDebt(text: string, headerScope: boolean, sinkScope: boolean): boolean {
  return (
    (text.includes('runcated') && /\bbody['"]?\??\s*:/.test(text)) ||
    (/Reason['"]?\?\s*:\s*string/.test(text) && /\?\s*:\s*boolean/.test(text)) ||
    (/\bok['"]?\??\s*:\s*boolean/.test(text) &&
      /\b(?:error|value|reason|data)['"]?\?\s*:/.test(text)) ||
    (headerScope && /Record<\s*string\s*,\s*string\s*>/.test(text) && /header/i.test(text)) ||
    (sinkScope && /\b(?:origin|ip)['"]?\??\s*:\s*string/.test(text))
  )
}

/** Pure per-file scan. `rel` is repo-relative (`src/server/...`); `scopeRel` picks the path-scoped kinds. */
export function scanSource(rel: string, text: string, scopeRel: string = rel): PrimitiveDebtHit[] {
  const subdir = subdirOf(scopeRel)
  const headerScope = HEADER_SCOPE.has(subdir)
  const sinkScope = SINK_SCOPE.has(subdir)
  if (!mayHaveDebt(text, headerScope, sinkScope)) return []
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS)
  const out: PrimitiveDebtHit[] = []
  const lineOf = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const push = (kind: PrimitiveDebtKind, node: ts.Node, symbol: string): void => {
    out.push({ kind, file: rel, line: lineOf(node), symbol })
  }

  const inspectShape = (
    owner: string,
    members: readonly ts.TypeElement[],
    exported: boolean,
  ): void => {
    const props = propertyMembers(members)
    for (const f of shapeFindings(props)) push(f.kind, f.member.node, `${owner}.${f.member.name}`)
    if (exported && headerScope)
      for (const m of props)
        if (isHeaderName(m.name) && isStringRecord(m.type))
          push('raw-header-record', m.node, `${owner}.${m.name}`)
  }

  const inspectFunction = (fnName: string, fn: ts.SignatureDeclarationBase): void => {
    for (const p of fn.parameters) {
      const params: Array<{ name: string; type: ts.TypeNode | undefined; node: ts.Node }> = []
      if (ts.isIdentifier(p.name)) params.push({ name: p.name.text, type: p.type, node: p })
      const lit = p.type && coreType(p.type)
      if (lit && ts.isTypeLiteralNode(lit))
        for (const m of propertyMembers(lit.members))
          params.push({ name: m.name, type: m.type, node: m.node })
      for (const q of params) {
        if (headerScope && isHeaderName(q.name) && isStringRecord(q.type))
          push('raw-header-record', q.node, `${fnName}(${q.name})`)
        if (sinkScope && SINK_PARAMS.has(q.name) && isStringType(q.type))
          push('raw-string-security-sink', q.node, `${fnName}(${q.name})`)
      }
    }
    if (headerScope && isHeaderName(fnName) && isStringRecord(fn.type))
      push('raw-header-record', fn.type ?? fn, `${fnName}()`)
  }

  const visit = (node: ts.Node): void => {
    if (ts.isInterfaceDeclaration(node))
      inspectShape(node.name.text, node.members, isExported(node))
    else if (ts.isTypeAliasDeclaration(node))
      for (const lit of topLevelTypeLiterals(node.type))
        inspectShape(node.name.text, lit.members, isExported(node))
    else if (ts.isFunctionDeclaration(node) && node.name && isExported(node))
      inspectFunction(node.name.text, node)
    else if (ts.isVariableStatement(node) && isExported(node))
      for (const d of node.declarationList.declarations) {
        const init = d.initializer
        if (
          ts.isIdentifier(d.name) &&
          init &&
          (ts.isArrowFunction(init) || ts.isFunctionExpression(init))
        )
          inspectFunction(d.name.text, init)
      }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

/** Repo-relative file -> the path it is scoped and counted as (its live-shim group's `from`, else itself). */
function liveShimScope(rootDir: string): (rel: string) => string {
  const inScope = (p: string) => (p.startsWith(`${SCAN_DIR}/`) && !isTestFile(p) ? p : null)
  const pooling = loadLiveShimPooling(rootDir, undefined, inScope)
  return rel => canonicalLiveShimGroup(rel, pooling)
}

export function scanRepo(rootDir: string): {
  files: number
  hits: PrimitiveDebtHit[]
  scopeOf: (rel: string) => string
} {
  const files = listServerTsFiles(rootDir)
  const scopeOf = liveShimScope(rootDir)
  const hits = files.flatMap(rel =>
    scanSource(rel, readFileSync(join(rootDir, rel), 'utf8'), scopeOf(rel)),
  )
  return { files: files.length, hits, scopeOf }
}

const sortedRecord = (m: Map<string, number>): Record<string, number> =>
  Object.fromEntries([...m.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))

export function countHits(
  hits: readonly PrimitiveDebtHit[],
  scopeOf: (rel: string) => string,
): PrimitiveDebtCounts {
  const subdirs = new Map<string, number>()
  for (const h of hits) {
    const subdir = subdirOf(scopeOf(h.file))
    subdirs.set(subdir, (subdirs.get(subdir) ?? 0) + 1)
  }
  return { total: hits.length, subdirs: sortedRecord(subdirs) }
}

export function rankClusters(hits: readonly PrimitiveDebtHit[]): PrimitiveDebtCluster[] {
  const byCluster = new Map<string, { hits: PrimitiveDebtHit[]; files: Set<string> }>()
  for (const h of hits) {
    const key = clusterOf(h.file)
    const entry = byCluster.get(key) ?? { hits: [], files: new Set<string>() }
    entry.hits.push(h)
    entry.files.add(h.file)
    byCluster.set(key, entry)
  }
  const clusters = [...byCluster.entries()].map(([cluster, e]) => {
    const byKind = Object.fromEntries(PRIMITIVE_DEBT_KINDS.map(k => [k, 0])) as Record<
      PrimitiveDebtKind,
      number
    >
    for (const h of e.hits) byKind[h.kind] += 1
    return { cluster, count: e.hits.length, files: e.files.size, byKind }
  })
  return clusters.sort(
    (a, b) => b.count - a.count || b.files - a.files || (a.cluster < b.cluster ? -1 : 1),
  )
}

/** Every scope (`total` + each subdir) whose current count exceeds the baseline; new subdirs baseline at 0. */
export function ratchetExcess(
  current: PrimitiveDebtCounts,
  baseline: PrimitiveDebtCounts,
): PrimitiveDebtExcess[] {
  const out: PrimitiveDebtExcess[] = []
  if (current.total > baseline.total)
    out.push({ scope: 'total', baseline: baseline.total, current: current.total })
  for (const [subdir, n] of Object.entries(current.subdirs)) {
    const allowed = baseline.subdirs[subdir] ?? 0
    if (n > allowed) out.push({ scope: subdir, baseline: allowed, current: n })
  }
  return out
}

export function buildBaseline(counts: PrimitiveDebtCounts): PrimitiveDebtBaseline {
  return {
    version: 1,
    generator: `node scripts/${TAG}.mts --write-baseline`,
    description:
      'Primitive-obsession debt (truncated-body-pair, raw-header-record, optional-flag-data-pair, ' +
      'raw-string-security-sink) per src/server subdir. Shrink-only ratchet: counts may only go down.',
    total: counts.total,
    subdirs: counts.subdirs,
  }
}

class UsageError extends Error {}

function loadBaseline(path: string): PrimitiveDebtCounts {
  if (!existsSync(path))
    throw new UsageError(`${path}: baseline missing (initialize with --write-baseline)`)
  const doc = JSON.parse(readFileSync(path, 'utf8')) as Partial<PrimitiveDebtBaseline>
  const subdirs = doc.subdirs
  const valid =
    doc.version === 1 &&
    Number.isInteger(doc.total) &&
    typeof subdirs === 'object' &&
    subdirs !== null &&
    Object.values(subdirs).every(n => Number.isInteger(n) && n >= 0)
  if (!valid)
    throw new UsageError(`${path}: malformed baseline (want { version: 1, total, subdirs })`)
  return { total: doc.total as number, subdirs: subdirs as Record<string, number> }
}

function parseCli(argv: readonly string[]) {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      root: { type: 'string' },
      json: { type: 'boolean', default: false },
      rank: { type: 'boolean', default: false },
      limit: { type: 'string' },
      'write-baseline': { type: 'boolean', default: false },
    },
    strict: true,
    allowPositionals: false,
  })
  if (values.rank && values['write-baseline'])
    throw new UsageError('pick at most one of --rank, --write-baseline')
  if (values.limit !== undefined && !values.rank) throw new UsageError('--limit requires --rank')
  const limit = values.limit === undefined ? null : Number(values.limit)
  if (limit !== null && (!Number.isInteger(limit) || limit < 1))
    throw new UsageError(`--limit must be a positive integer (got ${values.limit})`)
  return { ...values, limit }
}

function renderRank(clusters: readonly PrimitiveDebtCluster[]): string {
  const lines = [['rank', 'count', 'cluster', 'files', ...PRIMITIVE_DEBT_KINDS].join('\t')]
  clusters.forEach((c, i) =>
    lines.push(
      [i + 1, c.count, c.cluster, c.files, ...PRIMITIVE_DEBT_KINDS.map(k => c.byKind[k])].join(
        '\t',
      ),
    ),
  )
  return `${lines.join('\n')}\n`
}

/** In-process entry point: returns the exit code (0 ok, 1 ratchet exceeded, 2 usage / IO / corrupt baseline). */
export function main(argv: string[] = process.argv.slice(2)): number {
  try {
    const opts = parseCli(argv)
    const rootDir = resolve(opts.root ?? fileURLToPath(new URL('..', import.meta.url)))
    const baselinePath = join(rootDir, BASELINE_REL)
    const started = performance.now()
    const { files, hits, scopeOf } = scanRepo(rootDir)
    const counts = countHits(hits, scopeOf)
    const elapsedMs = Math.round(performance.now() - started)
    if (opts['write-baseline']) {
      const grown = existsSync(baselinePath)
        ? ratchetExcess(counts, loadBaseline(baselinePath))
        : []
      if (grown.length > 0) {
        const scopes = grown.map(e => `${e.scope} ${e.baseline}->${e.current}`).join(', ')
        process.stderr.write(
          `${TAG}: --write-baseline refused: it may only shrink, never admit growth (${scopes})\n`,
        )
        return 1
      }
      writeFileSync(baselinePath, `${JSON.stringify(buildBaseline(counts), null, 2)}\n`)
      process.stdout.write(
        `${TAG}: baseline written: ${counts.total} hit(s) across ${files} files (${BASELINE_REL})\n`,
      )
      return 0
    }
    if (opts.rank) {
      const ranked = rankClusters(hits)
      const clusters = opts.limit === null ? ranked : ranked.slice(0, opts.limit)
      if (opts.json)
        process.stdout.write(
          `${JSON.stringify({ scannedFiles: files, total: counts.total, clusterCount: ranked.length, clusters }, null, 2)}\n`,
        )
      else process.stdout.write(renderRank(clusters))
      return 0
    }
    const baseline = loadBaseline(baselinePath)
    const excess = ratchetExcess(counts, baseline)
    const ok = excess.length === 0
    if (opts.json) {
      const report = { ok, scannedFiles: files, elapsedMs, current: counts, baseline, excess, hits }
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`)
      return ok ? 0 : 1
    }
    for (const e of excess)
      process.stderr.write(
        `FAIL [${TAG}] ${e.scope}: ${e.current} primitive-obsession hit(s) > baseline ${e.baseline} — ` +
          'model as an ADT / branded type (CompleteOrTruncatedBody, header plane, discriminated union, ' +
          'CanonicalOrigin / ValidatedIpLiteral)\n',
      )
    for (const e of excess.filter(x => x.scope !== 'total'))
      for (const h of hits.filter(x => subdirOf(scopeOf(x.file)) === e.scope))
        process.stderr.write(`  ${h.file}:${h.line} ${h.kind} ${h.symbol}\n`)
    if (ok && counts.total < baseline.total)
      process.stdout.write(
        `NOTE: debt shrank ${baseline.total} -> ${counts.total}; lock it in: node scripts/${TAG}.mts --write-baseline\n`,
      )
    if (ok)
      process.stdout.write(
        `${TAG}: OK ${counts.total} hit(s) <= baseline ${baseline.total} across ${files} files (${elapsedMs}ms)\n`,
      )
    return ok ? 0 : 1
  } catch (err) {
    process.stderr.write(`${TAG}: ${(err as Error).message}\n`)
    if (err instanceof UsageError || (err as { code?: string }).code?.startsWith('ERR_PARSE_ARGS'))
      process.stderr.write(`${USAGE}\n`)
    return 2
  }
}

const isMainModule =
  process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href
if (isMainModule) process.exitCode = main()
