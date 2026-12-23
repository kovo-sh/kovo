#!/usr/bin/env node
/**
 * R2-12 Direct DB Writes Ratchet (`scripts/check-direct-db-writes.ts`).
 *
 * Enforces repository authority over persistence mutations in `src/server/**`:
 *  1. ZERO-TOLERANCE GATE: Zero direct writes to `findings` (either a Drizzle
 *     `insert/update/delete(findings)` or raw SQL `INSERT/UPDATE/DELETE` targeting
 *     `findings`) anywhere outside `store.ts`, `store-*.ts`, and `finding-codec.ts`.
 *  2. MONOTONE BASELINE RATCHET: All other direct Drizzle `(insert|update|delete)(...)`
 *     writes outside `store.ts` and `store-*.ts` must stay at or below the per-file baseline
 *     (and no unlisted file may introduce direct Drizzle writes).
 *  A Drizzle write is identified by TYPE, never by the receiver's spelling (`this.db`, `db`, `tx`, `store.db!`):
 *  the TypeChecker resolves the called `insert`/`update`/`delete` method, and the call is a write when that method
 *  is declared by the `drizzle-orm` package. A receiver whose type does not resolve (`any`, `unknown`, an
 *  unresolved import) fails closed as a write. The written table's name comes from its Drizzle table type
 *  (`Table['_']['name']`), so an aliased import (`findings as f`) still names `findings`; an untyped argument
 *  falls back to its identifier spelling.
 *  3. RAW SQL WRITE RATCHET (W0-A): raw `client|db.prepare(...)` / `client|db.exec(...)` calls whose
 *     literal SQL contains a write statement (`INSERT`, `UPDATE`, `DELETE`, `REPLACE`, `CREATE`, `DROP`,
 *     `ALTER`) outside store-owned files stay at or below `BASELINE_RAW_SQL_WRITES`; calls with a
 *     NON-literal SQL argument (unverifiable, potentially a write) stay at or below
 *     `BASELINE_DYNAMIC_SQL_CALLS`. Any new raw write in an unlisted file fails immediately.
 *  4. MOVE LEDGER (W0-A): store-owned file recognition and every per-file baseline resolve through
 *     `scripts/path-moves.json` (`scripts/lib/path-aliases.ts`): ownership follows a file's lineage
 *     (`expandPathAliases`) and counts are conserved across each ledger-linked group.
 *
 * Usage:
 *   node scripts/check-direct-db-writes.ts
 *   node scripts/check-direct-db-writes.ts --json
 *   node scripts/check-direct-db-writes.ts --root <checkout>   # scan another tree (hermetic tests)
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join, posix, relative, resolve, sep } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { unwrapExpression } from './lib/ts-unwrap-expression.mts'
import { aliasMatches, evaluateAliasedCountBaseline, loadRepoMoveLedger } from './lib/path-aliases.ts'
import type { AliasedCountViolation, PathMoveLedger } from './lib/path-aliases.ts'
import { perFileFindingsCache } from './lib/static-check-file-cache.mts'
import { createPerTreeProgramCache, gitBlobOid, STATIC_PROGRAM_CACHE_MAX_BYTES } from './lib/static-program-cache.mts'
import type { StaticCheckContext } from './lib/static-program-cache.mts'

const EXCLUDED_DIRS = new Set(['node_modules', '.git', 'dist', '.output', '.nitro', '.vinxi', '.tanstack', 'coverage'])
// W4-C1: `src/server/storage/repos/**` repositories are store-owned (the SQLite adapters behind kernel ports).
// C15: `src/server/storage/store-*.ts` sub-modules of the `store.ts` facade (migrations, schema) are store-owned.
const STORE_OWNED_FILE_RE =
  /^src\/server\/(?:(?:store|store-[a-z-]+|finding-codec)\.ts|storage\/(?:store-[a-z-]+\.ts|repos\/.+\.ts))$/
const TEST_FILE_RE = /(?:\.test|\.spec)\.[^./\\]+$/i

/**
 * Per-file monotone baseline of remaining non-`findings` Drizzle `.db.(insert|update|delete)` writes
 * outside `store.ts` / `store-*.ts`. Counts may only go DOWN over time.
 */
export const BASELINE_DIRECT_DB_WRITES: Readonly<Record<string, number>> = Object.freeze({
  // W2-D: relocated verbatim from src/actions.ts / src/actions-sources.ts (outside the src/server/** scan
  // scope on main) — pre-existing writes, not new ones. Follow-up: route through ProjectsRepository /
  // a model-profile repository method and drop these entries.
  'src/server/app/rpc/models.ts': 1,
  'src/server/app/rpc/sources.ts': 2,
  'src/server/boundary/auth/browser-session-auth.ts': 1,
  'src/server/boundary/custody/vault.ts': 3,
  'src/server/boundary/transport/canary-broker.ts': 3,
  'src/server/orchestration/assignments/oob-drain.ts': 1,
  'src/server/run-actor.ts': 3,
  'src/server/runtime/llm/model-settings.ts': 7,
})

/**
 * Per-file monotone baseline of raw SQL write calls (`<any>.prepare/exec` with a literal write
 * statement) outside store-owned files, measured on `main` at W0-A landing. Counts may only go DOWN.
 */
export const BASELINE_RAW_SQL_WRITES: Readonly<Record<string, number>> = Object.freeze({
  'src/server/capability-ledger.ts': 1,
  // Builds its own derived artifact (`code-graph.sqlite`, never the kovo store): schema + bulk INSERTs into a temp file.
  'src/server/discovery/code-graph/builder.ts': 9,
  'src/server/discovery/providers/phase0-recon.ts': 1,
  'src/server/kill-switch.ts': 3,
  'src/server/lifecycle.ts': 22,
  'src/server/run-snapshot.ts': 2,
  'src/server/runtime/sandbox/container-supervisor.ts': 1,
  'src/server/storage/artifact-ttl.ts': 1,
  'src/server/storage/storage-maintenance.ts': 1,
})

/**
 * Per-file monotone baseline of raw `client|db.prepare/exec` calls whose SQL argument is NOT a literal
 * (cannot be classified read vs write) outside store-owned files. Counts may only go DOWN.
 */
export const BASELINE_DYNAMIC_SQL_CALLS: Readonly<Record<string, number>> = Object.freeze({
  // Code-graph artifact: `exec(CODE_GRAPH_SCHEMA_SQL / CODE_GRAPH_INDEX_SQL)` DDL constants on its own temp file.
  'src/server/discovery/code-graph/builder.ts': 2,
  // `kovo-graph sql "<SELECT>"` passthrough (moved out of process from `query.ts`) on a `{ readOnly: true }` +
  // `PRAGMA query_only=1` handle (writes fail), SIGKILLed at the registered time / output ceilings.
  'src/server/discovery/code-graph/sql-child.ts': 1,
  'src/server/run-snapshot.ts': 4,
  'src/server/storage/storage-maintenance.ts': 2,
})

/**
 * Receivers treated as raw SQLite handles for DYNAMIC `prepare` / `exec` arguments only (`client`, `db`, `this.client`,
 * `x.db!`): a non-literal `.exec(x)` on any other receiver is overwhelmingly `RegExp#exec`. A LITERAL write statement
 * is classified by its SQL text on every receiver (`sqlite.prepare('INSERT ...')` counts), never by the handle's name.
 */
const RAW_SQL_RECEIVER_NAMES = new Set(['client', 'db'])
const SQL_WRITE_STATEMENT_RE = /^(?:INSERT|UPDATE|DELETE|REPLACE|CREATE|DROP|ALTER)\b/i
const SQL_CTE_WRITE_RE = /^WITH\b[\s\S]*\b(?:INSERT|UPDATE|DELETE|REPLACE)\b/i

const RAW_SQL_FINDINGS_WRITE_RE = /\b(?:INSERT\s+(?:OR\s+\w+\s+)?INTO|UPDATE(?:\s+OR\s+\w+)?|DELETE\s+FROM)\s+[`"']?findings[`"']?\b/i

export interface DirectDbWriteHit {
  file: string
  line: number
  kind: 'drizzle_findings_write' | 'raw_sql_findings_write' | 'drizzle_direct_write' | 'raw_sql_write' | 'raw_sql_dynamic'
  method: string
  target: string
}

export interface DirectDbWriteScanOptions {
  /** In-process runner's per-tree context (`run-static-checks.ts`); standalone scans build their own program cache. */
  ctx?: StaticCheckContext
  /** Move-ledger override (default: `loadRepoMoveLedger(rootDir)`). */
  moveLedger?: PathMoveLedger
  /** Baseline overrides (hermetic tests). */
  drizzleBaseline?: Readonly<Record<string, number>>
  rawSqlWriteBaseline?: Readonly<Record<string, number>>
  dynamicSqlBaseline?: Readonly<Record<string, number>>
}

export interface DirectDbWriteAuditResult {
  ok: boolean
  rootDir: string
  filesScanned: number
  findingsWriteHits: DirectDbWriteHit[]
  directDbWriteHits: DirectDbWriteHit[]
  countsByFile: Record<string, number>
  rawSqlWriteHits: DirectDbWriteHit[]
  rawSqlWriteCountsByFile: Record<string, number>
  dynamicSqlHits: DirectDbWriteHit[]
  dynamicSqlCountsByFile: Record<string, number>
  regressions: string[]
  totalDirectWrites: number
  baselineTotal: number
  totalRawSqlWrites: number
  rawSqlWriteBaselineTotal: number
  totalDynamicSqlCalls: number
  dynamicSqlBaselineTotal: number
}

function toPosix(p: string): string {
  return sep === '/' ? p : p.split(sep).join(posix.sep)
}

function collectServerTsFiles(rootDir: string): string[] {
  const serverDir = join(rootDir, 'src', 'server')
  if (!existsSync(serverDir)) return []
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
      } else if (entry.isFile() && entry.name.endsWith('.ts') && !entry.name.endsWith('.d.ts')) {
        const rel = toPosix(relative(rootDir, full))
        if (!TEST_FILE_RE.test(rel)) out.push(rel)
      }
    }
  }
  walk(serverDir)
  return out
}

function extractTargetTableName(arg: ts.Expression | undefined, sf: ts.SourceFile): string {
  if (!arg) return '<unknown>'
  if (ts.isIdentifier(arg)) return arg.text
  if (ts.isPropertyAccessExpression(arg)) return arg.name.text
  return arg.getText(sf).trim()
}

const DRIZZLE_WRITE_METHODS: ReadonlySet<string> = new Set(['insert', 'update', 'delete'])
/** Package directory of the Drizzle ORM declarations (resolved by the compiler's module resolution). */
const DRIZZLE_PACKAGE_DIR = '/node_modules/drizzle-orm/'

/** The repo's compile settings (`tsconfig.json`) minus ambient `types`/DOM libs that never type a write receiver. */
const TYPED_OPTIONS: ts.CompilerOptions = {
  target: ts.ScriptTarget.ES2024,
  module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler,
  allowImportingTsExtensions: true,
  lib: ['lib.es2024.d.ts', 'lib.esnext.disposable.d.ts'],
  types: [],
  strict: true,
  skipLibCheck: true,
  noEmit: true,
}

/** True for a call shaped `<receiver>.(insert|update|delete)(...)`: a Drizzle write candidate before typing. */
function isWriteShapedCall(node: ts.Node): node is ts.CallExpression & { expression: ts.PropertyAccessExpression } {
  return (
    ts.isCallExpression(node)
    && ts.isPropertyAccessExpression(node.expression)
    && DRIZZLE_WRITE_METHODS.has(node.expression.name.text)
  )
}

type WriteReceiver = 'drizzle' | 'unresolved' | 'other'

/** Classifies a write-shaped call by the declaration of the method it resolves to (never the receiver's name). */
function resolveWriteReceiver(checker: ts.TypeChecker, access: ts.PropertyAccessExpression): WriteReceiver {
  const receiverType = checker.getTypeAtLocation(access.expression)
  if (receiverType.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown)) return 'unresolved'
  const declarations = checker.getSymbolAtLocation(access.name)?.declarations ?? []
  if (declarations.length === 0) return 'unresolved'
  return declarations.some(d => toPosix(d.getSourceFile().fileName).includes(DRIZZLE_PACKAGE_DIR)) ? 'drizzle' : 'other'
}

/** The literal SQL table name of a Drizzle table argument (`Table['_']['name']`), or null when untyped. */
function typedTableName(checker: ts.TypeChecker, arg: ts.Expression): string | null {
  const meta = checker.getTypeAtLocation(arg).getProperty('_')
  const name = meta && checker.getTypeOfSymbolAtLocation(meta, arg).getProperty('name')
  const nameType = name && checker.getTypeOfSymbolAtLocation(name, arg)
  return nameType && nameType.isStringLiteral() ? nameType.value : null
}

/** Every Drizzle write of `sf` (a program SourceFile), classified through the program's checker. */
function typedDrizzleWriteHits(rel: string, sf: ts.SourceFile, checker: ts.TypeChecker): DirectDbWriteHit[] {
  const hits: DirectDbWriteHit[] = []
  const visit = (node: ts.Node) => {
    if (isWriteShapedCall(node)) {
      const access = node.expression
      const receiver = resolveWriteReceiver(checker, access)
      if (receiver !== 'other') {
        const arg = node.arguments[0]
        const target = (arg && typedTableName(checker, arg)) ?? extractTargetTableName(arg, sf)
        const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
        const untyped = receiver === 'unresolved' ? ' [receiver type unresolved: fails closed as a Drizzle write]' : ''
        const method = `${unwrapExpression(access.expression).getText(sf)}.${access.name.text}${untyped}`
        hits.push({ file: rel, line, kind: target === 'findings' ? 'drizzle_findings_write' : 'drizzle_direct_write', method, target })
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return hits
}

/** One typed program over `rootNames`: the runner's shared per-tree cache in-process, else a private one. */
function typedProgram(rootDir: string, rootNames: readonly string[], ctx: StaticCheckContext | undefined): ts.Program {
  if (ctx) {
    if (resolve(ctx.tree.root) !== resolve(rootDir)) throw new Error(`scan root ${rootDir} is not the ctx checkout ${ctx.tree.root}`)
    return ctx.programs.program(ctx.tree, rootNames, TYPED_OPTIONS)
  }
  const lockfile = join(rootDir, 'package-lock.json')
  const programs = createPerTreeProgramCache({
    lockfileSha: gitBlobOid(existsSync(lockfile) ? readFileSync(lockfile, 'utf8') : ''),
    maxBytes: STATIC_PROGRAM_CACHE_MAX_BYTES,
    onEvict: e => process.stderr.write(`check-direct-db-writes: static-program-cache evicted ${e.treeOid} (${e.freedBytes}B)\n`),
  })
  const tree = { root: rootDir, treeOid: `worktree:${gitBlobOid(rootDir)}`, checkerTreeOid: gitBlobOid(JSON.stringify(TYPED_OPTIONS)) }
  return programs.program(tree, rootNames, TYPED_OPTIONS)
}

function rawSqlReceiverName(expr: ts.Expression): string | null {
  const e = unwrapExpression(expr)
  if (ts.isIdentifier(e)) return e.text
  if (ts.isPropertyAccessExpression(e)) return e.name.text
  return null
}

/** Literal SQL text of a `prepare`/`exec` argument (template substitutions blanked), or null when dynamic. */
function literalSqlText(arg: ts.Expression): string | null {
  if (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg)) return arg.text
  if (ts.isTemplateExpression(arg)) return arg.head.text + arg.templateSpans.map(span => ` ? ${span.literal.text}`).join('')
  return null
}

/** True when any `;`-separated statement of `sql` (comments stripped) is a write/DDL statement. */
export function isSqlWriteStatement(sql: string): boolean {
  const stripped = sql.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/--[^\n]*/g, ' ')
  return stripped
    .split(';')
    .map(stmt => stmt.trim())
    .some(stmt => SQL_WRITE_STATEMENT_RE.test(stmt) || SQL_CTE_WRITE_RE.test(stmt))
}

function formatCountRegression(label: string, v: AliasedCountViolation): string {
  const where = v.group.length === 1
    ? v.group[0]!
    : `ledger group [${v.group.join(', ')}] (${Object.entries(v.files).map(([f, n]) => `${f}=${n}`).join(', ')})`
  return `${label} count regression in ${where}: got ${v.actual}, baseline max ${v.allowed}`
}

/** Per-file findings store: only the pure AST scan below is cached; store-owned skips and baselines stay fresh. */
const fileCache = perFileFindingsCache(import.meta.url)

/** Untyped per-file scan: raw-SQL hits plus whether any write-shaped call needs the typed Drizzle pass. */
interface FileSyntaxScan {
  rawSqlHits: DirectDbWriteHit[]
  hasWriteShapedCall: boolean
}

/** Raw-SQL hits of one file in AST visit order; pure in `(rel, sourceText)`, so the cache serves unchanged files. */
function scanFileDbWriteHits(rel: string, sourceText: string): FileSyntaxScan {
  const sf = ts.createSourceFile(rel, sourceText, ts.ScriptTarget.Latest, true)
  const hits: DirectDbWriteHit[] = []
  let hasWriteShapedCall = false

  const visit = (node: ts.Node) => {
    if (isWriteShapedCall(node)) hasWriteShapedCall = true
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const methodName = node.expression.name.text
      const receiver = node.expression.expression

      // 2. Raw SQL `.prepare(...)` / `.exec(...)` targeting `findings`
      if (methodName === 'prepare' || methodName === 'exec') {
        const firstArg = node.arguments[0]
        let isFindingsWrite = false
        const literal =
          firstArg && (ts.isStringLiteral(firstArg) || ts.isNoSubstitutionTemplateLiteral(firstArg) || ts.isTemplateExpression(firstArg))
        if (firstArg && literal) {
          const sqlText = firstArg.getText(sf)
          if (RAW_SQL_FINDINGS_WRITE_RE.test(sqlText)) {
            isFindingsWrite = true
            const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
            hits.push({
              file: rel,
              line,
              kind: 'raw_sql_findings_write',
              method: methodName,
              target: 'findings',
            })
          }
        }

        // 3. Literal SQL writes on ANY receiver; dynamic-SQL calls on a raw SQLite handle (`client` / `db`).
        const receiverName = rawSqlReceiverName(receiver)
        const sql = firstArg ? literalSqlText(firstArg) : null
        const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
        const method = `${receiverName ?? unwrapExpression(receiver).getText(sf)}.${methodName}`
        if (!isFindingsWrite && firstArg && sql === null && receiverName && RAW_SQL_RECEIVER_NAMES.has(receiverName)) {
          hits.push({ file: rel, line, kind: 'raw_sql_dynamic', method, target: '<dynamic>' })
        } else if (!isFindingsWrite && sql !== null) {
          if (isSqlWriteStatement(sql)) {
            const target = sql.trim().split(/\s+/).slice(0, 2).join(' ').toUpperCase().slice(0, 40)
            hits.push({ file: rel, line, kind: 'raw_sql_write', method, target })
          }
        }
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return { rawSqlHits: hits, hasWriteShapedCall }
}

function assertNeverHit(kind: never): never {
  throw new Error(`unhandled direct-db write hit kind: ${String(kind)}`)
}

export function scanDirectDbWrites(rootDir: string, options: DirectDbWriteScanOptions = {}): DirectDbWriteAuditResult {
  const ledger = options.moveLedger ?? loadRepoMoveLedger(rootDir)
  const drizzleBaseline = options.drizzleBaseline ?? BASELINE_DIRECT_DB_WRITES
  const rawSqlWriteBaseline = options.rawSqlWriteBaseline ?? BASELINE_RAW_SQL_WRITES
  const dynamicSqlBaseline = options.dynamicSqlBaseline ?? BASELINE_DYNAMIC_SQL_CALLS
  const files = collectServerTsFiles(rootDir)
  const findingsWriteHits: DirectDbWriteHit[] = []
  const directDbWriteHits: DirectDbWriteHit[] = []
  const countsByFile: Record<string, number> = {}
  const rawSqlWriteHits: DirectDbWriteHit[] = []
  const rawSqlWriteCountsByFile: Record<string, number> = {}
  const dynamicSqlHits: DirectDbWriteHit[] = []
  const dynamicSqlCountsByFile: Record<string, number> = {}

  const scanned: { rel: string; abs: string; scan: FileSyntaxScan }[] = []
  for (const rel of files) {
    if (aliasMatches(rel, ledger, p => STORE_OWNED_FILE_RE.test(p))) continue
    const abs = join(rootDir, rel)
    if (!statSync(abs).isFile()) continue
    scanned.push({ rel, abs, scan: fileCache.findings('direct-db-writes', rel, readFileSync(abs, 'utf8'), scanFileDbWriteHits) })
  }
  const typedRoots = scanned.filter(f => f.scan.hasWriteShapedCall).map(f => f.abs)
  const program = typedRoots.length > 0 ? typedProgram(rootDir, typedRoots, options.ctx) : null
  const checker = program?.getTypeChecker()

  for (const { rel, abs, scan } of scanned) {
    const typedSf = scan.hasWriteShapedCall ? program?.getSourceFile(abs) : undefined
    if (scan.hasWriteShapedCall && (!typedSf || !checker)) throw new Error(`typed program is missing ${rel}`)
    const drizzleHits = typedSf && checker ? typedDrizzleWriteHits(rel, typedSf, checker) : []
    for (const hit of [...drizzleHits, ...scan.rawSqlHits]) {
      switch (hit.kind) {
        case 'drizzle_findings_write':
        case 'raw_sql_findings_write':
          findingsWriteHits.push(hit)
          break
        case 'drizzle_direct_write':
          directDbWriteHits.push(hit)
          countsByFile[rel] = (countsByFile[rel] ?? 0) + 1
          break
        case 'raw_sql_write':
          rawSqlWriteHits.push(hit)
          rawSqlWriteCountsByFile[rel] = (rawSqlWriteCountsByFile[rel] ?? 0) + 1
          break
        case 'raw_sql_dynamic':
          dynamicSqlHits.push(hit)
          dynamicSqlCountsByFile[rel] = (dynamicSqlCountsByFile[rel] ?? 0) + 1
          break
        default:
          assertNeverHit(hit.kind)
      }
    }
  }

  const regressions: string[] = []
  for (const hit of findingsWriteHits) {
    regressions.push(
      `Direct findings-table write forbidden outside store-*.ts: ${hit.file}:${hit.line} (${hit.method}(${hit.target}))`,
    )
  }

  for (const v of evaluateAliasedCountBaseline(countsByFile, drizzleBaseline, ledger)) {
    regressions.push(formatCountRegression('Direct Drizzle write', v))
  }
  for (const v of evaluateAliasedCountBaseline(rawSqlWriteCountsByFile, rawSqlWriteBaseline, ledger)) {
    regressions.push(`${formatCountRegression('Raw SQL write (.prepare|.exec)', v)} — route writes through store-*.ts`)
  }
  for (const v of evaluateAliasedCountBaseline(dynamicSqlCountsByFile, dynamicSqlBaseline, ledger)) {
    regressions.push(`${formatCountRegression('Dynamic (non-literal) raw SQL', v)} — use literal SQL or a store-*.ts method`)
  }

  const sum = (rec: Readonly<Record<string, number>>) => Object.values(rec).reduce((acc, n) => acc + n, 0)
  return {
    ok: regressions.length === 0,
    rootDir,
    filesScanned: files.length,
    findingsWriteHits,
    directDbWriteHits,
    countsByFile,
    rawSqlWriteHits,
    rawSqlWriteCountsByFile,
    dynamicSqlHits,
    dynamicSqlCountsByFile,
    regressions,
    totalDirectWrites: directDbWriteHits.length,
    baselineTotal: sum(drizzleBaseline),
    totalRawSqlWrites: rawSqlWriteHits.length,
    rawSqlWriteBaselineTotal: sum(rawSqlWriteBaseline),
    totalDynamicSqlCalls: dynamicSqlHits.length,
    dynamicSqlBaselineTotal: sum(dynamicSqlBaseline),
  }
}

/** In-process runners pass their per-tree `ctx` (its checkout is the scan root); the CLI runs without one. */
export function main(argv: readonly string[] = process.argv.slice(2), ctx?: StaticCheckContext): void {
  const jsonMode = argv.includes('--json')
  const rootFlag = argv.indexOf('--root')
  const rootArg = rootFlag >= 0 ? argv[rootFlag + 1] : undefined
  if (rootFlag >= 0 && !rootArg) {
    process.stderr.write('FAIL: direct DB writes ratchet — --root needs a directory\n')
    process.exit(2)
  }
  const rootDir = resolve(rootArg ?? ctx?.tree.root ?? fileURLToPath(new URL('..', import.meta.url)))
  let result: DirectDbWriteAuditResult
  try {
    result = scanDirectDbWrites(rootDir, { ctx: ctx && resolve(ctx.tree.root) === rootDir ? ctx : undefined })
  } catch (err) {
    process.stderr.write(`FAIL: direct DB writes ratchet — ${(err as Error).message}\n`)
    process.exit(1)
  }
  if (jsonMode) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
  } else if (result.ok) {
    process.stdout.write(
      `PASS: direct DB writes ratchet (${result.findingsWriteHits.length} direct findings writes, `
      + `${result.totalDirectWrites}/${result.baselineTotal} legacy non-findings Drizzle writes, `
      + `${result.totalRawSqlWrites}/${result.rawSqlWriteBaselineTotal} raw SQL writes, `
      + `${result.totalDynamicSqlCalls}/${result.dynamicSqlBaselineTotal} dynamic SQL calls across `
      + `${result.filesScanned} server files)\n`,
    )
  } else {
    process.stderr.write(`FAIL: direct DB writes ratchet (${result.regressions.length} violation(s)):\n`)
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
