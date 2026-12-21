#!/usr/bin/env node
/**
 * C78-PROOF-IR Wave 2a (`w2a-guard`): proof-obligation IR AST guard (syntax-only, one parse per file, < 2s).
 *
 * Every `src/server/kernel/{oracles,invariants}/*.ts` file NOT listed in the shrink-only membership list
 * `scripts/obligation-ir-pending.json` is guarded, so a NEW kernel oracle / invariant file is guarded by default.
 * A guarded file must state its causal / binding / completeness obligations through the `kernel/primitives/`
 * obligation IR (`need` / `quiet` / `all` + `evaluateObligationTree`) and may not hold any of six circumvention sites:
 *   1. `brandCast`: an `as` / `<T>` cast whose target names an obligation-IR proof token (`ObligationProof`,
 *      `Before`, `Same`, `Whole`, `Quiet`, `ReadbackPair`, ...). The token vocabulary is read at run time from the
 *      AST of `kernel/primitives/obligation-types.ts` (every exported alias that reaches `ObligationProof`), never
 *      duplicated here; an unreadable vocabulary fails closed (exit 2). Renamed imports (`Before as B`) count too.
 *   2. `viewBypass`: a direct `.order(` / `.placeIn(` / `.bind(` call (or `['order']` element call, or a
 *      `{ order }` destructure) outside `primitives/`: the evaluator is the only reader of those sealed readings.
 *   3. `rawOrdering`: a `steps.indexOf` (`lastIndexOf` / `findIndex` / `findLastIndex`) position read, or a raw
 *      completion-order / host-clock comparison (`a.seq < b.seq`, `timestampMs`, array-index pairs). The comparison
 *      detectors are the ONE shared implementation in `scripts/check-host-order-window.ts`.
 *   4. `crossArmIdentity`: an (in)equality whose operand reads `.actorPersona` or indexes `requestHeaders[...]`
 *      (normalizing calls such as `.toLowerCase()` stripped): persona / header strings are not a principal binding.
 *   5. `silentBodyFold`: `responseText(...) ?? '<literal>'` (or `||`): a missing body silently reads as a string.
 *   6. `localSealWrapper`: a local `seal*` function / arrow / method declaration duplicating `EvidenceView`.
 *
 * Membership (`scripts/obligation-ir-pending.json`, `{ "pending": [...] }`, sorted, unique, no numeric caps):
 *   - a pending entry must name an existing scanned file that still holds >= 1 site (a migrated or deleted file is
 *     stale and must be removed, so the list only shrinks toward empty);
 *   - with `--base <ref>`, an entry absent from the base ref's list FAILS (shrink-only), unless it is a member of a
 *     validated `liveShimUntil` split (`scripts/path-moves.json`) whose group held a base-pending file (a verbatim
 *     monolith split keeps its debt, never gains new debt). A base without the list is the bootstrap (no constraint);
 *     an unresolvable `--base` fails closed (exit 2).
 *
 *   - `--write-pending` prunes exactly the stale entries (migrated: 0 sites; deleted: no scanned file) and then
 *     re-runs the whole check: it never adds an entry and never waives a site or a `--base` membership failure, so
 *     it exits non-zero when anything else still fails (the merge train's generated-JSON registry regen row).
 *
 * Usage: node scripts/check-kernel-obligation-ir.ts [--json] [--root <dir>] [--base <ref>] [--write-pending]
 * Exit: 0 pass | 1 violation | 2 bad input / unreadable vocabulary or list / unresolvable base.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { unwrapExpressionUntil } from './lib/ts-unwrap-expression.mts'
import { findIndexOrderSites, findRawOrderSites } from './check-host-order-window.ts'
import { liveShimGroupFiles, loadLiveShimPooling } from './lib/path-aliases.ts'

export const PENDING_FILE = 'scripts/obligation-ir-pending.json'
export const SCAN_DIRS: readonly string[] = [
  'src/server/kernel/oracles',
  'src/server/kernel/invariants',
]
export const TOKEN_FILE = 'src/server/kernel/primitives/obligation-types.ts'
const PROOF_BRAND = 'ObligationProof'
/** `git` reads of the base ref (one `rev-parse`, one `cat-file`, one `show`). */
const GIT_TIMEOUT_MS = 30_000
const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

export const OBLIGATION_RULES = [
  'brandCast',
  'viewBypass',
  'rawOrdering',
  'crossArmIdentity',
  'silentBodyFold',
  'localSealWrapper',
] as const
export type ObligationRule = (typeof OBLIGATION_RULES)[number]

const REMEDY: Readonly<Record<ObligationRule, string>> = {
  brandCast:
    'mint proof tokens only through evaluateObligationTree (kernel/primitives/obligation-core.ts)',
  viewBypass: 'state the order / placement / binding as a need(...) / quiet(...) obligation',
  rawOrdering:
    'state the causal order as a Before / Quiet obligation (never seq, timestamps or array positions)',
  crossArmIdentity:
    'bind principals with a Same obligation, never persona / header string equality',
  silentBodyFold: 'require a Whole obligation; an absent or truncated body must fail closed',
  localSealWrapper: 'use the one EvidenceView seal (kernel/evidence-view/seal.ts) directly',
}

/** Sealed `EvidenceView` readings only the obligation evaluator may call. */
const VIEW_READINGS: ReadonlySet<string> = new Set(['order', 'placeIn', 'bind'])
const POSITION_READS: ReadonlySet<string> = new Set([
  'indexOf',
  'lastIndexOf',
  'findIndex',
  'findLastIndex',
])
/** Normalizing calls that keep a read the same read (`a.actorPersona.trim().toLowerCase()`). */
const NORMALIZING_METHODS: ReadonlySet<string> = new Set([
  'trim',
  'trimStart',
  'trimEnd',
  'toLowerCase',
  'toUpperCase',
  'toLocaleLowerCase',
  'toLocaleUpperCase',
  'normalize',
  'toString',
])
const EQUALITY_OPERATORS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
])
const FOLD_OPERATORS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.QuestionQuestionToken,
  ts.SyntaxKind.BarBarToken,
])

export interface ObligationSite {
  readonly file: string
  readonly line: number
  readonly rule: ObligationRule
  readonly detail: string
}

export interface ObligationIrReport {
  readonly ok: boolean
  readonly scannedFiles: number
  readonly guardedFiles: number
  readonly pending: readonly string[]
  /** Sites in guarded files (each fails the check). */
  readonly sites: readonly ObligationSite[]
  /** Membership failures: stale entries and (with `--base`) entries the base list did not hold. */
  readonly violations: readonly string[]
  /** Stale pending entries (migrated to 0 sites, or naming no scanned file): the only ones `--write-pending` prunes. */
  readonly stale: readonly string[]
  /** Base ref the shrink-only membership was judged against (`null`: no `--base`, or the list's bootstrap). */
  readonly base: string | null
}

class InputError extends Error {}

const lineOf = (sf: ts.SourceFile, n: ts.Node): number =>
  sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1

/** Peel parentheses, non-null assertions, `satisfies` and type assertions (never an `as` proof-token cast). */
const unwrap = (e: ts.Expression): ts.Expression =>
  unwrapExpressionUntil(e, w => ts.isAsExpression(w) || ts.isTypeAssertionExpression(w))

/** Peel trailing normalizing calls (`x.trim().toLowerCase()` -> `x`). */
function stripNormalizing(e: ts.Expression): ts.Expression {
  let x = unwrap(e)
  while (
    ts.isCallExpression(x) &&
    ts.isPropertyAccessExpression(x.expression) &&
    NORMALIZING_METHODS.has(x.expression.name.text)
  ) {
    x = unwrap(x.expression.expression)
  }
  return x
}

/** Member name of `a.b` / `a?.b` / `a['b']`, else `null`. */
function memberName(e: ts.Expression): string | null {
  if (ts.isPropertyAccessExpression(e)) return e.name.text
  if (ts.isElementAccessExpression(e) && ts.isStringLiteralLike(e.argumentExpression))
    return e.argumentExpression.text
  return null
}

/** Terminal name of an identifier or member read (`steps`, `x.steps`, `x['steps']`). */
function terminalName(e: ts.Expression): string | null {
  const x = unwrap(e)
  return ts.isIdentifier(x) ? x.text : memberName(x)
}

function calleeName(call: ts.CallExpression): string | null {
  return terminalName(call.expression)
}

/**
 * The proof-token vocabulary: `ObligationProof` plus every exported type alias / interface of {@link TOKEN_FILE}
 * whose declaration reaches it (transitively through other exported aliases). Fails closed when unreadable.
 */
export function readProofTokens(root: string): ReadonlySet<string> {
  const path = join(root, TOKEN_FILE)
  if (!existsSync(path))
    throw new InputError(`${TOKEN_FILE}: missing (proof-token vocabulary unreadable)`)
  const sf = ts.createSourceFile(
    TOKEN_FILE,
    readFileSync(path, 'utf8'),
    ts.ScriptTarget.Latest,
    true,
  )
  const refs = new Map<string, Set<string>>()
  for (const st of sf.statements) {
    if (!ts.isTypeAliasDeclaration(st) && !ts.isInterfaceDeclaration(st)) continue
    if (!st.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword)) continue
    const names = new Set<string>()
    const walk = (n: ts.Node): void => {
      if (ts.isTypeReferenceNode(n))
        names.add(ts.isIdentifier(n.typeName) ? n.typeName.text : n.typeName.right.text)
      ts.forEachChild(n, walk)
    }
    ts.forEachChild(st, walk)
    refs.set(st.name.text, names)
  }
  const tokens = new Set<string>([PROOF_BRAND])
  for (let grew = true; grew;) {
    grew = false
    for (const [name, names] of refs) {
      if (tokens.has(name) || ![...names].some(r => tokens.has(r))) continue
      tokens.add(name)
      grew = true
    }
  }
  if (tokens.size === 1)
    throw new InputError(`${TOKEN_FILE}: no exported alias reaches ${PROOF_BRAND}`)
  return tokens
}

/** Local names bound to a proof token by an import (`import type { Before as B }` -> `B`). */
function importedTokenAliases(sf: ts.SourceFile, tokens: ReadonlySet<string>): Set<string> {
  const names = new Set<string>(tokens)
  for (const st of sf.statements) {
    const bindings = ts.isImportDeclaration(st) ? st.importClause?.namedBindings : undefined
    if (bindings === undefined || !ts.isNamedImports(bindings)) continue
    for (const el of bindings.elements)
      if (tokens.has((el.propertyName ?? el.name).text)) names.add(el.name.text)
  }
  return names
}

function castTargetsToken(type: ts.TypeNode, tokens: ReadonlySet<string>): string | null {
  let hit: string | null = null
  const walk = (n: ts.Node): void => {
    if (hit !== null) return
    if (ts.isTypeReferenceNode(n)) {
      const name = ts.isIdentifier(n.typeName) ? n.typeName.text : n.typeName.right.text
      if (tokens.has(name)) hit = name
    }
    ts.forEachChild(n, walk)
  }
  walk(type)
  return hit
}

function isSealName(name: string): boolean {
  if (!name.startsWith('seal')) return false
  const next = name.charAt(4)
  return next === '' || next === '_' || (next >= 'A' && next <= 'Z') || (next >= '0' && next <= '9')
}

function sealDeclName(n: ts.Node): string | null {
  if (
    (ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) &&
    n.name &&
    ts.isIdentifier(n.name)
  ) {
    return n.name.text
  }
  if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
    const init = unwrap(n.initializer)
    if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) return n.name.text
  }
  if (ts.isPropertyAssignment(n) && ts.isIdentifier(n.name)) {
    const init = unwrap(n.initializer)
    if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) return n.name.text
  }
  return null
}

/** A `.actorPersona` read or a `requestHeaders[...]` index (after normalizing calls are stripped). */
function identityStringRead(e: ts.Expression, sf: ts.SourceFile): string | null {
  const x = stripNormalizing(e)
  if (ts.isPropertyAccessExpression(x) && x.name.text === 'actorPersona') return x.getText(sf)
  if (ts.isElementAccessExpression(x) && terminalName(x.expression) === 'requestHeaders')
    return x.getText(sf)
  return null
}

/** A `responseText(...)` call at the head of `e` (normalizing calls stripped), else `null`. */
function responseTextCall(e: ts.Expression): ts.CallExpression | null {
  const x = stripNormalizing(e)
  return ts.isCallExpression(x) && calleeName(x) === 'responseText' ? x : null
}

/** Every syntax-level obligation-IR circumvention site in one source file. */
export function findObligationSites(
  file: string,
  text: string,
  tokens: ReadonlySet<string>,
): ObligationSite[] {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const tokenNames = importedTokenAliases(sf, tokens)
  const sites: ObligationSite[] = []
  const add = (n: ts.Node, rule: ObligationRule, detail: string): void => {
    sites.push({ file, line: lineOf(sf, n), rule, detail })
  }
  const visit = (n: ts.Node): void => {
    if (ts.isAsExpression(n) || ts.isTypeAssertionExpression(n)) {
      const token = castTargetsToken(n.type, tokenNames)
      if (token !== null) add(n, 'brandCast', `cast to proof token '${token}'`)
    }
    if (ts.isCallExpression(n)) {
      const callee = unwrap(n.expression)
      const name = memberName(callee)
      if (name !== null && VIEW_READINGS.has(name))
        add(n, 'viewBypass', `direct '.${name}(...)' reading`)
      if (
        name !== null &&
        POSITION_READS.has(name) &&
        (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee)) &&
        terminalName(callee.expression) === 'steps'
      ) {
        add(n, 'rawOrdering', `array-position read 'steps.${name}(...)'`)
      }
    }
    if (ts.isObjectBindingPattern(n)) {
      for (const el of n.elements) {
        const key = el.propertyName ?? el.name
        const keyText = ts.isIdentifier(key) || ts.isStringLiteralLike(key) ? key.text : null
        if (keyText !== null && VIEW_READINGS.has(keyText))
          add(el, 'viewBypass', `destructured '${keyText}' reading`)
      }
    }
    if (ts.isBinaryExpression(n) && EQUALITY_OPERATORS.has(n.operatorToken.kind)) {
      const read = identityStringRead(n.left, sf) ?? identityStringRead(n.right, sf)
      if (read !== null) add(n, 'crossArmIdentity', `string (in)equality on '${read}'`)
    }
    if (ts.isBinaryExpression(n) && FOLD_OPERATORS.has(n.operatorToken.kind)) {
      const right = unwrap(n.right)
      if (
        responseTextCall(n.left) !== null &&
        (ts.isStringLiteralLike(right) || ts.isTemplateExpression(right))
      ) {
        const op = ts.tokenToString(n.operatorToken.kind) ?? '??'
        add(n, 'silentBodyFold', `'responseText(...) ${op} <string>' fold`)
      }
    }
    const sealName = sealDeclName(n)
    if (sealName !== null && isSealName(sealName))
      add(n, 'localSealWrapper', `local seal wrapper '${sealName}'`)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  for (const s of [...findRawOrderSites(file, text), ...findIndexOrderSites(file, text)]) {
    sites.push({ file, line: s.line, rule: 'rawOrdering', detail: s.detail })
  }
  return sites.sort((a, b) => a.line - b.line || a.rule.localeCompare(b.rule))
}

/** Every scanned kernel oracle / invariant file (repo-relative, sorted). */
export function listScannedFiles(root: string): string[] {
  const files: string[] = []
  for (const dir of SCAN_DIRS) {
    const abs = join(root, dir)
    if (!existsSync(abs)) throw new InputError(`${dir}: missing scan directory`)
    for (const ent of readdirSync(abs, { withFileTypes: true })) {
      if (ent.isFile() && ent.name.endsWith('.ts') && !ent.name.endsWith('.d.ts'))
        files.push(`${dir}/${ent.name}`)
    }
  }
  return files.sort()
}

/** Parse a pending list; throws {@link InputError} on any malformed shape (fail closed). */
export function parsePendingList(text: string, label: string): string[] {
  let raw: unknown
  try {
    raw = JSON.parse(text)
  } catch (err) {
    throw new InputError(`${label}: invalid JSON (${(err as Error).message})`)
  }
  const pending = (raw as { pending?: unknown } | null)?.pending
  if (!Array.isArray(pending) || pending.some(p => typeof p !== 'string')) {
    throw new InputError(`${label}: "pending" must be an array of repo-relative paths`)
  }
  const list = pending as string[]
  for (let i = 1; i < list.length; i++) {
    if (list[i - 1]! >= list[i]!)
      throw new InputError(`${label}: "pending" must be sorted and unique (${list[i]})`)
  }
  return list
}

type GitResult = { ok: true; out: string } | { ok: false; error: string }

function git(root: string, args: readonly string[]): GitResult {
  try {
    const out = execFileSync('git', ['-C', root, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: GIT_TIMEOUT_MS,
    })
    return { ok: true, out }
  } catch (err) {
    const e = err as { stderr?: unknown; message?: string }
    const stderr = typeof e.stderr === 'string' ? e.stderr.trim() : ''
    return { ok: false, error: stderr || (e.message ?? String(err)) }
  }
}

/**
 * The base ref's pending list: `null` only when the base tree positively lacks the list (bootstrap). An
 * unresolvable base or any git fault (timeout, spawn failure, missing object) throws: exit 2, never a PASS.
 * `ls-tree` answers absence with exit 0 + empty output, so a non-zero git is always a fault (unlike
 * `cat-file -e`, which exits 128 for both a missing path and a broken repository).
 */
function readBasePending(root: string, base: string): { sha: string; pending: string[] | null } {
  const rev = git(root, ['rev-parse', '--verify', '--quiet', `${base}^{commit}`])
  if (!rev.ok || rev.out.trim() === '') throw new InputError(`--base: cannot resolve ${base}`)
  const sha = rev.out.trim()
  const tree = git(root, ['ls-tree', '--name-only', sha, '--', PENDING_FILE])
  if (!tree.ok)
    throw new InputError(`--base: git fault listing ${PENDING_FILE} at ${base}: ${tree.error}`)
  if (tree.out.trim() === '') return { sha, pending: null }
  const show = git(root, ['show', `${sha}:${PENDING_FILE}`])
  if (!show.ok)
    throw new InputError(`--base: cannot read ${PENDING_FILE} at ${base}: ${show.error}`)
  return { sha, pending: parsePendingList(show.out, `${base}:${PENDING_FILE}`) }
}

export interface CheckOptions {
  /** Base ref for the shrink-only membership check (`null`: membership judged on HEAD only). */
  readonly base: string | null
}

/** Scan `root` and judge it against its shrink-only pending membership list. */
export function checkObligationIr(root: string, opts: CheckOptions): ObligationIrReport {
  const tokens = readProofTokens(root)
  const listPath = join(root, PENDING_FILE)
  if (!existsSync(listPath)) throw new InputError(`${PENDING_FILE}: missing`)
  const pending = parsePendingList(readFileSync(listPath, 'utf8'), PENDING_FILE)
  const pendingSet = new Set(pending)
  const files = listScannedFiles(root)
  const sites: ObligationSite[] = []
  const pendingHits = new Map<string, number>()
  for (const file of files) {
    const found = findObligationSites(file, readFileSync(join(root, file), 'utf8'), tokens)
    if (pendingSet.has(file)) pendingHits.set(file, found.length)
    else sites.push(...found)
  }
  const violations: string[] = []
  const stale: string[] = []
  for (const file of pending) {
    const hits = pendingHits.get(file)
    if (hits === undefined) {
      stale.push(file)
      violations.push(`${file}: pending entry names no scanned kernel oracle / invariant file`)
    } else if (hits === 0) {
      stale.push(file)
      violations.push(
        `${file}: migrated (0 sites) but still pending; remove it from ${PENDING_FILE}`,
      )
    }
  }
  let base: string | null = null
  if (opts.base !== null) {
    const prior = readBasePending(root, opts.base)
    if (prior.pending !== null) {
      base = prior.sha
      const before = new Set(prior.pending)
      const pooling = loadLiveShimPooling(root)
      for (const file of pending) {
        if (before.has(file) || liveShimGroupFiles(file, pooling).some(f => before.has(f))) continue
        violations.push(
          `${file}: added to ${PENDING_FILE} (shrink-only vs ${opts.base}); migrate it to the obligation IR`,
        )
      }
    }
  }
  return {
    ok: sites.length === 0 && violations.length === 0,
    scannedFiles: files.length,
    guardedFiles: files.length - pendingHits.size,
    pending,
    sites,
    violations,
    stale,
    base,
  }
}

/**
 * Shrink-only rewrite of {@link PENDING_FILE}: drops exactly `stale` (every other key and entry kept, order
 * preserved). The list was already validated by {@link checkObligationIr}; it never gains an entry.
 */
function prunePendingList(root: string, stale: readonly string[]): void {
  const path = join(root, PENDING_FILE)
  const doc = JSON.parse(readFileSync(path, 'utf8')) as { pending: string[] }
  const drop = new Set(stale)
  doc.pending = doc.pending.filter(p => !drop.has(p))
  writeFileSync(path, `${JSON.stringify(doc, null, 2)}\n`)
}

function formatFailure(report: ObligationIrReport): string {
  const lines = ['check-kernel-obligation-ir FAIL']
  for (const rule of OBLIGATION_RULES) {
    const hits = report.sites.filter(s => s.rule === rule)
    if (hits.length === 0) continue
    lines.push(`  ${rule}: ${hits.length} site(s) in guarded files; ${REMEDY[rule]}:`)
    for (const s of hits) lines.push(`    ${s.file}:${s.line} ${s.detail}`)
  }
  for (const v of report.violations) lines.push(`  membership: ${v}`)
  return `${lines.join('\n')}\n`
}

export function main(argv: readonly string[] = process.argv.slice(2)): number {
  let root = REPO_ROOT
  let json = false
  let base: string | null = null
  let writePending = false
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--json') json = true
    else if (a === '--write-pending') writePending = true
    else if (a === '--root' && argv[i + 1] !== undefined) root = resolve(argv[++i]!)
    else if (a === '--base' && argv[i + 1] !== undefined) base = argv[++i]!
    else {
      process.stderr.write(`check-kernel-obligation-ir: unknown argument ${a}\n`)
      return 2
    }
  }
  const t0 = performance.now()
  let report: ObligationIrReport
  try {
    report = checkObligationIr(root, { base })
    if (writePending && report.stale.length > 0) {
      prunePendingList(root, report.stale)
      process.stderr.write(
        `check-kernel-obligation-ir: pruned ${report.stale.length} stale entr${report.stale.length === 1 ? 'y' : 'ies'} ` +
          `from ${PENDING_FILE}: ${report.stale.join(', ')}\n`,
      )
      report = checkObligationIr(root, { base })
    }
  } catch (err) {
    if (!(err instanceof InputError)) throw err
    process.stderr.write(`check-kernel-obligation-ir: ${err.message}\n`)
    return 2
  }
  const ms = Math.round(performance.now() - t0)
  if (json) process.stdout.write(`${JSON.stringify({ ...report, durationMs: ms })}\n`)
  else if (report.ok) {
    process.stdout.write(
      `check-kernel-obligation-ir PASS (${ms}ms): ${report.guardedFiles}/${report.scannedFiles} kernel oracle / ` +
        `invariant files guarded, ${report.pending.length} pending migration (base ${report.base ?? 'none'})\n`,
    )
  } else process.stderr.write(formatFailure(report))
  return report.ok ? 0 : 1
}

function isMainModule(argv1: string | undefined): boolean {
  if (argv1 === undefined) return false
  try {
    return import.meta.url === pathToFileURL(realpathSync(resolve(argv1))).href
  } catch {
    return false
  }
}

if (isMainModule(process.argv[1])) process.exit(main())
