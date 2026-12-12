#!/usr/bin/env node
/**
 * C60 kernel EvidenceView TypeChecker firewall (Wave 1, slice S1b).
 *
 * One `ts.createProgram` over every confirmation-kernel manifest file (`scripts/kernel-manifest.json`); all
 * decisions use the TypeChecker (resolved symbols, declarations, types and module resolution), never source-text
 * regexes. A manifest file is MIGRATED unless `scripts/evidence-view-pending.json` lists it; every migrated file
 * must have zero findings for:
 *   1. `raw-exchange-field`    — a read of a raw exchange custody field (`seq`, `requestJson`, `requestBody`,
 *                                `responseBody`, `query`) through property access, a string-literal element access
 *                                or object destructuring: the receiver type declares it as a data property. Methods
 *                                of the same name (`view.query(x)`) and index signatures of decoded payloads are not
 *                                custody fields; `query` (also a GraphQL codec field) counts only on a receiver that
 *                                carries another raw custody field;
 *   2. `seq-helper-comparison` — an ordering comparison (`<`, `<=`, `>`, `>=`, `-`) whose operand is a call to a
 *                                helper whose body reads `seq` (transitively), or a local bound to one
 *                                (`fl(a) < fl(b)`);
 *   3. `brand-spread-clone`    — a spread (`{ ...att }`) or `Object.assign` source whose type carries a brand
 *                                owned by the seal in `scripts/brand-registry.json` (`Attested<T>`,
 *                                `AttestedExchangeRef`, `BoundEvidenceBrand<D>`, ...), matched by tag declaration;
 *   4. `veto-negation`         — `!vetoFromClaim(...)` (resolved through import aliases): an absent veto never
 *                                credits;
 *   5. `host-window-import`    — any import / re-export / `import()` / `import('…')` type of
 *                                `src/server/kernel/support/host-window.ts` outside the seal;
 *   6. `kernel-oracle-import`  — any such import from an EvidenceView file (`kernel/evidence-view/**` or
 *                                `host-window.ts`) of a `kernel/oracles/**` module. The view sits in the `kernel`
 *                                layer (it may import pure kernel support / invariants), so this rule — not
 *                                `scripts/layer-map.json` — keeps it below the oracles. Every file under
 *                                `evidence-view/` is scanned, listed in the manifest or not, and pending never
 *                                exempts it: only an exact `"<view> -> <oracle>"` edge in the shrink-only
 *                                `oracleImports` list does (a listed edge that no longer exists fails until pruned).
 * Custody owners: the seal (the registry `ownerFile` of every EvidenceView brand) is the one module that reads raw
 * sealed exchanges (rules 1 and 2 skip it); `host-window.ts` is the one `seq` comparator (it may read `seq`).
 *
 * The pending list is a shrink-only ratchet that starts green and reaches `[]` at S11. It fails closed on entries
 * that are not manifest files, unsorted or duplicate entries, and entries that are already clean (prune them with
 * `--write-pending`, which only ever removes entries). A file leaves the list when its slice migrates it.
 *
 * Usage: node scripts/check-kernel-evidence-firewall.ts [--json] [--root <dir>] [--write-pending]
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'

export const MANIFEST_FILE = 'scripts/kernel-manifest.json'
export const PENDING_FILE = 'scripts/evidence-view-pending.json'
export const BRAND_REGISTRY_FILE = 'scripts/brand-registry.json'
export const HOST_WINDOW_FILE = 'src/server/kernel/support/host-window.ts'
export const EVIDENCE_VIEW_DIR = 'src/server/kernel/evidence-view/'
export const KERNEL_ORACLES_DIR = 'src/server/kernel/oracles/'
const EDGE_SEPARATOR = ' -> '
const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SEAL_BRAND = 'EvidenceViewSeal'
const VETO_FROM_CLAIM = 'vetoFromClaim'
const SEQ_FIELD = 'seq'
const QUERY_FIELD = 'query'
const RAW_EXCHANGE_FIELDS: ReadonlySet<string> = new Set([
  SEQ_FIELD,
  'requestJson',
  'requestBody',
  'responseBody',
  QUERY_FIELD,
])
const ORDERING_OPERATORS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.LessThanToken,
  ts.SyntaxKind.LessThanEqualsToken,
  ts.SyntaxKind.GreaterThanToken,
  ts.SyntaxKind.GreaterThanEqualsToken,
  ts.SyntaxKind.MinusToken,
])
const DATA_FIELD_KINDS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.PropertySignature,
  ts.SyntaxKind.PropertyDeclaration,
  ts.SyntaxKind.PropertyAssignment,
  ts.SyntaxKind.ShorthandPropertyAssignment,
  ts.SyntaxKind.Parameter,
  ts.SyntaxKind.GetAccessor,
  ts.SyntaxKind.BindingElement,
])
const COMPILER_OPTIONS: ts.CompilerOptions = {
  target: ts.ScriptTarget.ES2024,
  module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler,
  allowImportingTsExtensions: true,
  lib: ['lib.es2024.d.ts', 'lib.esnext.disposable.d.ts'],
  types: [],
  strict: true,
  noEmit: true,
  skipLibCheck: true,
}

export type FirewallRule =
  | 'raw-exchange-field'
  | 'seq-helper-comparison'
  | 'brand-spread-clone'
  | 'veto-negation'
  | 'host-window-import'
  | 'kernel-oracle-import'

export interface FirewallFinding {
  readonly rule: FirewallRule
  readonly file: string
  readonly line: number
  readonly detail: string
}

export interface FirewallReport {
  readonly ok: boolean
  readonly manifestFiles: number
  readonly migratedFiles: number
  readonly pendingFiles: number
  /** Findings in migrated files (each fails the check). */
  readonly violations: FirewallFinding[]
  /** Ratchet / configuration errors (each fails the check). */
  readonly errors: string[]
  /** Per pending file, its remaining finding count (migration debt, informational). */
  readonly pendingDebt: Record<string, number>
  /** Pending entries that are already clean (fail until pruned). */
  readonly prunablePending: string[]
  /** `"<view> -> <oracle>"` edges still exempted by `oracleImports` (debt, informational). */
  readonly exemptOracleImports: string[]
  /** `oracleImports` entries whose edge no longer exists (fail until pruned). */
  readonly staleOracleImports: string[]
  readonly wrotePending?: string
  readonly durationMs: number
}

export interface FirewallOptions {
  readonly rootDir?: string
  readonly writePending?: boolean
}

interface PendingFile {
  readonly version: 1
  readonly description: string
  readonly pending: readonly string[]
  /** Exempted EvidenceView -> oracle import edges, `"<view file> -> <oracle file>"` (shrink-only). */
  readonly oracleImports: readonly string[]
}

interface FirewallContext {
  readonly rootDir: string
  readonly checker: ts.TypeChecker
  readonly sealFile: string
  /** Tag property declarations of every brand the seal owns. */
  readonly brandTags: ReadonlySet<ts.Declaration>
  readonly vetoFromClaim: ts.Declaration
  /** Callee declaration -> whether its body reads `seq` (memo + cycle guard). */
  readonly seqReaders: Map<ts.Node, boolean>
}

const readJson = (path: string): unknown => JSON.parse(readFileSync(path, 'utf8'))
const toPosix = (p: string): string => p.split('\\').join('/')

function loadPending(rootDir: string): PendingFile {
  const path = join(rootDir, PENDING_FILE)
  if (!existsSync(path))
    throw new Error(`${PENDING_FILE}: missing (the pending ratchet fails closed)`)
  const raw = readJson(path) as Partial<PendingFile>
  const isStringList = (xs: unknown): xs is string[] =>
    Array.isArray(xs) && xs.every(x => typeof x === 'string')
  if (raw.version !== 1 || !isStringList(raw.pending) || !isStringList(raw.oracleImports)) {
    throw new Error(
      `${PENDING_FILE}: expected { version: 1, description, pending: string[], oracleImports: string[] }`,
    )
  }
  return {
    version: 1,
    description: raw.description ?? '',
    pending: raw.pending,
    oracleImports: raw.oracleImports,
  }
}

const isViewFile = (rel: string): boolean =>
  rel.startsWith(EVIDENCE_VIEW_DIR) || rel === HOST_WINDOW_FILE

/** Every `.ts` file on disk under `evidence-view/` (rule 6 scans them whether or not the manifest lists them). */
function viewFilesOnDisk(rootDir: string): string[] {
  const dir = join(rootDir, EVIDENCE_VIEW_DIR)
  if (!existsSync(dir)) return []
  return readdirSync(dir, { recursive: true, encoding: 'utf8' })
    .map(f => `${EVIDENCE_VIEW_DIR}${toPosix(f)}`)
    .filter(f => f.endsWith('.ts'))
    .sort()
}

/** Shape errors of the `oracleImports` exemptions: malformed, non-view / non-oracle, unsorted or duplicate. */
function oracleImportListErrors(edges: readonly string[]): string[] {
  const errors: string[] = []
  for (let i = 0; i < edges.length; i += 1) {
    const [from, to, ...rest] = edges[i]!.split(EDGE_SEPARATOR)
    if (
      rest.length > 0 ||
      !from ||
      !to ||
      !isViewFile(from) ||
      !to.startsWith(KERNEL_ORACLES_DIR)
    ) {
      errors.push(
        `${PENDING_FILE}: oracleImports '${edges[i]}' must be '<evidence-view file>${EDGE_SEPARATOR}<kernel oracle file>'`,
      )
    }
    if (i > 0 && edges[i - 1]! >= edges[i]!)
      errors.push(`${PENDING_FILE}: oracleImports must be sorted and unique ('${edges[i]}')`)
  }
  return errors
}

/** Shape errors of the pending list: non-manifest, unsorted or duplicate entries. */
function pendingListErrors(pending: readonly string[], manifest: ReadonlySet<string>): string[] {
  const errors: string[] = []
  for (let i = 0; i < pending.length; i += 1) {
    if (!manifest.has(pending[i]!))
      errors.push(`${PENDING_FILE}: '${pending[i]}' is not a kernel manifest file (drop it)`)
    if (i > 0 && pending[i - 1]! >= pending[i]!)
      errors.push(`${PENDING_FILE}: entries must be sorted and unique ('${pending[i]}')`)
  }
  return errors
}

interface BrandRegistry {
  readonly brandsFile: string
  readonly brands: Readonly<Record<string, { readonly ownerFile: string }>>
}

/** Seal path + the brand names it owns, from the brand registry (fails closed). */
function sealBrands(rootDir: string): {
  sealFile: string
  brandsFile: string
  brands: Set<string>
} {
  const registry = readJson(join(rootDir, BRAND_REGISTRY_FILE)) as BrandRegistry
  const sealFile = registry.brands?.[SEAL_BRAND]?.ownerFile
  if (typeof sealFile !== 'string' || typeof registry.brandsFile !== 'string') {
    throw new Error(`${BRAND_REGISTRY_FILE}: no ${SEAL_BRAND} ownerFile / brandsFile`)
  }
  const brands = new Set(
    Object.entries(registry.brands)
      .filter(([, def]) => def.ownerFile === sealFile)
      .map(([name]) => name),
  )
  return { sealFile, brandsFile: registry.brandsFile, brands }
}

function brandTagDeclarations(
  source: ts.SourceFile,
  brands: ReadonlySet<string>,
): Set<ts.Declaration> {
  const tags = new Set<ts.Declaration>()
  const found = new Set<string>()
  for (const stmt of source.statements) {
    if (!ts.isTypeAliasDeclaration(stmt) || !brands.has(stmt.name.text)) continue
    if (!ts.isTypeLiteralNode(stmt.type)) continue
    for (const member of stmt.type.members) {
      if (ts.isPropertySignature(member) && ts.isComputedPropertyName(member.name)) {
        tags.add(member)
        found.add(stmt.name.text)
      }
    }
  }
  const missing = [...brands].filter(b => !found.has(b))
  if (missing.length > 0)
    throw new Error(`${source.fileName}: no unique-symbol tag for brand(s) ${missing.join(', ')}`)
  return tags
}

function findFunction(source: ts.SourceFile, name: string): ts.FunctionDeclaration {
  const fn = source.statements.find(
    (s): s is ts.FunctionDeclaration => ts.isFunctionDeclaration(s) && s.name?.text === name,
  )
  if (!fn) throw new Error(`${source.fileName}: missing exported ${name}()`)
  return fn
}

const unwrap = (node: ts.Expression): ts.Expression => {
  let cur = node
  while (
    ts.isParenthesizedExpression(cur) ||
    ts.isNonNullExpression(cur) ||
    ts.isAsExpression(cur) ||
    ts.isSatisfiesExpression(cur) ||
    ts.isTypeAssertionExpression(cur)
  )
    cur = cur.expression
  return cur
}

function resolvedSymbol(checker: ts.TypeChecker, node: ts.Node): ts.Symbol | undefined {
  const sym = checker.getSymbolAtLocation(node)
  return sym && sym.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(sym) : sym
}

/** Non-nullish constituents of a receiver type. */
function receiverParts(checker: ts.TypeChecker, type: ts.Type): readonly ts.Type[] {
  const parts = type.isUnion() ? type.types : [type]
  return parts
    .filter(t => !(t.flags & (ts.TypeFlags.Null | ts.TypeFlags.Undefined | ts.TypeFlags.Void)))
    .map(t => checker.getApparentType(t))
}

/**
 * `name` is a raw exchange custody field of the receiver: a declared data property (never a method, never an index
 * signature of a decoded payload). `query` is also a codec field name (a GraphQL document), so it counts only on an
 * exchange-shaped receiver that carries another raw custody field.
 */
function isRawExchangeField(checker: ts.TypeChecker, receiver: ts.Type, name: string): boolean {
  const parts = receiverParts(checker, receiver)
  const props = parts.flatMap(t => {
    const prop = checker.getPropertyOfType(t, name)
    return prop ? [prop] : []
  })
  if (!props.some(p => (p.declarations ?? []).some(d => DATA_FIELD_KINDS.has(d.kind)))) return false
  if (name !== QUERY_FIELD) return true
  return parts.some(t =>
    checker
      .getPropertiesOfType(t)
      .some(p => p.name !== QUERY_FIELD && RAW_EXCHANGE_FIELDS.has(p.name)),
  )
}

/** The raw exchange field a node reads (property access, literal element access, destructuring), or `null`. */
function rawFieldRead(checker: ts.TypeChecker, node: ts.Node): string | null {
  let name: string | null = null
  let receiver: ts.Node | null = null
  if (ts.isPropertyAccessExpression(node)) {
    name = node.name.text
    receiver = node.expression
  } else if (
    ts.isElementAccessExpression(node) &&
    ts.isStringLiteralLike(node.argumentExpression)
  ) {
    name = node.argumentExpression.text
    receiver = node.expression
  } else if (
    ts.isBindingElement(node) &&
    ts.isObjectBindingPattern(node.parent) &&
    !node.dotDotDotToken
  ) {
    const key = node.propertyName ?? node.name
    if (ts.isIdentifier(key) || ts.isStringLiteralLike(key)) name = key.text
    receiver = node.parent
  }
  if (name === null || receiver === null || !RAW_EXCHANGE_FIELDS.has(name)) return null
  return isRawExchangeField(checker, checker.getTypeAtLocation(receiver), name) ? name : null
}

function readsSeq(checker: ts.TypeChecker, root: ts.Node): boolean {
  let hit = false
  const visit = (node: ts.Node): void => {
    if (hit) return
    if (rawFieldRead(checker, node) === SEQ_FIELD) hit = true
    else ts.forEachChild(node, visit)
  }
  visit(root)
  return hit
}

/** Body (or initializer) of a function-like declaration, or `null`. */
function functionBody(decl: ts.Declaration): ts.Node | null {
  if (ts.isFunctionDeclaration(decl) || ts.isMethodDeclaration(decl) || ts.isGetAccessor(decl))
    return decl.body ?? null
  if (ts.isVariableDeclaration(decl) && decl.initializer) {
    const init = unwrap(decl.initializer)
    if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) return init.body
  }
  if (ts.isPropertyAssignment(decl)) {
    const init = unwrap(decl.initializer)
    if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) return init.body
  }
  return null
}

/** The callee reads `seq` in its own body or (transitively) through the helpers it calls. */
function calleeReadsSeq(ctx: FirewallContext, call: ts.CallExpression): boolean {
  const callee = unwrap(call.expression)
  const target = ts.isPropertyAccessExpression(callee) ? callee.name : callee
  for (const decl of resolvedSymbol(ctx.checker, target)?.declarations ?? []) {
    const memo = ctx.seqReaders.get(decl)
    if (memo !== undefined) {
      if (memo) return true
      continue
    }
    ctx.seqReaders.set(decl, false) // cycle guard: an in-progress helper is not (yet) a reader
    const body = functionBody(decl)
    let reads = false
    if (body) {
      reads = readsSeq(ctx.checker, body)
      const visit = (node: ts.Node): void => {
        if (reads) return
        if (ts.isCallExpression(node) && calleeReadsSeq(ctx, node)) reads = true
        else ts.forEachChild(node, visit)
      }
      if (!reads) visit(body)
    }
    ctx.seqReaders.set(decl, reads)
    if (reads) return true
  }
  return false
}

/** Operand of an ordering comparison derived from a `seq`-reading helper (direct call or a local bound to one). */
function seqHelperOperand(ctx: FirewallContext, operand: ts.Expression): string | null {
  const expr = unwrap(operand)
  if (ts.isCallExpression(expr)) return calleeReadsSeq(ctx, expr) ? expr.expression.getText() : null
  if (!ts.isIdentifier(expr)) return null
  for (const decl of resolvedSymbol(ctx.checker, expr)?.declarations ?? []) {
    if (!ts.isVariableDeclaration(decl) || !decl.initializer) continue
    const init = unwrap(decl.initializer)
    if (rawFieldRead(ctx.checker, init) === SEQ_FIELD) return expr.text
    if (ts.isCallExpression(init) && calleeReadsSeq(ctx, init)) return expr.text
  }
  return null
}

function carriesSealBrand(ctx: FirewallContext, expr: ts.Expression): boolean {
  const type = ctx.checker.getTypeAtLocation(expr)
  const parts = type.isUnion() ? type.types : [type]
  return parts.some(part =>
    ctx.checker
      .getPropertiesOfType(part)
      .some(p => (p.declarations ?? []).some(d => ctx.brandTags.has(d))),
  )
}

function isObjectAssign(checker: ts.TypeChecker, call: ts.CallExpression): boolean {
  const callee = unwrap(call.expression)
  if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== 'assign') return false
  const owner = resolvedSymbol(checker, callee.expression)
  return (
    owner?.name === 'Object' &&
    (owner.declarations ?? []).some(d => d.getSourceFile().isDeclarationFile)
  )
}

function moduleSpecifiers(node: ts.Node): ts.Expression[] {
  if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier)
    return [node.moduleSpecifier]
  if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) {
    return [node.moduleReference.expression]
  }
  if (
    ts.isCallExpression(node) &&
    node.expression.kind === ts.SyntaxKind.ImportKeyword &&
    node.arguments[0]
  ) {
    return [node.arguments[0]]
  }
  if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument))
    return [node.argument.literal]
  return []
}

function resolvesTo(spec: ts.Expression, containing: string, rootDir: string): string | null {
  if (!ts.isStringLiteralLike(spec)) return null
  const res = ts.resolveModuleName(spec.text, containing, COMPILER_OPTIONS, ts.sys).resolvedModule
  return res ? toPosix(relative(rootDir, res.resolvedFileName)) : null
}

function scanFile(ctx: FirewallContext, sf: ts.SourceFile, rel: string): FirewallFinding[] {
  const out: FirewallFinding[] = []
  const isSeal = rel === ctx.sealFile
  const isHostWindow = rel === HOST_WINDOW_FILE
  const isView = isViewFile(rel)
  const push = (rule: FirewallRule, node: ts.Node, detail: string): void => {
    const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
    out.push({ rule, file: rel, line, detail })
  }
  const visit = (node: ts.Node): void => {
    const field = isSeal ? null : rawFieldRead(ctx.checker, node)
    if (field !== null && !(isHostWindow && field === SEQ_FIELD)) {
      push(
        'raw-exchange-field',
        node,
        `raw exchange field '${field}' read outside the EvidenceView seal`,
      )
    }
    if (
      !isSeal &&
      !isHostWindow &&
      ts.isBinaryExpression(node) &&
      ORDERING_OPERATORS.has(node.operatorToken.kind)
    ) {
      const helper = seqHelperOperand(ctx, node.left) ?? seqHelperOperand(ctx, node.right)
      if (helper !== null)
        push(
          'seq-helper-comparison',
          node,
          `seq ordered through helper '${helper}' (use view.order / placeIn)`,
        )
    }
    if (ts.isSpreadAssignment(node) && carriesSealBrand(ctx, node.expression)) {
      push('brand-spread-clone', node, 'spread clone of a sealed EvidenceView handle')
    }
    if (ts.isCallExpression(node) && isObjectAssign(ctx.checker, node)) {
      if (node.arguments.slice(1).some(arg => carriesSealBrand(ctx, arg))) {
        push('brand-spread-clone', node, 'Object.assign clone of a sealed EvidenceView handle')
      }
    }
    if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.ExclamationToken) {
      const operand = unwrap(node.operand)
      if (ts.isCallExpression(operand)) {
        const callee = unwrap(operand.expression)
        const target = ts.isPropertyAccessExpression(callee) ? callee.name : callee
        if ((resolvedSymbol(ctx.checker, target)?.declarations ?? []).includes(ctx.vetoFromClaim)) {
          push('veto-negation', node, `negated ${VETO_FROM_CLAIM}(): an absent veto never credits`)
        }
      }
    }
    for (const spec of moduleSpecifiers(node)) {
      const target = resolvesTo(spec, sf.fileName, ctx.rootDir)
      if (!isSeal && target === HOST_WINDOW_FILE) {
        push('host-window-import', node, `${HOST_WINDOW_FILE} is private to the EvidenceView seal`)
      }
      if (isView && target !== null && target.startsWith(KERNEL_ORACLES_DIR)) {
        push('kernel-oracle-import', node, `${rel}${EDGE_SEPARATOR}${target}`)
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

/** Run the firewall (programmatic entry point). */
export function checkKernelEvidenceFirewall(options: FirewallOptions = {}): FirewallReport {
  const t0 = Date.now()
  const rootDir = resolve(options.rootDir ?? REPO_ROOT)
  const manifestRaw = readJson(join(rootDir, MANIFEST_FILE)) as { files?: unknown }
  if (!Array.isArray(manifestRaw.files) || manifestRaw.files.some(f => typeof f !== 'string')) {
    throw new Error(`${MANIFEST_FILE}: expected { files: string[] }`)
  }
  const manifest = manifestRaw.files as string[]
  const manifestSet = new Set(manifest)
  const pendingFile = loadPending(rootDir)
  const pending = new Set(pendingFile.pending)
  const { sealFile, brandsFile, brands } = sealBrands(rootDir)
  const scanned = [...new Set([...manifest, ...viewFilesOnDisk(rootDir)])]
  const roots = [...new Set([...scanned, brandsFile, sealFile])].map(f => join(rootDir, f))
  for (const f of roots)
    if (!existsSync(f)) throw new Error(`missing firewall input ${toPosix(relative(rootDir, f))}`)
  const program = ts.createProgram(roots, COMPILER_OPTIONS)
  const source = (rel: string): ts.SourceFile => {
    const sf = program.getSourceFile(join(rootDir, rel))
    if (!sf) throw new Error(`firewall program has no source for ${rel}`)
    return sf
  }
  const ctx: FirewallContext = {
    rootDir,
    checker: program.getTypeChecker(),
    sealFile,
    brandTags: brandTagDeclarations(source(brandsFile), brands),
    vetoFromClaim: findFunction(source(sealFile), VETO_FROM_CLAIM),
    seqReaders: new Map(),
  }
  const violations: FirewallFinding[] = []
  const pendingDebt: Record<string, number> = {}
  const exemptEdges = new Set(pendingFile.oracleImports)
  const liveOracleImports = new Set<string>()
  for (const rel of scanned) {
    const all = scanFile(ctx, source(rel), rel)
    // Rule 6 is never pending: only an exact listed edge exempts a view -> oracle import.
    const oracleImports = all.filter(f => f.rule === 'kernel-oracle-import')
    for (const f of oracleImports) liveOracleImports.add(f.detail)
    violations.push(...oracleImports.filter(f => !exemptEdges.has(f.detail)))
    const findings = all.filter(f => f.rule !== 'kernel-oracle-import')
    if (pending.has(rel)) pendingDebt[rel] = findings.length
    else violations.push(...findings)
  }
  let prunablePending = pendingFile.pending.filter(p => pendingDebt[p] === 0)
  let staleOracleImports = pendingFile.oracleImports.filter(e => !liveOracleImports.has(e))
  let errors = [
    ...pendingListErrors(pendingFile.pending, manifestSet),
    ...oracleImportListErrors(pendingFile.oracleImports),
  ]
  let wrotePending: string | undefined
  const prunable = prunablePending.length + staleOracleImports.length
  if (options.writePending && (prunable > 0 || errors.length > 0)) {
    // Shrink-only rewrite: keeps exactly the manifest files that still carry findings and the listed
    // oracle edges that still exist (sorted, unique); it never adds an entry.
    const next = {
      version: 1,
      description: pendingFile.description,
      pending: [...pending].filter(p => (pendingDebt[p] ?? 0) > 0).sort(),
      oracleImports: [...exemptEdges].filter(e => liveOracleImports.has(e)).sort(),
    }
    writeFileSync(join(rootDir, PENDING_FILE), `${JSON.stringify(next, null, 2)}\n`)
    wrotePending = PENDING_FILE
    for (const p of prunablePending) delete pendingDebt[p]
    prunablePending = []
    staleOracleImports = []
    errors = []
  }
  for (const p of prunablePending) {
    errors.push(`${PENDING_FILE}: '${p}' is already clean; prune it (--write-pending)`)
  }
  for (const e of staleOracleImports) {
    errors.push(
      `${PENDING_FILE}: oracleImports '${e}' no longer exists; prune it (--write-pending)`,
    )
  }
  return {
    ok: violations.length === 0 && errors.length === 0,
    manifestFiles: manifest.length,
    migratedFiles: manifest.length - Object.keys(pendingDebt).length,
    pendingFiles: Object.keys(pendingDebt).length,
    violations,
    errors,
    pendingDebt,
    prunablePending,
    exemptOracleImports: pendingFile.oracleImports.filter(e => liveOracleImports.has(e)),
    staleOracleImports,
    wrotePending,
    durationMs: Date.now() - t0,
  }
}

function printReport(r: FirewallReport): void {
  const debt = Object.values(r.pendingDebt).reduce((a, b) => a + b, 0)
  console.log(
    `check-kernel-evidence-firewall ${r.ok ? 'PASS' : 'FAIL'} (${r.durationMs}ms): ${r.migratedFiles}/${r.manifestFiles} ` +
      `manifest files migrated; ${r.pendingFiles} pending (${debt} findings of migration debt); ` +
      `${r.exemptOracleImports.length} exempted evidence-view -> oracle import(s)`,
  )
  for (const e of r.exemptOracleImports) console.log(`debt [kernel-oracle-import] ${e}`)
  const hint = (v: FirewallFinding): string =>
    v.rule === 'kernel-oracle-import'
      ? ' (EvidenceView never imports kernel oracles: move the helper to kernel/support)'
      : ''
  for (const v of r.violations)
    console.error(`FAIL [${v.rule}] ${v.file}:${v.line}: ${v.detail}${hint(v)}`)
  for (const e of r.errors) console.error(`FAIL [pending] ${e}`)
  if (r.wrotePending) console.log(`wrote ${r.wrotePending}`)
}

export function main(argv: readonly string[] = process.argv.slice(2)): void {
  let json = false
  const opts: { rootDir?: string; writePending?: boolean } = {}
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]!
    if (a === '--json') json = true
    else if (a === '--write-pending') opts.writePending = true
    else if (a === '--root' && argv[i + 1] && !argv[i + 1]!.startsWith('--'))
      opts.rootDir = argv[++i]
    else if (a === '-h' || a === '--help') {
      console.log(
        'Usage: node scripts/check-kernel-evidence-firewall.ts [--json] [--root <dir>] [--write-pending]',
      )
      return
    } else {
      console.error(`check-kernel-evidence-firewall: unknown or incomplete option ${a}`)
      process.exit(2)
    }
  }
  try {
    const report = checkKernelEvidenceFirewall(opts)
    if (json) console.log(JSON.stringify(report, null, 2))
    else printReport(report)
    process.exit(report.ok ? 0 : 1)
  } catch (err) {
    console.error(`FAIL [config] check-kernel-evidence-firewall: ${(err as Error).message}`)
    process.exit(2)
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main()
