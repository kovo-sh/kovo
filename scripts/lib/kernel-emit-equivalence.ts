/**
 * Fail-closed emit-equivalence predicates for confirmation-kernel files (R3-05 `R305-SPEEDUP -> a`).
 *
 * Two review-exempt classes, both proven from the TypeScript compiler's own JavaScript emit
 * (`ts.transpileModule`, base ref's `tsconfig.json` options + `isolatedModules` + `removeComments`):
 *   1. TYPE-ONLY: the emitted JS of base and head is token-identical (re-parsed printer output, leaf tokens with
 *      their syntax kinds; comments and inter-token whitespace are not tokens). Node kinds are never enumerated:
 *      anything with runtime emit (`enum`, decorators, parameter properties, value imports under
 *      `verbatimModuleSyntax`, emitted literals, `declare` field changes, ...) changes the token stream.
 *   2. DEAD-EXPORT DELETION: head drops top-level exported declarations base had, the emitted JS of
 *      `base minus those declarations` is token-identical to head's, AND `kernel-dead-export-refs.ts` proves
 *      zero language-service references plus no namespace / `export *` / computed-specifier access path.
 *
 * Every doubt keeps the file BEHAVIORAL (normal review): no base ref, a non-`M` status, a non-TS file, a
 * `tsconfig.json` / kernel-manifest edit in range, any diagnostic on either side, an unsupported export shape,
 * a removed declaration that is not provably load-time pure (initializer calls, classes, ...), or an incomplete
 * reference resolution.
 */
import { spawnSync } from 'node:child_process'
import { posix } from 'node:path'
import ts from 'typescript'
import { verifyDeadExportsUnreferenced } from './kernel-dead-export-refs.ts'
import type { RemovedExport } from './kernel-dead-export-refs.ts'

/** Any in-range edit to these fails the whole range closed (manifest scope / emit options). */
const RANGE_GUARD_FILES = new Set(['scripts/kernel-manifest.json', 'tsconfig.json'])
const TS_FILE_RE = /\.(?:ts|tsx|mts|cts)$/i
/** Repository trees the dead-export reference proof must cover. */
const REFERENCE_SCOPE = ['src', 'worker', 'scripts', 'tests'] as const
const CODE_FILE_RE = /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i

export type Outcome<T> = { ok: true; value: T } | { ok: false; reason: string }

export interface KernelEmitEquivalenceOptions {
  rootDir: string
  /** Base commit-ish; `null` keeps every file behavioral. */
  baseRef: string | null
  headRef: string
  kernelFiles: readonly string[]
}

export interface KernelEmitEquivalenceResult {
  typeOnlyEquivalent: string[]
  deadExportDeletion: Array<{ file: string; exports: string[] }>
  behavioral: string[]
  /** Why each behavioral file did not qualify (one entry per behavioral file). */
  failures: Array<{ file: string; reason: string }>
}

function git(rootDir: string, args: string[], input?: string): Outcome<Buffer> {
  const r = spawnSync('git', args, { cwd: rootDir, input, maxBuffer: Infinity })
  if (r.status === 0) return { ok: true, value: r.stdout }
  const err = (r.stderr?.toString() || String(r.error ?? '')).trim().split('\n')[0]
  return { ok: false, reason: `git ${args[0]} failed: ${err}` }
}

const gitText = (rootDir: string, args: string[]): Outcome<string> => {
  const r = git(rootDir, args)
  return r.ok ? { ok: true, value: r.value.toString('utf8') } : r
}

/** Emit options = the tsconfig `compilerOptions` text (base ref) + per-file transpile invariants. */
export function emitCompilerOptions(tsconfigText: string): Outcome<ts.CompilerOptions> {
  const parsed = ts.parseConfigFileTextToJson('tsconfig.json', tsconfigText)
  if (parsed.error) return { ok: false, reason: 'tsconfig.json unparseable' }
  const conv = ts.convertCompilerOptionsFromJson(parsed.config?.compilerOptions ?? {}, '/')
  if (conv.errors.length) return { ok: false, reason: 'tsconfig.json compilerOptions invalid' }
  // allowImportingTsExtensions has no emit effect but is only legal with noEmit; the rest pin a plain JS emit.
  const options = { ...conv.options }
  delete options.allowImportingTsExtensions
  return {
    ok: true,
    value: {
      ...options,
      isolatedModules: true,
      removeComments: true,
      noEmit: false,
      declaration: false,
      emitDeclarationOnly: false,
      sourceMap: false,
      inlineSourceMap: false,
    },
  }
}

/** Leaf tokens (kind + text) of the transpiled JS; fails closed on ANY diagnostic on either parse. */
export function emittedTokens(
  file: string,
  source: string,
  options: ts.CompilerOptions,
): Outcome<string[]> {
  const out = ts.transpileModule(source, {
    compilerOptions: options,
    fileName: file,
    reportDiagnostics: true,
  })
  if (out.diagnostics?.length) {
    const d = out.diagnostics[0]!
    return {
      ok: false,
      reason: `TS${d.code}: ${ts.flattenDiagnosticMessageText(d.messageText, ' ')}`,
    }
  }
  const js = ts.createSourceFile(
    'emit.js',
    out.outputText,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.JS,
  )
  const reparse = (js as ts.SourceFile & { parseDiagnostics?: readonly ts.Diagnostic[] })
    .parseDiagnostics
  if (reparse?.length) return { ok: false, reason: 'emitted JS does not re-parse' }
  const tokens: string[] = []
  const visit = (node: ts.Node): void => {
    const kids = node.getChildren(js)
    if (kids.length === 0) tokens.push(`${node.kind}:${node.getText(js)}`)
    else kids.forEach(visit)
  }
  visit(js)
  return { ok: true, value: tokens }
}

function sameTokens(a: readonly string[], b: readonly string[]): string | null {
  const n = Math.min(a.length, b.length)
  for (let i = 0; i < n; i += 1) if (a[i] !== b[i]) return `emitted JS differs at token ${i}`
  return a.length === b.length ? null : `emitted JS token count ${a.length} -> ${b.length}`
}

/** Type-only proof: base and head emit token-identical JavaScript. */
export function verifyTypeOnlyEmitPair(
  file: string,
  base: string,
  head: string,
  options: ts.CompilerOptions,
): Outcome<null> {
  const b = emittedTokens(file, base, options)
  if (!b.ok) return { ok: false, reason: `base: ${b.reason}` }
  const h = emittedTokens(file, head, options)
  if (!h.ok) return { ok: false, reason: `head: ${h.reason}` }
  const diff = sameTokens(b.value, h.value)
  return diff ? { ok: false, reason: diff } : { ok: true, value: null }
}

const hasExport = (s: ts.Statement): boolean =>
  ts.canHaveModifiers(s) &&
  (ts.getModifiers(s) ?? []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)
const hasDefault = (s: ts.Statement): boolean =>
  ts.canHaveModifiers(s) &&
  (ts.getModifiers(s) ?? []).some(m => m.kind === ts.SyntaxKind.DefaultKeyword)

/** Names a top-level statement declares; `null` = a shape this proof does not support (fail closed). */
function declaredNames(s: ts.Statement): string[] | null {
  if (
    ts.isFunctionDeclaration(s) ||
    ts.isClassDeclaration(s) ||
    ts.isEnumDeclaration(s) ||
    ts.isInterfaceDeclaration(s) ||
    ts.isTypeAliasDeclaration(s)
  ) {
    return s.name ? [s.name.text] : null
  }
  if (ts.isVariableStatement(s)) {
    const names = s.declarationList.declarations.map(d =>
      ts.isIdentifier(d.name) ? d.name.text : null,
    )
    return names.every(n => n !== null) ? (names as string[]) : null
  }
  if (ts.isModuleDeclaration(s)) return null
  return []
}

function topLevelNames(sf: ts.SourceFile): Set<string> {
  const names = new Set<string>()
  for (const s of sf.statements) {
    for (const n of declaredNames(s) ?? []) names.add(n)
    if (ts.isImportDeclaration(s) && s.importClause) {
      const c = s.importClause
      if (c.name) names.add(c.name.text)
      const nb = c.namedBindings
      if (nb && ts.isNamespaceImport(nb)) names.add(nb.name.text)
      if (nb && ts.isNamedImports(nb)) for (const el of nb.elements) names.add(el.name.text)
    }
  }
  return names
}

/**
 * Load-time purity of an expression: evaluating it runs no user code and cannot throw. Fail closed —
 * identifiers (TDZ / ReferenceError / getters), calls, `new`, spreads, computed keys and template
 * substitutions are all impure. Function / arrow bodies only run when called.
 */
function isPureExpression(e: ts.Expression): boolean {
  if (
    ts.isStringLiteral(e) ||
    ts.isNumericLiteral(e) ||
    ts.isBigIntLiteral(e) ||
    ts.isNoSubstitutionTemplateLiteral(e) ||
    ts.isRegularExpressionLiteral(e) ||
    ts.isArrowFunction(e) ||
    ts.isFunctionExpression(e)
  ) {
    return true
  }
  const k = e.kind
  if (k === ts.SyntaxKind.TrueKeyword || k === ts.SyntaxKind.FalseKeyword) return true
  if (k === ts.SyntaxKind.NullKeyword) return true
  if (
    ts.isParenthesizedExpression(e) ||
    ts.isAsExpression(e) ||
    ts.isSatisfiesExpression(e) ||
    ts.isNonNullExpression(e) ||
    ts.isTypeAssertionExpression(e)
  ) {
    return isPureExpression(e.expression)
  }
  if (ts.isPrefixUnaryExpression(e)) {
    const numeric = ts.isNumericLiteral(e.operand) || ts.isBigIntLiteral(e.operand)
    return (
      numeric && (e.operator === ts.SyntaxKind.MinusToken || e.operator === ts.SyntaxKind.PlusToken)
    )
  }
  if (ts.isArrayLiteralExpression(e)) {
    return e.elements.every(
      el => !ts.isSpreadElement(el) && !ts.isOmittedExpression(el) && isPureExpression(el),
    )
  }
  if (ts.isObjectLiteralExpression(e)) {
    return e.properties.every(p => {
      if (!p.name || ts.isComputedPropertyName(p.name)) return false
      if (ts.isPropertyAssignment(p)) return isPureExpression(p.initializer)
      return (
        ts.isMethodDeclaration(p) ||
        ts.isGetAccessorDeclaration(p) ||
        ts.isSetAccessorDeclaration(p)
      )
    })
  }
  return false
}

/**
 * Removing a top-level statement is behavior-neutral only if it runs nothing at module load. `null` = pure;
 * otherwise the reason it is not provably side-effect free (classes always fail closed: decorators, static
 * blocks / initializers, computed keys and `extends` expressions all evaluate at load).
 */
function impureRemovalReason(s: ts.Statement): string | null {
  if (ts.isInterfaceDeclaration(s) || ts.isTypeAliasDeclaration(s) || ts.isFunctionDeclaration(s))
    return null
  if (ts.isVariableStatement(s)) {
    const pure = s.declarationList.declarations.every(
      d => !d.initializer || isPureExpression(d.initializer),
    )
    return pure ? null : 'removed variable initializer is not provably side-effect free'
  }
  if (ts.isEnumDeclaration(s)) {
    const pure = s.members.every(m => !m.initializer || isPureExpression(m.initializer))
    return pure ? null : 'removed enum member initializer is not provably side-effect free'
  }
  if (ts.isClassDeclaration(s)) return 'class removal is not provably side-effect free'
  return 'unsupported removed declaration shape'
}

const scriptKind = (file: string): ts.ScriptKind =>
  /\.tsx$/i.test(file) ? ts.ScriptKind.TSX : ts.ScriptKind.TS

/**
 * Dead-export candidate: exported top-level declarations base had and head no longer declares, such that
 * `base minus those statements` emits token-identical JS to head. Reference freedom is proven separately.
 */
export function deadExportDeletionCandidate(
  file: string,
  base: string,
  head: string,
  options: ts.CompilerOptions,
): Outcome<{ removed: RemovedExport[] }> {
  const parse = (text: string) =>
    ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, scriptKind(file))
  const baseSf = parse(base)
  const headNames = topLevelNames(parse(head))
  const gone = new Set<string>()
  for (const s of baseSf.statements) {
    if (!hasExport(s)) continue
    const names = declaredNames(s)
    if (names === null) return { ok: false, reason: 'unsupported exported declaration shape' }
    if (hasDefault(s) && names.some(n => !headNames.has(n))) {
      return { ok: false, reason: 'default export removal is not provable' }
    }
    for (const n of names) if (!headNames.has(n)) gone.add(n)
  }
  if (gone.size === 0) return { ok: false, reason: 'no exported declaration removed' }
  const removed = new Map<string, RemovedExport>()
  const cuts: Array<[number, number]> = []
  for (const s of baseSf.statements) {
    const names = declaredNames(s) ?? []
    const hit = names.filter(n => gone.has(n))
    if (hit.length === 0) continue
    if (hit.length !== names.length)
      return { ok: false, reason: 'partially removed variable statement' }
    const impure = impureRemovalReason(s)
    if (impure) return { ok: false, reason: impure }
    const span: [number, number] = [s.getStart(baseSf), s.end]
    cuts.push(span)
    for (const n of hit) {
      const entry = removed.get(n) ?? { name: n, namePositions: [], spans: [] }
      const nameNode = ts.isVariableStatement(s)
        ? s.declarationList.declarations.find(d => ts.isIdentifier(d.name) && d.name.text === n)!
            .name
        : (s as ts.DeclarationStatement).name!
      entry.namePositions.push(nameNode.getStart(baseSf))
      entry.spans.push(span)
      removed.set(n, entry)
    }
  }
  let baseMinus = base
  for (const [start, end] of [...cuts].sort((a, b) => b[0] - a[0])) {
    baseMinus = baseMinus.slice(0, start) + baseMinus.slice(end)
  }
  const eq = verifyTypeOnlyEmitPair(file, baseMinus, head, options)
  if (!eq.ok) return { ok: false, reason: `remaining emit: ${eq.reason}` }
  return { ok: true, value: { removed: [...removed.values()] } }
}

export type KernelEmitClass =
  | { kind: 'type-only' }
  | { kind: 'dead-export'; exports: string[] }
  | { kind: 'behavioral'; reason: string }

/** Classify one touched kernel file; `headTree` (in-scope head code files) is only read for dead-export proofs. */
export function classifyKernelEmitPair(input: {
  file: string
  base: string
  head: string
  options: ts.CompilerOptions
  headTree: () => Outcome<ReadonlyMap<string, string>>
}): KernelEmitClass {
  const { file, base, head, options } = input
  const typeOnly = verifyTypeOnlyEmitPair(file, base, head, options)
  if (typeOnly.ok) return { kind: 'type-only' }
  const dead = deadExportDeletionCandidate(file, base, head, options)
  if (!dead.ok)
    return {
      kind: 'behavioral',
      reason: `type-only: ${typeOnly.reason}; dead-export: ${dead.reason}`,
    }
  const tree = input.headTree()
  const refs = tree.ok
    ? verifyDeadExportsUnreferenced({
        kernelFile: posix.normalize(file),
        kernelBaseText: base,
        removed: dead.value.removed,
        tree: tree.value,
      })
    : tree
  if (!refs.ok) return { kind: 'behavioral', reason: `dead-export: ${refs.reason}` }
  return { kind: 'dead-export', exports: dead.value.removed.map(r => r.name) }
}

/** Every code file under `REFERENCE_SCOPE` at `ref`, read in one `git cat-file --batch` pass. */
export function loadCodeTreeAtRef(rootDir: string, ref: string): Outcome<Map<string, string>> {
  const ls = gitText(rootDir, ['ls-tree', '-r', '-z', '--name-only', ref, '--', ...REFERENCE_SCOPE])
  if (!ls.ok) return ls
  const paths = ls.value.split('\0').filter(p => CODE_FILE_RE.test(p))
  const batch = git(rootDir, ['cat-file', '--batch'], paths.map(p => `${ref}:${p}\n`).join(''))
  if (!batch.ok) return batch
  const buf = batch.value
  const tree = new Map<string, string>()
  let at = 0
  for (const p of paths) {
    const nl = buf.indexOf(0x0a, at)
    const header = buf.toString('utf8', at, nl).split(' ')
    if (header[1] !== 'blob' || nl < 0) return { ok: false, reason: `cat-file: unreadable ${p}` }
    const size = Number(header[2])
    tree.set(p, buf.toString('utf8', nl + 1, nl + 1 + size))
    at = nl + 1 + size + 1
  }
  return { ok: true, value: tree }
}

/** Split touched kernel files into type-only / dead-export-deletion (review-exempt) vs. behavioral. */
export function partitionEmitEquivalentKernelFiles(
  opts: KernelEmitEquivalenceOptions,
): KernelEmitEquivalenceResult {
  const files = [...new Set(opts.kernelFiles)].sort()
  const result: KernelEmitEquivalenceResult = {
    typeOnlyEquivalent: [],
    deadExportDeletion: [],
    behavioral: [],
    failures: [],
  }
  const allBehavioral = (reason: string): KernelEmitEquivalenceResult => ({
    ...result,
    behavioral: files,
    failures: files.map(file => ({ file, reason })),
  })
  if (files.length === 0) return result
  if (!opts.baseRef) return allBehavioral('no base ref to prove emit equivalence against')
  const range = gitText(opts.rootDir, [
    'diff',
    '--no-renames',
    '--name-status',
    opts.baseRef,
    opts.headRef,
  ])
  if (!range.ok) return allBehavioral(range.reason)
  const status = new Map<string, string>()
  for (const line of range.value.split('\n')) {
    const [code = '', path = ''] = line.split('\t')
    if (path) status.set(path, code)
  }
  const guardHit = [...status.keys()].find(p => RANGE_GUARD_FILES.has(p))
  if (guardHit) return allBehavioral(`${guardHit} edited in range`)
  const tsconfig = gitText(opts.rootDir, ['show', `${opts.baseRef}:tsconfig.json`])
  const options = tsconfig.ok ? emitCompilerOptions(tsconfig.value) : tsconfig
  if (!options.ok) return allBehavioral(options.reason)

  let tree: Outcome<Map<string, string>> | null = null
  const headTree = () => (tree ??= loadCodeTreeAtRef(opts.rootDir, opts.headRef))
  for (const file of files) {
    const reject = (reason: string) => result.failures.push({ file, reason })
    if (status.get(file) !== 'M') {
      reject(`status ${status.get(file) ?? 'unchanged'} (only in-place modifications qualify)`)
    } else if (!TS_FILE_RE.test(file)) {
      reject('only TypeScript kernel files can be proven emit-equivalent')
    } else {
      const base = gitText(opts.rootDir, ['show', `${opts.baseRef}:${file}`])
      const head = gitText(opts.rootDir, ['show', `${opts.headRef}:${file}`])
      if (!base.ok || !head.ok) reject(base.ok ? (head as { reason: string }).reason : base.reason)
      else {
        const c = classifyKernelEmitPair({
          file,
          base: base.value,
          head: head.value,
          options: options.value,
          headTree,
        })
        if (c.kind === 'type-only') result.typeOnlyEquivalent.push(file)
        else if (c.kind === 'dead-export')
          result.deadExportDeletion.push({ file, exports: c.exports })
        else reject(c.reason)
      }
    }
  }
  const exempt = new Set([
    ...result.typeOnlyEquivalent,
    ...result.deadExportDeletion.map(d => d.file),
  ])
  result.behavioral = files.filter(f => !exempt.has(f))
  return result
}
