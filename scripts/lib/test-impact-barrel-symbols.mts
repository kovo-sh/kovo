/**
 * Symbol-level barrel / facade narrowing for the test-impact graph (Test-Suite 10x W2B).
 *
 * The reverse import graph says a consumer of `operation-ir.ts` depends on every codec it imports. At runtime a
 * consumer only observes a change to `c` through (a) a binding whose value is derived from `c`, or (b) evaluating a
 * module whose top level has an effect. This module computes, as a monotone fixpoint over the files that can reach the
 * changed set, which EXPORTED NAMES of each file observe the change and whether EVALUATING it does:
 *
 *   - changed file: every name observes; evaluating it observes unless it and its static import closure are
 *     declaration-only at both the base ref and the head (a pure module's evaluation is unobservable; link integrity
 *     of names is tsc's job; an unreadable base text or an unknown base ref observes);
 *   - declaration-only file (`declarationOnly`: imports, re-exports, functions, types, pure-init consts / classes):
 *     an exported name observes iff its declaration's identifier closure reaches an observing imported binding;
 *     `export { x } from` / `export * from` forward the target's observing names (`export *` of a fully changed
 *     module expands to its structurally resolved export list);
 *   - any other file (side-effectful top level, e.g. every test) observes everything as soon as one of its bindings,
 *     or an evaluated import, observes.
 *
 * Fail closed (the file observes EVERY name as soon as anything it reaches observes): side-effectful top level,
 * `import * as ns` / `export * as ns` / `import x = require()`, any dynamic `import()` / `require()` /
 * `createRequire` / `import.meta.resolve` site, an unresolved or non-module static specifier, a re-export cycle,
 * an `export *` whose export list cannot be resolved, a graph edge the AST does not explain (path refs, regex-only
 * edges), an unreadable file, and an imported name the target does not resolve.
 *
 * Production caller: `scripts/lib/test-impact.ts` (`narrowClosureTests`); `narrowedDependents`
 * (`test-impact-url-barrel.mts`) answers the same question for a candidate list.
 */
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { resolve as resolvePath } from 'node:path'
import ts from 'typescript-v6'
import { isCodeFile, type ImportGraph } from './test-impact-graph.ts'
import { SpecifierFolder, unwrap } from './test-impact-url-fold.mts'

const PURE_KEYWORDS = new Set([
  ts.SyntaxKind.TrueKeyword,
  ts.SyntaxKind.FalseKeyword,
  ts.SyntaxKind.NullKeyword,
  ts.SyntaxKind.UndefinedKeyword,
])
/** ECMAScript builtins whose construction / call has no observable effect (spec semantics, not repo vocabulary). */
const PURE_CTORS = new Set(
  'Set Map WeakMap WeakSet RegExp URL Error TypeError TextEncoder TextDecoder'.split(' '),
)
const PURE_CALLS = new Set([
  'Symbol',
  'Number',
  'String',
  'Boolean',
  'BigInt',
  'parseInt',
  'parseFloat',
])
const PURE_STATICS: Readonly<Record<string, ReadonlySet<string> | 'any'>> = {
  Object: new Set(['freeze', 'keys', 'values', 'entries', 'fromEntries', 'getOwnPropertyNames']),
  Array: new Set(['from', 'of', 'isArray']),
  Math: 'any',
  JSON: new Set(['parse', 'stringify']),
  Number: new Set(['isInteger', 'isFinite', 'isSafeInteger', 'parseInt', 'parseFloat']),
  Symbol: new Set(['for']),
}
/** Non-mutating `Array` / `String` / `Set` / `Map` prototype methods (`sort`, `push`, `set`, ... mutate: impure). */
const PURE_METHODS = new Set(
  (
    'map filter flatMap flat slice concat join split trim trimStart trimEnd toLowerCase toUpperCase includes ' +
    'some every find findIndex indexOf at keys values entries replace replaceAll padStart padEnd startsWith ' +
    'endsWith repeat toString reduce has get'
  ).split(' '),
)
const PURE_PREFIX = new Set([
  ts.SyntaxKind.ExclamationToken,
  ts.SyntaxKind.MinusToken,
  ts.SyntaxKind.PlusToken,
  ts.SyntaxKind.TildeToken,
])

type FnLike = ts.ArrowFunction | ts.FunctionExpression | ts.FunctionDeclaration
/**
 * Same-file function declarations a top-level call may run, same-file top-level `const` initializers (non-function) an
 * argument may name, and the names under evaluation (function recursion is pure; a `const` cycle is not).
 */
interface PurityCtx {
  readonly locals: ReadonlyMap<string, FnLike>
  readonly consts: ReadonlyMap<string, ts.Expression>
  readonly active: Set<string>
}

/** A function EXECUTED during evaluation (a builtin callback or a same-file function): its body must be pure too. */
function isPureBody(fn: FnLike, ctx: PurityCtx): boolean {
  const pure = (e: ts.Expression): boolean => isPureInit(e, ctx)
  const pureStmt = (st: ts.Statement): boolean =>
    ts.isReturnStatement(st)
      ? !st.expression || pure(st.expression)
      : ts.isVariableStatement(st)
        ? st.declarationList.declarations.every(d => !d.initializer || pure(d.initializer))
        : ts.isIfStatement(st)
          ? pure(st.expression) &&
            pureStmt(st.thenStatement) &&
            (!st.elseStatement || pureStmt(st.elseStatement))
          : ts.isBlock(st) && st.statements.every(pureStmt)
  if (!fn.body) return false
  return ts.isBlock(fn.body) ? fn.body.statements.every(pureStmt) : pure(fn.body)
}

/**
 * A same-file name an argument may invoke or coerce: a function whose body is pure (recursion under evaluation is
 * pure), or a `const` whose initializer is itself a pure argument (plain data: no accessor, method, or unknown
 * callable reachable). Any other name (an import, a global, a `let`) is not.
 */
function isPureLocal(name: string, ctx: PurityCtx): boolean {
  const local = ctx.locals.get(name)
  const init = ctx.consts.get(name)
  if (!local && !init) return false
  if (ctx.active.has(name)) return local !== undefined // recursion is pure; a `const` cycle throws (TDZ)
  ctx.active.add(name)
  const ok = local ? isPureBody(local, ctx) : init !== undefined && pureArg(init, ctx)
  ctx.active.delete(name)
  return ok
}

/** `Object.<name>(x)` with exactly one argument (an unshadowed builtin static), else undefined. */
function objectStatic(
  x: ts.Expression,
  ctx: PurityCtx,
): { name: string; arg: ts.Expression } | undefined {
  if (!ts.isCallExpression(x)) return undefined
  const [arg, extra] = x.arguments
  if (!arg || extra || ts.isSpreadElement(arg)) return undefined
  const c = unwrap(x.expression)
  return ts.isPropertyAccessExpression(c) &&
    ts.isIdentifier(c.expression) &&
    c.expression.text === 'Object' &&
    !ctx.locals.has('Object') &&
    !ctx.consts.has('Object')
    ? { name: c.name.text, arg }
    : undefined
}
/**
 * `Object` statics that run no user code on an ordinary object (no callback, getter, `toString`, or `valueOf`): they only
 * read or flip own-property keys and attributes, so their argument need only evaluate purely.
 */
const INERT_STATICS = new Set(['freeze', 'keys', 'getOwnPropertyNames'])
/** `Object` statics returning fresh arrays of own-key strings: plain data whatever their argument holds. */
const KEY_STATICS = new Set(['keys', 'getOwnPropertyNames'])
/** `Object` statics returning their (frozen) argument or its own values / entries: plain data iff the argument is. */
const PASS_STATICS = new Set(['freeze', 'values', 'entries'])

/**
 * An argument may be INVOKED by the callee (`xs.map(register)`, `String({ toString: f })`, `JSON.stringify(v)`), so
 * one default-deny resolver decides every shape: an inline function or a name must resolve to a pure same-file body;
 * a literal, template, unary / non-assigning binary operator, or array / object literal is pure iff each operand,
 * element, or property value passes this same check. Anything else (member access, conditional, call result, spread,
 * element access, method / accessor / computed key, any unresolved expression) may evaluate to an unknown callable:
 * not pure.
 */
function pureArg(a: ts.Expression, ctx: PurityCtx): boolean {
  const x = unwrap(a)
  const arg = (y: ts.Expression): boolean => pureArg(y, ctx)
  if (ts.isArrowFunction(x) || ts.isFunctionExpression(x)) return isPureBody(x, ctx)
  if (ts.isIdentifier(x)) return isPureLocal(x.text, ctx)
  if (ts.isLiteralExpression(x) || PURE_KEYWORDS.has(x.kind)) return true
  if (ts.isNoSubstitutionTemplateLiteral(x) || ts.isRegularExpressionLiteral(x)) return true
  if (ts.isTemplateExpression(x)) return x.templateSpans.every(s => arg(s.expression))
  if (ts.isPrefixUnaryExpression(x)) return PURE_PREFIX.has(x.operator) && arg(x.operand)
  if (ts.isBinaryExpression(x)) {
    const op = x.operatorToken.kind
    const assigns = op >= ts.SyntaxKind.FirstAssignment && op <= ts.SyntaxKind.LastAssignment
    return !assigns && arg(x.left) && arg(x.right)
  }
  if (ts.isArrayLiteralExpression(x))
    return x.elements.every(el => !ts.isSpreadElement(el) && arg(el))
  if (ts.isObjectLiteralExpression(x))
    return x.properties.every(p =>
      ts.isPropertyAssignment(p)
        ? !ts.isComputedPropertyName(p.name) && arg(p.initializer)
        : ts.isShorthandPropertyAssignment(p) && isPureLocal(p.name.text, ctx),
    )
  // Plain data out of a pure `Object` static: own keys (strings), or what an admitted (accessor-free) argument holds.
  const data = objectStatic(x, ctx)
  if (data)
    return (
      (KEY_STATICS.has(data.name) || (PASS_STATICS.has(data.name) && arg(data.arg))) &&
      isPureInit(x, ctx)
    )
  // A string literal's `String.prototype` method (`'a b'.split(' ')`) yields only strings / arrays of strings.
  const recv = ts.isCallExpression(x) && unwrap(x.expression)
  return (
    !!recv &&
    ts.isPropertyAccessExpression(recv) &&
    (ts.isStringLiteral(recv.expression) || ts.isNoSubstitutionTemplateLiteral(recv.expression)) &&
    isPureInit(x, ctx)
  )
}

function isPureCall(x: ts.CallExpression | ts.NewExpression, ctx: PurityCtx): boolean {
  // `Object.freeze({ k: PURE_CONST, f: importedFn })`, `Object.keys(IMPORTED_TABLE)`: see INERT_STATICS.
  const st = objectStatic(x, ctx)
  if (st && INERT_STATICS.has(st.name)) return isPureInit(st.arg, ctx)
  const c = unwrap(x.expression)
  if (!(x.arguments ?? []).every(a => pureArg(a, ctx))) return false
  const builtin = (name: string): boolean => !ctx.locals.has(name) && !ctx.consts.has(name)
  if (ts.isNewExpression(x)) return ts.isIdentifier(c) && builtin(c.text) && PURE_CTORS.has(c.text)
  if (ts.isIdentifier(c))
    return ctx.locals.has(c.text)
      ? isPureLocal(c.text, ctx)
      : builtin(c.text) && PURE_CALLS.has(c.text)
  if (!ts.isPropertyAccessExpression(c)) return false
  const ns = c.expression
  if (ts.isIdentifier(ns) && builtin(ns.text) && Object.hasOwn(PURE_STATICS, ns.text)) {
    const owner = PURE_STATICS[ns.text]
    return owner === 'any' || owner.has(c.name.text)
  }
  return PURE_METHODS.has(c.name.text) && isPureInit(ns, ctx)
}

/**
 * A top-level initializer whose evaluation has no observable effect: literals, identifiers, property reads, stored
 * functions, operators without assignment, effect-free builtin construction / calls (`new Set(...)`,
 * `Object.freeze(...)`, `Math.max(...)`, `xs.map(k => k.length)`), and calls of same-file functions whose bodies are
 * pure. Any other call, assignment, `++`/`--`, `delete`, tagged template, or class expression is an effect (fail
 * closed). Builtin names are trusted unshadowed by imports.
 */
function isPureInit(e: ts.Expression, ctx: PurityCtx): boolean {
  const x = unwrap(e)
  const pure = (y: ts.Expression): boolean => isPureInit(y, ctx)
  if (ts.isLiteralExpression(x) || ts.isIdentifier(x) || PURE_KEYWORDS.has(x.kind)) return true
  if (ts.isNoSubstitutionTemplateLiteral(x) || ts.isRegularExpressionLiteral(x)) return true
  if (ts.isArrowFunction(x) || ts.isFunctionExpression(x)) return true
  if (ts.isTemplateExpression(x)) return x.templateSpans.every(s => pure(s.expression))
  if (ts.isPrefixUnaryExpression(x)) return PURE_PREFIX.has(x.operator) && pure(x.operand)
  if (ts.isTypeOfExpression(x) || ts.isVoidExpression(x)) return pure(x.expression)
  if (ts.isPropertyAccessExpression(x)) return pure(x.expression)
  if (ts.isElementAccessExpression(x)) return pure(x.expression) && pure(x.argumentExpression)
  if (ts.isBinaryExpression(x)) {
    const op = x.operatorToken.kind
    const assigns = op >= ts.SyntaxKind.FirstAssignment && op <= ts.SyntaxKind.LastAssignment
    return !assigns && pure(x.left) && pure(x.right)
  }
  if (ts.isConditionalExpression(x))
    return pure(x.condition) && pure(x.whenTrue) && pure(x.whenFalse)
  if (ts.isArrayLiteralExpression(x))
    return x.elements.every(el => pure(ts.isSpreadElement(el) ? el.expression : el))
  if (ts.isObjectLiteralExpression(x))
    return x.properties.every(p =>
      ts.isPropertyAssignment(p)
        ? (!ts.isComputedPropertyName(p.name) || pure(p.name.expression)) && pure(p.initializer)
        : ts.isSpreadAssignment(p)
          ? pure(p.expression)
          : !ts.isComputedPropertyName(p.name ?? p),
    )
  return (ts.isCallExpression(x) || ts.isNewExpression(x)) && isPureCall(x, ctx)
}

function isPureClass(s: ts.ClassDeclaration, ctx: PurityCtx): boolean {
  const isStatic = (m: ts.ClassElement): boolean =>
    (ts.getModifiers(m as ts.PropertyDeclaration) ?? []).some(
      x => x.kind === ts.SyntaxKind.StaticKeyword,
    )
  return (
    !ts.getDecorators(s)?.length &&
    (s.heritageClauses ?? []).every(h => h.types.every(t => ts.isIdentifier(t.expression))) &&
    s.members.every(
      m =>
        !ts.isClassStaticBlockDeclaration(m) &&
        !(
          ts.isPropertyDeclaration(m) &&
          isStatic(m) &&
          m.initializer &&
          !isPureInit(m.initializer, ctx)
        ),
    )
  )
}

const hasModifier = (n: ts.Node, kind: ts.SyntaxKind): boolean =>
  ts.canHaveModifiers(n) && (ts.getModifiers(n) ?? []).some(m => m.kind === kind)

/**
 * Same-file functions (declarations and `const f = () => ...`) a top-level pure call may run, and the other
 * top-level `const x = <init>` bindings a pure argument may name.
 */
function purityCtx(sf: ts.SourceFile): PurityCtx {
  const locals = new Map<string, FnLike>()
  const consts = new Map<string, ts.Expression>()
  for (const s of sf.statements)
    if (ts.isFunctionDeclaration(s) && s.name) locals.set(s.name.text, s)
    else if (ts.isVariableStatement(s) && s.declarationList.flags & ts.NodeFlags.Const)
      for (const d of s.declarationList.declarations) {
        const init = d.initializer && unwrap(d.initializer)
        if (!ts.isIdentifier(d.name) || !init) continue
        if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) locals.set(d.name.text, init)
        else consts.set(d.name.text, init)
      }
  return { locals, consts, active: new Set() }
}

/** The top level holds only imports, re-exports, and side-effect-free declarations. */
export function declarationOnly(sf: ts.SourceFile): boolean {
  const ctx = purityCtx(sf)
  const pure = (e: ts.Expression): boolean => isPureInit(e, ctx)
  return sf.statements.every(s => {
    if (
      hasModifier(s, ts.SyntaxKind.DeclareKeyword) ||
      ts.isImportDeclaration(s) ||
      ts.isExportDeclaration(s) ||
      ts.isEmptyStatement(s)
    )
      return true
    if (ts.isFunctionDeclaration(s) || ts.isInterfaceDeclaration(s) || ts.isTypeAliasDeclaration(s))
      return true
    if (ts.isVariableStatement(s))
      return s.declarationList.declarations.every(d => !d.initializer || pure(d.initializer))
    if (ts.isEnumDeclaration(s))
      return s.members.every(m => !m.initializer || ts.isLiteralExpression(m.initializer))
    if (ts.isExportAssignment(s)) return pure(s.expression)
    return ts.isClassDeclaration(s) && isPureClass(s, ctx)
  })
}

interface NamedBinding {
  readonly local: string
  readonly imported: string
}
/** `named` with no bindings: an evaluation-only edge (`import './x'`, every specifier type-only). */
type StaticImport =
  | { readonly kind: 'named'; readonly target: string; readonly bindings: readonly NamedBinding[] }
  | { readonly kind: 'namespace'; readonly target: string }
type StaticReExport =
  | {
      readonly kind: 'named'
      readonly target: string
      readonly pairs: ReadonlyArray<{ readonly exported: string; readonly imported: string }>
    }
  | { readonly kind: 'star'; readonly target: string }
  | { readonly kind: 'star-as'; readonly target: string; readonly exported: string }
/** One top-level statement: the names it declares and every identifier text it mentions (over-approximate). */
interface Unit {
  readonly declares: readonly string[]
  readonly refs: ReadonlySet<string>
}

interface FileFacts {
  readonly text: string
  /** A dynamic load or unresolved specifier: every name observes as soon as anything the file reaches does. */
  readonly coarse: boolean
  /** Some static import targets a non-`node:` package (unknown evaluation effects). */
  readonly externalImport: boolean
  readonly declarationOnly: boolean
  readonly imports: readonly StaticImport[]
  readonly reexports: readonly StaticReExport[]
  /** exported name → local binding (`export const`, `export { a as b }`, `export default`). */
  readonly localExports: ReadonlyMap<string, string>
  readonly units: readonly Unit[]
}

const DEFAULT_LOCAL = '*default*'
const UNREADABLE: Omit<FileFacts, 'text'> = {
  coarse: true,
  externalImport: true,
  declarationOnly: false,
  imports: [],
  reexports: [],
  localExports: new Map(),
  units: [],
}

/** `import(...)`, `require` / `createRequire` (any mention), `import.meta.resolve(...)`: a load AST cannot bind. */
function isDynamicLoad(n: ts.Node): boolean {
  if (ts.isIdentifier(n)) return n.text === 'require' || n.text === 'createRequire'
  if (!ts.isCallExpression(n)) return false
  const c = n.expression
  return (
    c.kind === ts.SyntaxKind.ImportKeyword ||
    (ts.isPropertyAccessExpression(c) &&
      ts.isMetaProperty(c.expression) &&
      c.name.text === 'resolve')
  )
}

function bindingNames(name: ts.BindingName, out: string[]): string[] {
  if (ts.isIdentifier(name)) out.push(name.text)
  else for (const el of name.elements) if (!ts.isOmittedExpression(el)) bindingNames(el.name, out)
  return out
}

function scriptKind(rel: string): ts.ScriptKind {
  if (rel.endsWith('.tsx')) return ts.ScriptKind.TSX
  if (/\.[cm]?ts$/.test(rel)) return ts.ScriptKind.TS
  return rel.endsWith('.jsx') ? ts.ScriptKind.JSX : ts.ScriptKind.JS
}

function analyzeFacts(folder: SpecifierFolder, file: string, text: string): FileFacts {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, false, scriptKind(file))
  let coarse = false
  let externalImport = false
  const imports: StaticImport[] = []
  const reexports: StaticReExport[] = []
  const localExports = new Map<string, string>()
  const units: Unit[] = []
  const target = (spec: ts.Expression): string | undefined => {
    if (!ts.isStringLiteral(spec)) {
      coarse = true
      return undefined
    }
    const r = folder.classifyExact(file, spec.text)
    if (r.kind === 'module') return r.target
    if (r.kind === 'external') externalImport ||= !spec.text.startsWith('node:')
    else coarse = true
    return undefined
  }
  const refsOf = (n: ts.Node): Set<string> => {
    const refs = new Set<string>()
    const visit = (x: ts.Node): void => {
      if (isDynamicLoad(x)) coarse = true
      if (ts.isIdentifier(x)) refs.add(x.text)
      ts.forEachChild(x, visit)
    }
    visit(n)
    return refs
  }
  for (const s of sf.statements) {
    if (ts.isImportDeclaration(s)) {
      const clause = s.importClause
      const t = clause?.isTypeOnly ? undefined : target(s.moduleSpecifier)
      if (!t) continue
      const nb = clause?.namedBindings
      if (nb && ts.isNamespaceImport(nb)) imports.push({ kind: 'namespace', target: t })
      const bindings: NamedBinding[] = clause?.name
        ? [{ local: clause.name.text, imported: 'default' }]
        : []
      if (nb && ts.isNamedImports(nb))
        for (const el of nb.elements)
          if (!el.isTypeOnly)
            bindings.push({ local: el.name.text, imported: (el.propertyName ?? el.name).text })
      imports.push({ kind: 'named', target: t, bindings })
    } else if (ts.isImportEqualsDeclaration(s)) {
      if (s.isTypeOnly) continue
      if (!ts.isExternalModuleReference(s.moduleReference))
        units.push({ declares: [s.name.text], refs: refsOf(s.moduleReference) })
      else {
        const t = target(s.moduleReference.expression)
        if (t) imports.push({ kind: 'namespace', target: t })
      }
    } else if (ts.isExportDeclaration(s)) {
      const ec = s.exportClause
      if (s.isTypeOnly) continue
      if (!s.moduleSpecifier) {
        if (ec && ts.isNamedExports(ec))
          for (const el of ec.elements)
            if (!el.isTypeOnly) localExports.set(el.name.text, (el.propertyName ?? el.name).text)
        continue
      }
      const t = target(s.moduleSpecifier)
      if (!t) continue
      if (!ec) reexports.push({ kind: 'star', target: t })
      else if (ts.isNamespaceExport(ec))
        reexports.push({ kind: 'star-as', target: t, exported: ec.name.text })
      else {
        const pairs = ec.elements
          .filter(el => !el.isTypeOnly)
          .map(el => ({ exported: el.name.text, imported: (el.propertyName ?? el.name).text }))
        reexports.push({ kind: 'named', target: t, pairs })
      }
    } else if (ts.isExportAssignment(s)) {
      units.push({ declares: [DEFAULT_LOCAL], refs: refsOf(s.expression) })
      localExports.set('default', DEFAULT_LOCAL)
    } else {
      const exported = hasModifier(s, ts.SyntaxKind.ExportKeyword)
      const isDefault = exported && hasModifier(s, ts.SyntaxKind.DefaultKeyword)
      const declares: string[] = []
      if (ts.isVariableStatement(s))
        for (const d of s.declarationList.declarations) bindingNames(d.name, declares)
      else if (
        (ts.isFunctionDeclaration(s) ||
          ts.isClassDeclaration(s) ||
          ts.isEnumDeclaration(s) ||
          ts.isInterfaceDeclaration(s) ||
          ts.isTypeAliasDeclaration(s) ||
          ts.isModuleDeclaration(s)) &&
        s.name &&
        ts.isIdentifier(s.name)
      )
        declares.push(s.name.text)
      if (exported && !isDefault) for (const n of declares) localExports.set(n, n)
      if (isDefault) {
        declares.push(DEFAULT_LOCAL)
        localExports.set('default', DEFAULT_LOCAL)
      }
      units.push({ declares, refs: refsOf(s) })
    }
  }
  return {
    text,
    coarse,
    externalImport,
    declarationOnly: declarationOnly(sf),
    imports,
    reexports,
    localExports,
    units,
  }
}

/** Per-root fact memo, revalidated against the file text (fixture repos rewrite files between calls). */
const factMemo = new Map<string, { folder: SpecifierFolder; facts: Map<string, FileFacts> }>()

/**
 * The pre-change side of a diff. `git`: the changed files were diffed as `ref...HEAD` (plus the working tree), so every
 * diff file's base text is its git object at `merge-base(ref, HEAD)` (`ref` itself when HEAD descends from it); an
 * unresolvable merge base or unreadable object (e.g. a file added since) fails closed. `unknown` (no base ref): every
 * changed module's evaluation observes (fail closed).
 */
export type ChangeBase =
  | { readonly kind: 'git'; readonly ref: string }
  | { readonly kind: 'unknown' }

/** `git` stdout in `cwd`, or `undefined` on any git fault (bad ref, absent object, not a checkout). */
function gitOut(cwd: string, args: readonly string[]): string | undefined {
  try {
    return execFileSync('git', args, {
      cwd,
      encoding: 'utf8',
      maxBuffer: Number.POSITIVE_INFINITY,
      stdio: ['ignore', 'pipe', 'ignore'],
    })
  } catch {
    return undefined // every caller fails closed on `undefined` (the changed module observes)
  }
}

/** The commit a `ref...HEAD` diff starts from, or `undefined` when it does not resolve. */
function mergeBaseOf(root: string, ref: string): string | undefined {
  return (
    gitOut(resolvePath(root), ['merge-base', '--end-of-options', ref, 'HEAD'])?.trim() || undefined
  )
}

/** Facts of `file`'s text at commit `sha`, resolved against the working tree; `undefined` when unreadable. */
function baseFactsOf(root: string, sha: string, file: string): FileFacts | undefined {
  const key = resolvePath(root)
  const text = gitOut(key, ['cat-file', 'blob', '--end-of-options', `${sha}:./${file}`])
  if (text === undefined) return undefined
  let memo = factMemo.get(key)
  if (!memo) factMemo.set(key, (memo = { folder: new SpecifierFolder(key), facts: new Map() }))
  return analyzeFacts(memo.folder, file, text)
}

function factsOf(root: string, file: string): FileFacts {
  const key = resolvePath(root)
  let text: string
  try {
    text = readFileSync(resolvePath(key, file), 'utf8')
  } catch {
    return { text: '', ...UNREADABLE } // unreadable: fail closed (coarse, never narrowed)
  }
  let memo = factMemo.get(key)
  const cached = memo?.facts.get(file)
  if (cached?.text === text) return cached
  // A rewritten file invalidates the folder's resolution cache too: start a fresh memo for this root.
  if (!memo || cached)
    factMemo.set(key, (memo = { folder: new SpecifierFolder(key), facts: new Map() }))
  const facts = analyzeFacts(memo.folder, file, text)
  memo.facts.set(file, facts)
  return facts
}

/** Observing exported names of one file; `all`: every name and its evaluation observe (fail closed). */
type Observed = { readonly kind: 'all' } | { readonly kind: 'names'; readonly names: Set<string> }
type Evaluation = Observed & { readonly evaluated: boolean }
const ALL: Evaluation = { kind: 'all', evaluated: true }
const NONE = (): Evaluation => ({ kind: 'names', names: new Set(), evaluated: false })

/**
 * Every file in `graph` whose runtime view observes a change to `changed` (the changed files themselves included),
 * narrowed through declaration-only barrels and facades per imported symbol. Demand-driven: only files an observing
 * edge reaches are parsed, and a sink (no importer) reaching a fully observing module is decided without parsing.
 * Callers intersect with their own graph-reach selection, so this only ever removes.
 */
export function symbolObservers(
  root: string,
  graph: Pick<ImportGraph, 'forward'>,
  changed: readonly string[],
  base: ChangeBase,
  diff: ReadonlySet<string>,
): Set<string> {
  const reverse = new Map<string, string[]>()
  for (const [from, tos] of graph.forward)
    for (const to of tos.keys()) {
      let list = reverse.get(to)
      if (!list) reverse.set(to, (list = []))
      list.push(from)
    }
  const changedSet = new Set(changed)
  const facts = (f: string): FileFacts => factsOf(root, f)
  const state = new Map<string, Observed>()
  const evalObs = new Set<string>()
  const observesAny = (f: string): boolean => {
    const o = state.get(f)
    return evalObs.has(f) || o?.kind === 'all' || (o !== undefined && o.names.size > 0)
  }
  // Structural export list (`undefined`: unresolvable, e.g. an `export *` cycle or an unreadable target).
  const exportMemo = new Map<string, ReadonlySet<string> | undefined>()
  const exportNames = (f: string, active = new Set<string>()): ReadonlySet<string> | undefined => {
    if (exportMemo.has(f)) return exportMemo.get(f)
    if (active.has(f) || !isCodeFile(f)) return undefined
    active.add(f)
    const x = facts(f)
    const out = new Set(x.localExports.keys())
    let resolved = !x.coarse
    for (const r of x.reexports) {
      if (!resolved) break
      if (r.kind === 'named') for (const p of r.pairs) out.add(p.exported)
      else if (r.kind === 'star-as') out.add(r.exported)
      else {
        const inner = exportNames(r.target, active)
        resolved = inner !== undefined // an unresolvable `export *` target: the export list is unknown
        for (const n of inner ?? []) if (n !== 'default') out.add(n)
      }
    }
    active.delete(f)
    const result = resolved ? out : undefined
    exportMemo.set(f, result)
    return result
  }
  const obsName = (t: string, name: string): boolean => {
    const o = state.get(t)
    if (o?.kind === 'all' || o?.names.has(name)) return true
    // An imported name the target does not resolve fails closed.
    return observesAny(t) && !exportNames(t)?.has(name)
  }
  // Re-export cycles fail closed: `f` reaches itself through `export ... from` edges.
  const cycleMemo = new Map<string, boolean>()
  const onReexportCycle = (f: string): boolean => {
    let hit = cycleMemo.get(f)
    if (hit !== undefined) return hit
    const seen = new Set<string>()
    const walk = facts(f).reexports.map(r => r.target)
    for (let t = walk.pop(); t !== undefined && !hit; t = walk.pop()) {
      hit = t === f
      if (!seen.has(t) && isCodeFile(t)) {
        seen.add(t)
        walk.push(...facts(t).reexports.map(r => r.target))
      }
    }
    cycleMemo.set(f, (hit ??= false))
    return hit
  }
  // A changed module's evaluation is unobservable only when it and its static import closure are declaration-only on
  // BOTH sides of the change: a deleted top-level effect (or a deleted import of an effectful module) leaves a
  // declaration-only head whose base evaluation tests still observed. Base side: a diff file reads its git object at
  // the base ref (unreadable or no base ref: observable); every other file is unchanged.
  const pureEval = (
    f: string,
    side: (f: string) => FileFacts | undefined,
    active: Set<string>,
  ): boolean => {
    if (active.has(f)) return true
    active.add(f)
    const x = side(f)
    if (!x || !x.declarationOnly || x.coarse || x.externalImport) return false
    return [...x.imports, ...x.reexports].every(i => pureEval(i.target, side, active))
  }
  const diffSet = new Set([...diff, ...changed])
  const baseMemo = new Map<string, FileFacts | undefined>()
  let baseSha: { readonly sha: string | undefined } | undefined
  const baseSide = (f: string): FileFacts | undefined => {
    if (!diffSet.has(f)) return facts(f)
    if (base.kind === 'unknown') return undefined
    baseSha ??= { sha: mergeBaseOf(root, base.ref) }
    if (baseSha.sha === undefined) return undefined
    if (!baseMemo.has(f)) baseMemo.set(f, baseFactsOf(root, baseSha.sha, f))
    return baseMemo.get(f)
  }
  for (const c of changed) {
    state.set(c, { kind: 'all' })
    if (!isCodeFile(c) || !pureEval(c, facts, new Set()) || !pureEval(c, baseSide, new Set()))
      evalObs.add(c)
  }
  const evaluate = (f: string): Evaluation => {
    const edges = [...(graph.forward.get(f) ?? [])].filter(([t]) => observesAny(t))
    if (edges.length === 0) return NONE()
    if (!isCodeFile(f)) return ALL
    const sink = (reverse.get(f) ?? []).length === 0
    if (sink && edges.some(([t]) => evalObs.has(t) || state.get(t)?.kind === 'all')) return ALL
    const x = facts(f)
    const explained = new Set([...x.imports, ...x.reexports].map(i => i.target))
    // A path ref, regex-only edge, or dynamic load of an observing module cannot be narrowed.
    if (x.coarse || edges.some(([t, kind]) => kind !== 'import' || !explained.has(t))) return ALL
    let evaluated = false
    const observing = new Set<string>()
    for (const imp of x.imports) {
      if (!observesAny(imp.target)) continue
      if (evalObs.has(imp.target)) evaluated = true
      if (imp.kind === 'namespace') return ALL
      for (const b of imp.bindings) if (obsName(imp.target, b.imported)) observing.add(b.local)
    }
    const names = new Set<string>()
    for (const r of x.reexports) {
      if (!observesAny(r.target)) continue
      if (evalObs.has(r.target)) evaluated = true
      if (r.kind === 'star-as' || onReexportCycle(f)) return ALL
      if (r.kind === 'named') {
        for (const p of r.pairs) if (obsName(r.target, p.imported)) names.add(p.exported)
        continue
      }
      const o = state.get(r.target)
      const forwarded = o?.kind === 'all' ? exportNames(r.target) : o?.names
      if (!forwarded) return ALL // `export *` of a fully observing module with no resolvable export list
      for (const n of forwarded) if (n !== 'default') names.add(n)
    }
    if (!x.declarationOnly && (observing.size > 0 || evaluated || names.size > 0)) return ALL
    // Local identifier closure: a declaration mentioning an observing binding observes too (fixpoint).
    for (let before = -1; before !== observing.size;) {
      before = observing.size
      for (const u of x.units)
        if ([...u.refs].some(r => observing.has(r))) for (const n of u.declares) observing.add(n)
    }
    for (const [exported, local] of x.localExports) if (observing.has(local)) names.add(exported)
    return { kind: 'names', names, evaluated }
  }
  const queue: string[] = []
  const queued = new Set<string>()
  const enqueueImporters = (f: string): void => {
    for (const r of reverse.get(f) ?? [])
      if (!changedSet.has(r) && !queued.has(r)) {
        queued.add(r)
        queue.push(r)
      }
  }
  for (const c of changed) enqueueImporters(c)
  for (let i = 0; i < queue.length; i++) {
    const f = queue[i]
    queued.delete(f)
    const next = evaluate(f)
    const prev = state.get(f)
    const grew =
      (next.evaluated && !evalObs.has(f)) ||
      (next.kind === 'all'
        ? prev?.kind !== 'all'
        : prev?.kind !== 'all' && [...next.names].some(n => !prev?.names.has(n)))
    if (!grew) continue
    if (next.evaluated) evalObs.add(f)
    state.set(f, next.kind === 'all' ? { kind: 'all' } : { kind: 'names', names: next.names })
    enqueueImporters(f)
  }
  return new Set([...changed, ...[...state.keys()].filter(observesAny)])
}

/**
 * The test-impact wiring hook: `reach(seeds)` is the selector's graph reach (distributive over a seed union). Only the
 * reach of changed, scanned code seeds is narrowed to symbol observers; every other seed (data, shell entry, deleted
 * ghost, directory root, guard, kernel manifest) keeps its full reach. Never adds a file to `reach(seeds)`.
 */
export function narrowClosureTests(
  root: string,
  graph: Pick<ImportGraph, 'forward'>,
  changed: readonly string[],
  base: ChangeBase,
  seeds: ReadonlySet<string>,
  reach: (seeds: ReadonlySet<string>) => ReadonlySet<string>,
): Set<string> {
  const changedSet = new Set(changed)
  const code = new Set(
    [...seeds].filter(s => changedSet.has(s) && isCodeFile(s) && graph.forward.has(s)),
  )
  if (code.size === 0) return new Set(reach(seeds))
  const observers = symbolObservers(root, graph, [...code], base, changedSet)
  const kept = new Set(reach(new Set([...seeds].filter(s => !code.has(s)))))
  for (const f of reach(code)) if (observers.has(f)) kept.add(f)
  return kept
}
