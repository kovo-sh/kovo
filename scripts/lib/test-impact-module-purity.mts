/**
 * Module-evaluation purity for the test-impact barrel narrowing (`test-impact-barrel-symbols.mts`): `declarationOnly`
 * decides whether a file's top level is free of observable effects (imports, re-exports, functions, types, pure-init
 * consts / classes, and `/* @__PURE__ *\/`-annotated calls whose callee and arguments evaluate purely).
 */
import ts from 'typescript-v6'
import { unwrap } from './test-impact-url-fold.mts'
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
  readonly text: string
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
 * `Object.freeze(...)`, `Math.max(...)`, `xs.map(k => k.length)`), calls of same-file functions whose bodies are
 * pure, and `/* @__PURE__ *\/`-annotated calls whose callee and arguments evaluate purely. Any other call, assignment, `++`/`--`, `delete`, tagged template, or class expression is an effect (fail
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
  if (!ts.isCallExpression(x) && !ts.isNewExpression(x)) return false
  // Bundler tree-shaking contract: the call itself is effect-free; its callee and arguments are still evaluated.
  if (pureAnnotated(x, ctx)) return pure(x.expression) && (x.arguments ?? []).every(a => pure(a))
  return isPureCall(x, ctx)
}

/**
 * The call / `new` carries the standard bundler annotation `/* @__PURE__ *\/` (or `#__PURE__`) in the trivia before its
 * first token (TypeScript reports a same-line comment as trailing, one after a line break as leading). Every node of
 * the member chain it leads starts at that token, so it covers the chain (`/* @__PURE__ *\/ z.string().trim()`),
 * never a call nested in an argument.
 */
function pureAnnotated(x: ts.CallExpression | ts.NewExpression, ctx: PurityCtx): boolean {
  const trivia = [
    ...(ts.getTrailingCommentRanges(ctx.text, x.pos) ?? []),
    ...(ts.getLeadingCommentRanges(ctx.text, x.pos) ?? []),
  ]
  return trivia.some(r => {
    if (r.kind !== ts.SyntaxKind.MultiLineCommentTrivia) return false
    const body = ctx.text.slice(r.pos + 2, r.end - 2).trim()
    return body === '@__PURE__' || body === '#__PURE__'
  })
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

export const hasModifier = (n: ts.Node, kind: ts.SyntaxKind): boolean =>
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
  return { text: sf.text, locals, consts, active: new Set() }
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
