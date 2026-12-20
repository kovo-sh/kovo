/**
 * Polyglot-IR helpers and request-parameter dispatch reads for the structural PHP guard verifier
 * (`cam-guard-php-structural.ts`, `layer: discovery`): expression / statement walks over a lowered PHP file, assignment
 * and declaration collection, and the request-superglobal parameter a dispatch subject reads.
 */
import { walkStmts } from '../syntax/flow.ts'
import type { Decl, Expr, ParsedSyntaxFile, Span, Stmt } from '../syntax/polyglot-ir.ts'
import { isPhpExitConstruct, phpSuperglobalState } from '../syntax/specs/php.ts'

/** Read of an `Opaque` sub-expression (no identifier spells it): may read request input, never the session. */
export const UNSEEN_READ = '#opaque'
/** A `$_GET` / `$_POST` / `$_REQUEST` read: the name-addressed request parameters a probed operation key carries. */
export const isRequestParamVar = (name: string): boolean =>
  phpSuperglobalState(name) === 'request_parameter'

// ---- IR helpers -------------------------------------------------------------------------------------------------

type Call = Extract<Expr, { kind: 'call' }>
export const holds = (span: Span, line: number): boolean =>
  span.startLine <= line && line <= span.endLine
export const identName = (e: Expr): string | null =>
  // @syntactic-regex: Strip the PHP root namespace separator from a parsed identifier.
  e.kind === 'ident' ? e.name.replace(/^\\/, '') : null
export const isCallTo = (e: Expr, named: (name: string) => boolean): e is Call =>
  e.kind === 'call' && named((identName(e.callee) ?? '').toLowerCase())
/** `die(..)` / `exit(..)` in expression position, or a bare `die` / `exit` name. */
export const isExitExpr = (e: Expr): boolean =>
  isCallTo(e, isPhpExitConstruct) || isPhpExitConstruct(identName(e) ?? '')
export const isLiteral = (e: Expr): boolean =>
  e.kind === 'string' ||
  e.kind === 'number' ||
  e.kind === 'bool' ||
  e.kind === 'null' ||
  (e.kind === 'unary' && e.op === '-' && e.operand.kind === 'number')
/** Literal argument tokens: literals, bare constants (`ROLE_X`, `true`) and class constants (`Role::ADMIN`). */
export const isConstantArg = (e: Expr): boolean =>
  isLiteral(e) ||
  (e.kind === 'ident' && !e.name.startsWith('$')) ||
  (e.kind === 'member' && e.object.kind === 'ident' && !e.object.name.startsWith('$'))

/** Every expression of `stmts` (nested function bodies included), pre-order. */
export function exprsOf(stmts: readonly Stmt[]): Expr[] {
  const out: Expr[] = []
  walkStmts(stmts, { expr: e => out.push(e), decl: () => undefined })
  return out
}
export const exprStmt = (e: Expr): Stmt => ({ kind: 'expr', expr: e, span: e.span })
export const identsIn = (e: Expr): Set<string> =>
  new Set(
    exprsOf([exprStmt(e)]).flatMap(x =>
      x.kind === 'ident' ? [x.name] : x.kind === 'opaque' ? [UNSEEN_READ] : [],
    ),
  )

/** Statements of a file scope in source order: top-level code plus the declarations the lowering hoists out of it. */
export function fileStmts(sf: ParsedSyntaxFile): Stmt[] {
  const hoisted = sf.decls.map((d): Stmt => {
    if (d.kind === 'variable' && d.value !== null) {
      const target: Expr = { kind: 'ident', name: d.name, span: d.nameSpan }
      return { kind: 'assign', targets: [target], value: d.value, declares: true, span: d.span }
    }
    return { kind: 'decl', decl: d, span: d.span }
  })
  return [...sf.topLevel, ...hoisted].sort((a, b) => a.span.startOffset - b.span.startOffset)
}

/** Every statement of the file, nested bodies and declarations included. */
function allStmts(sf: ParsedSyntaxFile): Stmt[] {
  const out: Stmt[] = []
  const decl = (d: Decl): void => {
    if (d.kind === 'function' && d.body !== null) stmts(d.body)
    if (d.kind === 'type') d.members.forEach(decl)
  }
  const stmts = (ss: readonly Stmt[]): void => {
    for (const s of ss) {
      out.push(s)
      if (s.kind === 'if') stmts([...s.then, ...s.otherwise])
      else if (s.kind === 'loop') stmts(s.body)
      else if (s.kind === 'try') stmts([...s.body, ...s.handlers.flat(), ...s.finalizer])
      else if (s.kind === 'decl') decl(s.decl)
    }
  }
  stmts(fileStmts(sf))
  return out
}

/** `(variable, right-hand side)` of every assignment in the file (statements and nested assignment expressions). */
export function assignmentsOf(
  sf: ParsedSyntaxFile,
): { readonly name: string; readonly rhs: Expr }[] {
  const out: { name: string; rhs: Expr }[] = []
  const all = allStmts(sf)
  for (const s of all) {
    if (s.kind === 'assign')
      for (const t of s.targets) if (t.kind === 'ident') out.push({ name: t.name, rhs: s.value })
  }
  for (const e of exprsOf(
    all.filter(s => s.kind !== 'if' && s.kind !== 'loop' && s.kind !== 'try'),
  ))
    if (e.kind === 'binary' && e.op === '=' && e.left.kind === 'ident')
      out.push({ name: e.left.name, rhs: e.right })
  return out
}

/** File-level functions (`f()`) and class methods (`$o->f()` / `C::f()`) declared in one file. */
export function functionsOf(sf: ParsedSyntaxFile): {
  readonly free: readonly Extract<Decl, { kind: 'function' }>[]
  readonly methods: readonly Extract<Decl, { kind: 'function' }>[]
} {
  const free: Extract<Decl, { kind: 'function' }>[] = []
  const methods: Extract<Decl, { kind: 'function' }>[] = []
  for (const s of allStmts(sf)) {
    if (s.kind !== 'decl') continue
    if (s.decl.kind === 'function') free.push(s.decl)
    if (s.decl.kind === 'type')
      for (const m of s.decl.members) if (m.kind === 'function') methods.push(m)
  }
  return { free, methods }
}

// ---- request-parameter dispatch ---------------------------------------------------------------------------------

const isRequestIdent = (e: Expr): boolean => e.kind === 'ident' && isRequestParamVar(e.name)

/** Direct sub-expressions in evaluation order (function literal bodies are never read). */
function kids(e: Expr): readonly Expr[] {
  switch (e.kind) {
    case 'member':
      return [e.object]
    case 'index':
      return [e.object, e.index]
    case 'call':
      return [e.callee, ...e.args.map(a => a.value)]
    case 'new':
      return e.args.map(a => a.value)
    case 'template':
      return e.parts.flatMap(p => (p.kind === 'expr' ? [p.expr] : []))
    case 'list':
      return e.items
    case 'map':
      return e.entries.flatMap(en => [en.key, en.value])
    case 'unary':
      return [e.operand]
    case 'binary':
      return [e.left, e.right]
    default:
      return []
  }
}

type ParamRead =
  | { readonly kind: 'param'; readonly name: string }
  | { readonly kind: 'none' }
  | null
/**
 * Request parameter the first request-superglobal read of `e` names: `$_GET['mode']`, or `f($_GET, 'mode', ..)` (the
 * next string argument); `null` when the read is not literal, `none` when `e` reads no request superglobal.
 */
function requestParam(e: Expr): ParamRead {
  if (e.kind === 'index' && isRequestIdent(e.object))
    return e.index.kind === 'string' ? { kind: 'param', name: e.index.value } : null
  if (isRequestIdent(e)) return null
  if (e.kind === 'call' || e.kind === 'new') {
    const args = e.args.map(a => a.value)
    const at = args.findIndex(isRequestIdent)
    if (at >= 0) {
      const lit = args.slice(at + 1).find(a => a.kind === 'string')
      return lit?.kind === 'string' ? { kind: 'param', name: lit.value } : null
    }
  }
  for (const k of kids(e)) {
    const r = requestParam(k)
    if (r === null || r.kind === 'param') return r
  }
  return { kind: 'none' }
}

/** Request parameter a dispatch subject reads (a `$v` must read the same one in every assignment), else null. */
export function paramOf(sf: ParsedSyntaxFile, subject: Expr): string | null {
  const direct = requestParam(subject)
  if (subject.kind === 'index') return direct?.kind === 'param' ? direct.name : null
  if (subject.kind !== 'ident') return null
  const params = new Set<string>()
  for (const a of assignmentsOf(sf)) {
    if (a.name !== subject.name) continue
    const r = requestParam(a.rhs)
    if (r?.kind !== 'param') return null
    params.add(r.name)
  }
  return params.size === 1 ? [...params][0]! : null
}

const isSubject = (e: Expr): boolean =>
  (e.kind === 'ident' && e.name.startsWith('$')) ||
  (e.kind === 'index' &&
    e.object.kind === 'ident' &&
    e.object.name.startsWith('$') &&
    e.index.kind === 'string')
const sameSubject = (a: Expr, b: Expr): boolean =>
  a.kind === 'ident' && b.kind === 'ident'
    ? a.name === b.name
    : a.kind === 'index' &&
      b.kind === 'index' &&
      sameSubject(a.object, b.object) &&
      a.index.kind === 'string' &&
      b.index.kind === 'string' &&
      a.index.value === b.index.value

/** `<subject> ==|=== 'v'` (either side), or an `||` of such on one subject: the subject and its label values. */
export function dispatchTest(
  test: Expr,
): { readonly subject: Expr; readonly values: string[] } | null {
  if (test.kind !== 'binary') return null
  if (test.op === '||') {
    const [l, r] = [dispatchTest(test.left), dispatchTest(test.right)]
    return l && r && sameSubject(l.subject, r.subject)
      ? { subject: l.subject, values: [...l.values, ...r.values] }
      : null
  }
  if (test.op !== '==' && test.op !== '===') return null
  const [subject, label] =
    test.right.kind === 'string' ? [test.left, test.right] : [test.right, test.left]
  return label.kind === 'string' && isSubject(subject) ? { subject, values: [label.value] } : null
}
