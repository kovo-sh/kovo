/**
 * Parameter-bound role-check verification over the polyglot Tree-sitter syntax IR (`layer: discovery`; consumer
 * `cam-guard-polyglot-linkage.ts`): a role literal passed to an in-repo callable binds the parameter at its position, and
 * that parameter must reach a single-role check with a live deny exit. Structure only (no callee, decorator or table
 * name is ever read):
 *
 *   - Every use of the bound parameter (an identifier read; interpolated-string reads are message text) is the sole
 *     parameter read of ONE check: an equality against a principal value (`u.role == role`), a rank-ordered comparison
 *     of the principal against the parameter through ONE table (`RANK[u["role"]] < RANK[role]`; only the strict floor
 *     polarity, so the literal itself is admitted), or a forwarding hop: the parameter handed to another unique in-repo
 *     callable of the same language that verifies recursively (an asserting statement call `_require(u, role)`, a
 *     negated predicate `if not policy.permits(u, role):`, or a returned predicate `return check(u, role)`). Cycles end
 *     on the active path; unresolvable hops reject. Negated comparisons are Ruby `unless` only.
 *   - A closure factory (`def require(role): def dep(..): <guard> ... return dep`) guards in its sole returned closure.
 *   - Every check DOMINATES its scope: a top-level statement of the guarding body, or of a closure it returns (`return
 *     func(..) {..}`, `return wrap(func(..) {..})`); never under a branch / loop / try / `elif` / `else` arm.
 *   - Fail closed: an unparsed file binds nothing; a parse-error region overlapping the callable, any unlowered
 *     (`Opaque`) statement in it (a Go `switch` / `select`, Python `match`, Ruby `case`, Java `switch`: an exit before
 *     the check no IR read sees) or an `Opaque` expression whose source names the parameter rejects, a nested scope
 *     rebinding the parameter rejects, and the check lines still pass the shared structural single-role deny
 *     verification ({@link verifyDefinition}). Unlowered regions surface as {@link LoweredIrResult} `opaque_blocked`
 *     ({@link loweredWithin}, {@link loweredCallable}), so no walk reads past one without narrowing.
 */
import { bareName, verifyDefinition } from './cam-guard-param-bound.ts'
import { wordsOf } from './cam-guard-polyglot-grammar.ts'
import { returnsWithoutDenying } from './guard-deny-dominance.ts'
import type { PolicyRule } from './policy-model-extractor.ts'
import { walkStmts } from '../syntax/flow.ts'
import {
  andThenLoweredIr,
  loweredComplete,
  loweredOpaqueBlocked,
  type LoweredIrResult,
  mapLoweredIr,
  type OpaqueSpan,
  unwrapLoweredOrFailClosed,
} from '../syntax/lowered-ir-result.ts'
import type { Decl, Expr, Opaque, Param, ParsedSyntaxFile, Stmt } from '../syntax/polyglot-ir.ts'

// ---- shared syntax IR queries (an unparsed file answers nothing: fail closed) ---------------------------------------

export type Call = Extract<Expr, { kind: 'call' }>
export type FnDecl = Extract<Decl, { kind: 'function' }>
/** One callable scope (a function declaration, receiver first, or a function literal): head line, own statements. */
export interface Scope {
  readonly line: number
  readonly params: readonly Param[]
  readonly body: readonly Stmt[]
}
export const NEGATIONS: ReadonlySet<string> = new Set(['!', 'not'])
const CONNECTIVES: ReadonlySet<string> = new Set(['&&', '||', 'and', 'or'])

/** Every expression of `stmts` (function literal and local declaration bodies included), pre-order. */
export function exprsOf(stmts: readonly Stmt[]): Expr[] {
  const out: Expr[] = []
  walkStmts(stmts, { expr: e => out.push(e), decl: () => undefined })
  return out
}
export const exprStmt = (e: Expr): Stmt => ({ kind: 'expr', expr: e, span: e.span })
export const declStmt = (decl: Decl): Stmt => ({ kind: 'decl', decl, span: decl.span })
export const fileStmts = (sf: ParsedSyntaxFile): Stmt[] => [
  ...sf.decls.map(declStmt),
  ...sf.topLevel,
]
/** Every function declaration and callable scope nested in `stmts`. */
export function scopesOf(stmts: readonly Stmt[]): { fns: FnDecl[]; scopes: Scope[] } {
  const fns: FnDecl[] = [],
    scopes: Scope[] = []
  walkStmts(stmts, {
    expr: e => void (e.kind === 'func' && scopes.push({ ...e, line: e.span.startLine })),
    decl: d => {
      if (d.kind !== 'function') return
      fns.push(d)
      const params = d.receiver ? [d.receiver, ...d.params] : d.params
      scopes.push({ line: d.span.startLine, params, body: d.body ?? [] })
    },
  })
  return { fns, scopes }
}
/** Statements of `stmts` and of their nested `if` / loop / `try` arms (never entering a nested scope). */
export const blockStmts = (stmts: readonly Stmt[]): Stmt[] =>
  stmts.flatMap(s => [
    s,
    ...blockStmts(
      s.kind === 'if'
        ? [...s.then, ...s.otherwise]
        : s.kind === 'loop'
          ? s.body
          : s.kind === 'try'
            ? [...s.body, ...s.handlers.flat(), ...s.finalizer]
            : [],
    ),
  ])
/**
 * Unlowered regions of `stmts` (fail closed): every `Opaque` statement and declaration at any depth (`if` / loop / `try`
 * arms, nested callable scopes, local and member declarations). An unlowered `switch` / `select` / `match` / `case`, a
 * tree-sitter `ERROR` subtree or an unmapped statement may hold a guard, an exit or a continuation call no IR read sees.
 */
export function opaqueStmtsOf(stmts: readonly Stmt[]): Opaque[] {
  const out: Opaque[] = []
  for (const s of [stmts, ...scopesOf(stmts).scopes.map(x => x.body)].flatMap(blockStmts))
    if (s.kind === 'opaque') out.push(s)
  walkStmts(stmts, { expr: () => undefined, decl: d => void (d.kind === 'opaque' && out.push(d)) })
  return out
}
/**
 * `stmts` across lines `from..to` (fail closed): `opaque_blocked` when an unlowered region of `stmts`
 * ({@link opaqueStmtsOf}) or a parse error of `sf` overlaps them, else `stmts` complete. A region strictly outside the
 * lines (an unlowered statement after a denying guard) never blocks.
 */
export function loweredWithin(
  sf: ParsedSyntaxFile,
  stmts: readonly Stmt[],
  from: number,
  to: number,
): LoweredIrResult<readonly Stmt[]> {
  const regions: OpaqueSpan[] = [
    ...opaqueStmtsOf(stmts).map(o => ({ grammarType: o.grammarType, span: o.span })),
    ...sf.errorSpans.map(span => ({ grammarType: 'ERROR', span })),
  ]
  const [first, ...rest] = regions.filter(o => o.span.startLine <= to && from <= o.span.endLine)
  return first
    ? loweredOpaqueBlocked([first, ...rest], `unlowered region within lines ${from}..${to}`)
    : loweredComplete(stmts)
}
/** Every expression of `stmts` ({@link exprsOf}), `opaque_blocked` on any unlowered expression among them. */
function loweredExprsOf(stmts: readonly Stmt[]): LoweredIrResult<readonly Expr[]> {
  const exprs = exprsOf(stmts)
  const [first, ...rest] = exprs.flatMap(e =>
    e.kind === 'opaque' ? [{ grammarType: e.grammarType, span: e.span }] : [],
  )
  return first
    ? loweredOpaqueBlocked([first, ...rest], 'unlowered expression')
    : loweredComplete(exprs)
}
/**
 * The guard statements `own` of lines `from..to` of `stmts`: `opaque_blocked` when an unlowered region or parse error
 * overlaps the lines ({@link loweredWithin}) or an unlowered expression sits in `own` (it may hold the guard itself).
 */
export const loweredGuardOf = (
  sf: ParsedSyntaxFile,
  stmts: readonly Stmt[],
  from: number,
  to: number,
  own: readonly Stmt[],
): LoweredIrResult<readonly Expr[]> =>
  andThenLoweredIr(loweredWithin(sf, stmts, from, to), () => loweredExprsOf(own))
/** True when an `Opaque` expression of `exprs` spells `name` as a word of its source text (a read no IR walk sees). */
export function opaqueNames(
  lines: readonly string[],
  exprs: readonly Expr[],
  name: string,
): boolean {
  const opaque = exprs.filter(e => e.kind === 'opaque')
  const text = opaque.length > 0 ? lines.join('\n') : ''
  return opaque.some(n => wordsOf(text.slice(n.span.startOffset, n.span.endOffset)).includes(name))
}
/** The called name (`f(..)`, `o.f(..)`, `\ns\f(..)`), else null. */
export const calleeName = (c: Call): string | null =>
  c.callee.kind === 'ident'
    ? c.callee.name.split('\\').at(-1)!
    : c.callee.kind === 'member'
      ? c.callee.property
      : null
/** A callee spelled as identifiers only (`Pred`, `recv.Pred`, `a.b.Pred`). */
export const identChain = (e: Expr): boolean =>
  e.kind === 'ident' || (e.kind === 'member' && identChain(e.object))
/** One flat argument list: no nested call / constructor / function literal in any argument. */
export const flatArgs = (c: Call): boolean =>
  exprsOf(c.args.map(a => exprStmt(a.value))).every(
    e => e.kind !== 'call' && e.kind !== 'new' && e.kind !== 'func',
  )
export const hasConnective = (e: Expr): boolean =>
  exprsOf([exprStmt(e)]).some(x => x.kind === 'binary' && CONNECTIVES.has(x.op))
/** References spelling `name` in `stmts` (identifiers and member names, as a word reading would), any depth. */
export const refsOf = (stmts: readonly Stmt[], name: string): Expr[] =>
  exprsOf(stmts).filter(
    e => (e.kind === 'ident' && e.name === name) || (e.kind === 'member' && e.property === name),
  )
/** Every statement of the file: module level and each callable scope, with their `if` / loop / `try` arms. */
export const stmtsOf = (sf: ParsedSyntaxFile): Stmt[] =>
  [fileStmts(sf), ...scopesOf(fileStmts(sf)).scopes.map(s => s.body)].flatMap(b => blockStmts(b))
/** A condition holding any negation (`!`, `not`, `unless`, `!=`, `not in`): it is not an un-negated role test. */
export const negates = (e: Expr): boolean =>
  exprsOf([exprStmt(e)]).some(
    x =>
      (x.kind === 'unary' && NEGATIONS.has(x.op)) ||
      (x.kind === 'binary' && (x.op.includes('!') || x.op.split(' ').includes('not'))),
  )
const armsOf = (s: Stmt): (readonly Stmt[])[] =>
  s.kind === 'if'
    ? [s.then, s.otherwise]
    : s.kind === 'loop'
      ? [s.body]
      : s.kind === 'try'
        ? [s.body, ...s.handlers, s.finalizer]
        : []
const covers = (s: Stmt, line: number): boolean =>
  s.span.startLine <= line && line <= s.span.endLine
/**
 * True when the innermost callable scope holding line `guard` may complete without running it (the guard does not
 * strictly dominate the scope): on the block path down to the guard statement, a statement before it has some path
 * that `return`s before any deny ({@link returnsWithoutDenying}: a nested deny never covers a sibling pass-through
 * `return`), or the guard sits in a conditional arm (`if` / `elif` / `else`, loop body, `try` handler / finalizer, or
 * the body of a `try` with handlers that may swallow its deny). Only a handler-free `try` body (`with`, resources,
 * `try .. finally`) is entered; every other arm shape the IR lowers is a path that skips the guard.
 */
export function exitsBefore(sf: ParsedSyntaxFile, guard: number): boolean {
  const scope = scopesOf(fileStmts(sf))
    .scopes.filter(s => s.body.some(x => covers(x, guard)))
    .sort((a, b) => b.line - a.line)[0]
  return scope !== undefined && skipsGuard(scope.body, guard)
}
/** Some path through `ss` (a block holding line `guard`) leaves or completes without running the guard statement. */
function skipsGuard(ss: readonly Stmt[], guard: number): boolean {
  const at = ss.findIndex(s => covers(s, guard))
  if (at < 0 || returnsWithoutDenying(ss.slice(0, at))) return true
  const s = ss[at]!
  const arm = armsOf(s).find(a => a.some(x => covers(x, guard)))
  if (s.span.startLine === guard || arm === undefined) return false
  const entered = s.kind === 'try' && s.handlers.length === 0 && arm === s.body
  return !entered || skipsGuard(arm, guard)
}
/** The root identifier of a callee / value chain (`a.b.c` -> `a`), else null. */
export const rootOf = (e: Expr): string | null =>
  e.kind === 'ident'
    ? e.name
    : e.kind === 'member'
      ? rootOf(e.object)
      : e.kind === 'call'
        ? rootOf(e.callee)
        : null

/** The function or type declaration named `name` (`?` / `!` suffix folded) on `line`, else null. */
export function declaredAt(sf: ParsedSyntaxFile, line: number, name: string): Decl | null {
  let found: Decl | null = null
  walkStmts(fileStmts(sf), {
    expr: () => undefined,
    decl: d => {
      const named = (d.kind === 'function' || d.kind === 'type') && d.nameSpan.startLine === line
      if (found === null && named && bareName(d.name) === name) found = d
    },
  })
  return found
}

// ---- parameter-bound verification -----------------------------------------------------------------------------

/** One forwarding hop's resolution target: an in-repo callable declaration and the syntax IR it was read from. */
export interface ResolvedCallable {
  readonly file: string
  /** The declaration's name line. */
  readonly line: number
  readonly lines: readonly string[]
  readonly fn: FnDecl
  readonly sf: ParsedSyntaxFile
}
/** The parameter position a role literal binds and the literal's opaque role. */
export interface RoleArg {
  readonly argIndex: number
  readonly role: string
}
/**
 * Forwarding-hop resolution of one language: the unique in-repo callable `name` (`null`: none in repo; `undefined`:
 * ambiguous or unparsed), and the callables on the active verification path (`file:line`, cycle-safe).
 */
export interface ParamFlow {
  readonly lookup: (name: string) => ResolvedCallable | null | undefined
  readonly active: Set<string>
}
type CheckForm = 'asserts' | 'predicate'
type ParamBoundCheck =
  | { readonly kind: 'verified'; readonly form: CheckForm; readonly line: number }
  | { readonly kind: 'rejected' }
const PARAM_REJECTED: ParamBoundCheck = { kind: 'rejected' }

/** One check of the bound parameter: its statement line, form, and whether it is an asserting statement call. */
interface ParamCheck {
  readonly line: number
  readonly form: CheckForm
  readonly asserted: boolean
}
/** The verification inputs every form reads: the parameter, the literal's role, the language, the hop resolver. */
interface Binding {
  readonly ref: string
  readonly role: string
  readonly language: PolicyRule['language']
  readonly flow: ParamFlow
}

/** Identifier reads of `ref` in `stmts` (any depth), never inside an interpolated string (message text). */
function refUses(stmts: readonly Stmt[], ref: string): Expr[] {
  const all = exprsOf(stmts)
  const parts = all.flatMap(e =>
    e.kind === 'template'
      ? e.parts.flatMap(p => (p.kind === 'expr' ? [exprStmt(p.expr)] : []))
      : [],
  )
  const message = new Set(exprsOf(parts))
  return all.filter(e => e.kind === 'ident' && e.name === ref && !message.has(e))
}

/** An identifier / member chain whose links may be flat calls (`u`, `UserFrom(r).Role`, `self.user.role`). */
const valueChain = (e: Expr): boolean =>
  e.kind === 'ident' ||
  (e.kind === 'member' && valueChain(e.object)) ||
  (e.kind === 'call' && flatArgs(e) && valueChain(e.callee))
/** A principal value operand: a member read or flat call (`u.role`, `$u->role`, `RoleOf(r)`), never a bare local. */
const principal = (e: Expr): boolean => (e.kind === 'member' || e.kind === 'call') && valueChain(e)
/** A subscripted principal read (`user["role"]`, `$u['role']`) or a principal value. */
const principalKey = (e: Expr): boolean =>
  principal(e) ||
  (e.kind === 'index' &&
    (e.object.kind === 'ident' || principalKey(e.object)) &&
    (e.index.kind === 'string' || e.index.kind === 'symbol' || e.index.kind === 'number'))
const isRef = (e: Expr, ref: string): boolean => e.kind === 'ident' && e.name === ref

/** An equality or inequality of a principal value against `ref` (either side): `eq` / `ne`, else null. */
function comparison(e: Expr, ref: string): 'eq' | 'ne' | null {
  if (e.kind !== 'binary') return null
  const eq = e.op === '==' || e.op === '===',
    ne = e.op === '!=' || e.op === '!=='
  const other = isRef(e.left, ref) ? e.right : isRef(e.right, ref) ? e.left : null
  if ((!eq && !ne) || other === null || !principal(other)) return null
  return eq ? 'eq' : 'ne'
}

/** Structural key of a table operand (`RANK`, `self.ranks`, `$this->ranks`), else null. */
const tableKey = (e: Expr): string | null =>
  e.kind === 'ident'
    ? e.name
    : e.kind === 'member' && tableKey(e.object) !== null
      ? `${tableKey(e.object)}.${e.property}`
      : null
/** One table lookup `T[key]` / `T.get(key[, default])`: table key and lookup key. */
function lookup(e: Expr): { readonly table: string; readonly key: Expr } | null {
  if (e.kind === 'index') {
    const table = tableKey(e.object)
    return table === null ? null : { table, key: e.index }
  }
  const getter = e.kind === 'call' && e.callee.kind === 'member' ? e.callee : null
  const args = e.kind === 'call' ? e.args : []
  const flat = args.every(a => a.name === null && !a.spread)
  const table = getter?.property === 'get' ? tableKey(getter.object) : null
  return table !== null && flat && (args.length === 1 || args.length === 2)
    ? { table, key: args[0]!.value }
    : null
}
const FLIP: Readonly<Record<string, string>> = { '<': '>', '>': '<', '<=': '>=', '>=': '<=' }
/** One rank-ordered comparison through ONE table, normalized to `principal <op> floor`, else null. */
function rankOrder(e: Expr, ref: string): string | null {
  if (e.kind !== 'binary' || FLIP[e.op] === undefined) return null
  const l = lookup(e.left),
    r = lookup(e.right)
  if (!l || !r || l.table !== r.table) return null
  if (isRef(r.key, ref) && principalKey(l.key)) return e.op
  return isRef(l.key, ref) && principalKey(r.key) ? FLIP[e.op]! : null
}

/** A sole flat call forwarding `ref` to a unique in-repo callable: the callee's verified form, else null. */
function forwarded(e: Expr, b: Binding): CheckForm | null {
  const call = e.kind === 'unary' && e.op === 'await' ? e.operand : e
  if (call.kind !== 'call' || !flatArgs(call) || !valueChain(call.callee)) return null
  const argIndex = call.args.findIndex(a => a.name === null && !a.spread && isRef(a.value, b.ref))
  const name = calleeName(call)
  const callee = argIndex < 0 || name === null ? null : b.flow.lookup(bareName(name))
  if (!callee) return null
  const memberCall = call.callee.kind === 'member'
  const v = verifyParamBound(callee, { argIndex, role: b.role }, b.language, memberCall, b.flow)
  return v.kind === 'verified' ? v.form : null
}

/** The form one dominating statement's single parameter read contributes, else null (any other use rejects). */
function checkForm(s: Stmt, e: Expr, last: boolean, b: Binding): CheckForm | null {
  if (s.kind === 'return') {
    const value = comparison(e, b.ref) === 'eq' || rankOrder(e, b.ref) === '>='
    return value || forwarded(e, b) === 'predicate' ? 'predicate' : null
  }
  if (s.kind === 'expr') {
    if (forwarded(e, b) === 'asserts') return 'asserts'
    // Ruby's implicit return: the guarding body's last expression, an equality only.
    return b.language === 'ruby' && last && comparison(e, b.ref) === 'eq' ? 'predicate' : null
  }
  if (s.kind !== 'if') return null
  const negated = e.kind === 'unary' && NEGATIONS.has(e.op)
  const cond = e.kind === 'unary' && negated ? e.operand : e
  if (negated && forwarded(cond, b) === 'predicate') return 'asserts'
  if (negated && b.language !== 'ruby') return null // only Ruby `unless` negates a comparison
  const cmp = comparison(cond, b.ref),
    rank = rankOrder(cond, b.ref)
  const mismatch = negated ? cmp === 'eq' || rank === '>=' : cmp === 'ne' || rank === '<'
  return mismatch ? 'asserts' : null
}

/** Statements that run whenever the scope runs: its top-level statements and those of a closure it returns. */
function dominating(body: readonly Stmt[]): Stmt[] {
  return body.flatMap(s => {
    const v = s.kind === 'return' ? s.value : null
    const args = v?.kind === 'call' ? v.args.map(a => a.value) : []
    const lits = v?.kind === 'func' ? [v] : args.filter(a => a.kind === 'func')
    const lit = lits.length === 1 ? lits[0]! : null
    return [s, ...(lit?.kind === 'func' ? dominating(lit.body) : [])]
  })
}

/** The sole closure a factory body returns (`def dep(..): ...` + `return dep`, nothing else), else null. */
function closureOf(fn: FnDecl): FnDecl | null {
  const [def, ret, ...rest] = fn.body ?? []
  const inner = def?.kind === 'decl' && def.decl.kind === 'function' ? def.decl : null
  const named = ret?.kind === 'return' && ret.value?.kind === 'ident' ? ret.value.name : null
  return inner && rest.length === 0 && named === inner.name ? inner : null
}

/**
 * Callable `c` through line `to` (its end by default), `opaque_blocked` when an unlowered statement
 * ({@link opaqueStmtsOf}) or a parse-error region overlaps it ({@link loweredWithin}).
 */
export const loweredCallable = (
  c: ResolvedCallable,
  to: number = c.fn.span.endLine,
): LoweredIrResult<ResolvedCallable> =>
  mapLoweredIr(loweredWithin(c.sf, [declStmt(c.fn)], c.fn.span.startLine, to), () => c)

/** True when a Python method's explicit receiver shifts the positional arguments (any enclosing type). */
function isMethod(sf: ParsedSyntaxFile, fn: FnDecl): boolean {
  let member = false
  walkStmts(fileStmts(sf), {
    expr: () => undefined,
    decl: d => void (d.kind === 'type' && d.members.includes(fn) && (member = true)),
  })
  return member
}

/** The bound parameter's name: positional, never after or at a variadic / splat / block parameter. */
function boundParam(target: ResolvedCallable, at: number): string | null {
  const params = target.fn.params.slice(0, at + 1)
  if (params.length <= at) return null
  const text = target.lines.join('\n')
  const src = (p: Param): string => text.slice(p.span.startOffset, p.span.endOffset).trim()
  const splat = (p: Param): boolean =>
    src(p).startsWith('*') || src(p).startsWith('&') || src(p).includes('...')
  return params.some(splat) ? null : params[at]!.name
}

/**
 * Parameter-bound definition (`func Check(r *http.Request, role string)` called with `"admin"`): the literal binds to
 * the parameter at its position, every use of that parameter is one dominating single-role check of one polarity (see
 * the module doc), and the guarding body passes the structural single-role deny verification.
 */
export function verifyParamBound(
  target: ResolvedCallable,
  call: RoleArg,
  language: PolicyRule['language'],
  memberCall: boolean,
  flow: ParamFlow,
): ParamBoundCheck {
  const key = `${target.file}:${target.line}`
  if (flow.active.has(key) || call.argIndex < 0) return PARAM_REJECTED
  flow.active.add(key)
  try {
    // An unlowered statement or parse error in the callable may exit before the check no IR read sees.
    const lowered = unwrapLoweredOrFailClosed(loweredCallable(target), null)
    if (lowered === null) return PARAM_REJECTED
    const { fn, sf, lines } = lowered
    // A Python method's explicit receiver shifts every positional argument: bound only through a member call.
    const method = language === 'python' && isMethod(sf, fn)
    if (method && (!memberCall || fn.annotations.some(a => a.name === 'staticmethod')))
      return PARAM_REJECTED
    const ref = boundParam(target, call.argIndex + (method ? 1 : 0))
    const nested = scopesOf(fn.body ?? []).scopes
    if (ref === null || nested.some(s => s.params.some(p => p.name === ref))) return PARAM_REJECTED
    if (opaqueNames(lines, exprsOf([declStmt(fn)]), ref)) return PARAM_REJECTED
    const guard = closureOf(fn) ?? fn
    const b: Binding = { ref, role: call.role, language, flow }
    const uses = new Set(refUses([declStmt(fn)], ref))
    const checks: ParamCheck[] = []
    const lastStmt = (guard.body ?? []).at(-1)
    for (const s of dominating(guard.body ?? [])) {
      const e =
        s.kind === 'if' ? s.test : s.kind === 'return' ? s.value : s.kind === 'expr' ? s.expr : null
      if (e === null || exprsOf([exprStmt(e)]).some(x => x.kind === 'func')) continue
      const own = refUses([exprStmt(e)], ref)
      if (own.length === 0) continue
      const form = own.length === 1 ? checkForm(s, e, s === lastStmt, b) : null
      if (form === null) return PARAM_REJECTED
      for (const u of own) uses.delete(u)
      checks.push({
        line: s.span.startLine,
        form,
        asserted: s.kind === 'expr' && form === 'asserts',
      })
    }
    // Every read is one dominating check (a read under a branch / loop / try / else arm, or rebound, rejects).
    const form = checks[0]?.form
    if (!form || uses.size > 0 || checks.some(c => c.form !== form)) return PARAM_REJECTED
    const rules = checks.map(c => ({ line: c.line, role: call.role, language }))
    const asserted = new Set(checks.filter(c => c.asserted).map(c => c.line))
    const def = { symbol: bareName(guard.name), rules }
    const v = verifyDefinition(def, lines, r => r === call.role, asserted)
    return v.kind === 'verified' ? { kind: 'verified', form, line: v.line } : PARAM_REJECTED
  } finally {
    flow.active.delete(key)
  }
}
