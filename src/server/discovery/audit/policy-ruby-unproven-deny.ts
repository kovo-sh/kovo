/**
 * Unproven halting-deny detection for Rails `before_action` filter bodies, read from the Ruby syntax IR (framework
 * grammar only, no vocabulary), plus the IR walks the Rails controller binder shares.
 *
 * A filter that halts the chain (the caller's halting test) is a restriction unless every condition in its body is a
 * bare value-existence test (`unless current_user`, `unless @record`), which only establishes an identity or a loaded
 * record. Any other halting shape (an opaque helper predicate, a comparison, a block-form deny, a `return if <c>` admit
 * before an unconditional halt) restricts the request in a way the role grammar may not reduce to a literal role: an
 * unproven guard, so the action is never published as cleanly unguarded (fail closed). A statement the IR keeps
 * `Opaque` (e.g. a `case`) that may halt is an unknown condition: unproven too.
 */
import type { Expr, Opaque, Stmt } from '../syntax/polyglot-ir.ts'

/** Statement grammar supplied by the Rails route binder (kept there so this module stays vocabulary-free). */
export interface RubyStatementGrammar {
  /** Does one statement halt the filter chain (`head ...`, `return render ...`, `raise ...`)? */
  readonly halts: (s: Stmt) => boolean
  /** Could an `Opaque` statement (structure the IR does not model) halt the filter chain? */
  readonly opaqueHalts: (o: Opaque) => boolean
  /** Name of a receiver-less method call / bare method read (`helper`, `helper!(x)`), else `null`. */
  readonly callName: (e: Expr) => string | null
}

/** Direct child expressions of one expression, in source order. */
function childExprs(e: Expr): readonly Expr[] {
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
      return e.entries.flatMap(m => [m.key, m.value])
    case 'unary':
      return [e.operand]
    case 'binary':
      return [e.left, e.right]
    default:
      return []
  }
}
/** Child statement lists of one statement (branches, loop / try bodies), in source order. */
function childStmts(s: Stmt): readonly (readonly Stmt[])[] {
  switch (s.kind) {
    case 'if':
      return [s.then, s.otherwise]
    case 'loop':
      return [s.body]
    case 'try':
      return [s.body, ...s.handlers, s.finalizer]
    default:
      return []
  }
}
/** Expressions a statement evaluates directly (not those of its nested statements). */
function ownExprs(s: Stmt): readonly Expr[] {
  switch (s.kind) {
    case 'expr':
      return [s.expr]
    case 'assign':
      return [...s.targets, s.value]
    case 'return':
    case 'throw':
      return s.value ? [s.value] : []
    case 'if':
      return [s.test]
    case 'loop':
      return s.head ? [s.head] : []
    default:
      return []
  }
}
/** Expression a statement leads with (`helper`, `return helper?`, an opaque bare `helper!` call), else `null`. */
export function stmtExpr(s: Stmt): Expr | null {
  return s.kind === 'expr' ? s.expr : s.kind === 'return' ? s.value : s.kind === 'opaque' ? s : null
}
/** Every expression in `e` (pre-order), without descending into closure bodies. */
export function exprTree(e: Expr): Expr[] {
  return [e, ...childExprs(e).flatMap(exprTree)]
}
/** Every statement of a body (pre-order), descending into branches, loops, `rescue` bodies, and block closures. */
export function flatStmts(body: readonly Stmt[]): Stmt[] {
  return body.flatMap(s => [
    s,
    ...childStmts(s).flatMap(flatStmts),
    ...ownExprs(s)
      .flatMap(exprTree)
      .flatMap(e => (e.kind === 'func' ? flatStmts(e.body) : [])),
  ])
}
/** Every expression a body evaluates, in source order (closure bodies included). */
export function flatExprs(body: readonly Stmt[]): Expr[] {
  return flatStmts(body).flatMap(s => ownExprs(s).flatMap(exprTree))
}

const isLowerStart = (c: number): boolean => (c >= 97 && c <= 122) || c === 95
const isWordCode = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || isLowerStart(c)
/** Optionally negated local / `@ivar` / zero-arg value read: no call arguments, predicate suffix, receiver, or operator. */
function isExistence(e: Expr): boolean {
  if (e.kind === 'unary' && (e.op === '!' || e.op === 'not')) return isExistence(e.operand)
  if (e.kind !== 'ident') return false
  const name = e.name.startsWith('@@')
    ? e.name.slice(2)
    : e.name.startsWith('@')
      ? e.name.slice(1)
      : e.name
  return (
    name.length > 0 &&
    isLowerStart(name.charCodeAt(0)) &&
    [...name].every(ch => isWordCode(ch.charCodeAt(0)))
  )
}

/** Does a filter body halt the chain under anything other than bare value-existence conditions? */
export function unprovenHaltingDeny(body: readonly Stmt[], g: RubyStatementGrammar): boolean {
  const all = flatStmts(body)
  // An opaque statement that may halt hides its condition: never read as an existence-only deny.
  if (all.some(s => s.kind === 'opaque' && g.opaqueHalts(s))) return true
  if (!all.some(g.halts)) return false
  const conds = all.flatMap(s =>
    s.kind === 'if' ? [s.test] : s.kind === 'loop' && s.head ? [s.head] : [],
  )
  // No condition at all: an unconditional halt (deny-all / rescue path) is still a restriction.
  return conds.length === 0 || !conds.every(isExistence)
}

/** Method names a body calls receiver-less (`helper`, `helper!(x)`, `return helper?`): candidates for an in-chain hop. */
export function leadingCalls(body: readonly Stmt[], g: RubyStatementGrammar): string[] {
  return [
    ...new Set(
      flatStmts(body).flatMap(s => {
        const e = stmtExpr(s)
        const name = e ? g.callName(e) : null
        return name === null ? [] : [name]
      }),
    ),
  ]
}

/** Maximal method-name words of a source text (`[A-Za-z0-9_]+` plus a trailing `?` / `!`), in order. */
export function methodWords(text: string): string[] {
  const out: string[] = []
  let cur = ''
  for (const ch of text) {
    const c = ch.charCodeAt(0)
    if (isWordCode(c)) cur += ch
    else if (cur && (ch === '?' || ch === '!')) {
      out.push(cur + ch)
      cur = ''
    } else if (cur) {
      out.push(cur)
      cur = ''
    }
  }
  if (cur) out.push(cur)
  return out
}
