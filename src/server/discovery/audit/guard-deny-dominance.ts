/**
 * Strict deny / exit DOMINANCE of a guard branch over the polyglot syntax IR (`layer: discovery`; consumers
 * `cam-guard-param-bound-ir.ts`, `cam-guard-polyglot-linkage.ts`, `cam-guard-go-capability.ts`). The one shared
 * answer to "does this branch exit / deny": a branch exits (denies) only when EVERY control-flow path through it
 * exits (denies). Nested `if` / loop / `try` arms are never flattened into their parent, so `if (cond) { return 403 }`
 * inside a guard branch makes it neither exit nor deny unconditionally, and an owner pass-through `return` before a
 * deny lets the branch leave without denying.
 *
 * Deny vocabulary is the shared guard grammar only (`isDenyExit`: throwing control flow, deny-exit calls, a 401 / 403
 * literal), read outside nested function literals (a deferred closure's deny never runs on the branch's path). Loops
 * and unlowered (`Opaque`) statements never prove a deny or exit: they fail closed. Exit and deny dominance are not
 * re-implemented here: they delegate to `flow.ts` ({@link alwaysExits}, {@link alwaysDeniesDominating}).
 */
import { chainOf, isDenyExit } from './cam-guard-polyglot-grammar.ts'
import {
  alwaysDeniesDominating,
  alwaysExits,
  type TerminalCallPredicate,
  walkStmts,
} from '../syntax/flow.ts'
import type { Expr, Stmt } from '../syntax/polyglot-ir.ts'

export type ReturnStmt = Extract<Stmt, { kind: 'return' }>
/** Caller vocabulary widening which `return` values deny (a non-nil Go error value), beyond a deny-only signal. */
export type DenyingReturn = (r: ReturnStmt) => boolean

/** Expressions of `e` (pre-order) outside every nested function literal body. */
function shallowExprs(e: Expr): Expr[] {
  const all: Expr[] = []
  walkStmts([{ kind: 'expr', expr: e, span: e.span }], {
    expr: x => void all.push(x),
    decl: () => undefined,
  })
  const funcs = all.filter(x => x.kind === 'func')
  const inside = (x: Expr): boolean =>
    funcs.some(
      f =>
        f !== x && f.span.startOffset <= x.span.startOffset && x.span.endOffset <= f.span.endOffset,
    )
  return all.filter(x => !inside(x))
}

/** A deny-only signal in `e`: a deny-exit call (`abort(..)`, `http.Error(..)`) or a 401 / 403 literal. */
const carriesDeny = (e: Expr): boolean =>
  shallowExprs(e).some(x =>
    x.kind === 'call'
      ? isDenyExit(chainOf(x.callee) ?? '')
      : x.kind === 'number' && isDenyExit(x.raw),
  )
const denyCall: TerminalCallPredicate = c => carriesDeny(c)
/** A `return` whose value carries a deny-only signal (`return abort(403)`, `return 403`). */
const deniesOnlyReturn: DenyingReturn = r => r.value !== null && carriesDeny(r.value)

/**
 * EVERY path through `ss` leaves it: a `return` / `throw`, a `terminal` call, an `if` whose arms both exit, or a `try`
 * per {@link alwaysExits}. `terminal` is the caller's call vocabulary (`() => false`: only structural exits count).
 */
export const exitsOnEveryPath = (ss: readonly Stmt[], terminal: TerminalCallPredicate): boolean =>
  alwaysExits(ss, terminal)

/** EVERY path through a guard branch exits, a deny-exit call ({@link isDenyExit}) counting as an exit. */
export const armExits = (ss: readonly Stmt[]): boolean => exitsOnEveryPath(ss, denyCall)

/**
 * EVERY path through `ss` reaches a deny, and nothing leaves the arm first: delegated verbatim to the one strict
 * primitive {@link alwaysDeniesDominating} (`flow.ts`; a `throw`, a deny-exit call, the arm's own straight-line
 * `return`, or an `if` whose fully lowered test heads two denying arms; every nested `return`, loop, `try` or
 * unlowered statement / expression before the deny fails closed). The dominating deny exit is then narrowed, never
 * widened: when it is that straight-line `return`, its value must carry a deny-only signal or satisfy the caller's
 * `returnDenies` vocabulary (a bare `return` may be the success path).
 */
export function armDenies(ss: readonly Stmt[], returnDenies: DenyingReturn): boolean {
  // The first top-level statement whose prefix already dominates is exactly `alwaysDeniesDominating`'s deny exit.
  const exit = ss.find((_, i) => alwaysDeniesDominating(ss.slice(0, i + 1), denyCall))
  return (
    exit !== undefined && (exit.kind !== 'return' || deniesOnlyReturn(exit) || returnDenies(exit))
  )
}

/**
 * SOME path through `ss` reaches a `return` before any deny ({@link armDenies} vocabulary, deny-only returns):
 * the branch may hand control back without denying, so it bypasses a later guard. An unlowered statement may hide one
 * (fail closed: it bypasses); a statement every path of which denies ends the walk.
 */
export function returnsWithoutDenying(ss: readonly Stmt[]): boolean {
  for (const s of ss) {
    if (armDenies([s], () => false)) return false
    if (stmtMayReturn(s)) return true
  }
  return false
}

function stmtMayReturn(s: Stmt): boolean {
  switch (s.kind) {
    case 'return':
      return !deniesOnlyReturn(s)
    case 'if':
      return returnsWithoutDenying(s.then) || returnsWithoutDenying(s.otherwise)
    case 'loop':
      return returnsWithoutDenying(s.body)
    case 'try':
      return [s.body, ...s.handlers, s.finalizer].some(returnsWithoutDenying)
    case 'opaque':
      return true
    case 'expr':
    case 'assign':
    case 'decl':
    case 'throw':
      return false
    default:
      return assertNever(s)
  }
}

function assertNever(value: never): never {
  throw new Error(`unhandled polyglot IR statement: ${JSON.stringify(value)}`)
}
