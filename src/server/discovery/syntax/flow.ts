/**
 * Pure flow algorithms over the polyglot syntax IR (C61 Wave 1b): no grammar, no worker, no I/O — plain `Stmt` /
 * `Expr` values in, plain answers out. Exit forms the IR spells as ordinary calls (a language's process-exit or
 * panic builtin) are recognized only through the caller-supplied `TerminalCallPredicate`; this module carries no
 * framework, library, or authorization vocabulary.
 *
 * Every answer is fail-closed: an `Opaque` statement never proves an exit (so it never makes a branch a guard).
 */
import type { ConstFact, ConstValue, Decl, Expr, Stmt } from './polyglot-ir.ts'

export type CallExpr = Extract<Expr, { kind: 'call' }>
/** Caller vocabulary: true when this call never returns (exit / panic / abort builtins of the caller's language). */
export type TerminalCallPredicate = (call: CallExpr) => boolean

// ---- IR walking -----------------------------------------------------------------------------------------------

/** Visits every expression (pre-order, nested function bodies included) and every declaration reachable from IR. */
export interface IrVisitor {
  readonly expr: (e: Expr) => void
  readonly decl: (d: Decl) => void
}

export function walkStmts(stmts: readonly Stmt[], v: IrVisitor): void {
  for (const s of stmts) walkStmt(s, v)
}

function walkStmt(s: Stmt, v: IrVisitor): void {
  switch (s.kind) {
    case 'expr':
      return walkExpr(s.expr, v)
    case 'assign':
      for (const t of s.targets) walkExpr(t, v)
      return walkExpr(s.value, v)
    case 'return':
    case 'throw':
      return s.value === null ? undefined : walkExpr(s.value, v)
    case 'if':
      walkExpr(s.test, v)
      walkStmts(s.then, v)
      return walkStmts(s.otherwise, v)
    case 'loop':
      if (s.head !== null) walkExpr(s.head, v)
      return walkStmts(s.body, v)
    case 'try':
      walkStmts(s.body, v)
      for (const h of s.handlers) walkStmts(h, v)
      return walkStmts(s.finalizer, v)
    case 'decl':
      return walkDecl(s.decl, v)
    case 'opaque':
      return
    default:
      return assertNever(s)
  }
}

export function walkDecl(d: Decl, v: IrVisitor): void {
  v.decl(d)
  if (d.kind === 'opaque') return
  for (const a of d.annotations) for (const arg of a.args) walkExpr(arg.value, v)
  if (d.kind === 'function') {
    for (const p of d.receiver === null ? d.params : [d.receiver, ...d.params]) {
      if (p.defaultValue !== null) walkExpr(p.defaultValue, v)
    }
    if (d.body !== null) walkStmts(d.body, v)
  } else if (d.kind === 'type') {
    for (const b of d.bases) walkExpr(b, v)
    for (const m of d.members) walkDecl(m, v)
  } else if (d.value !== null) walkExpr(d.value, v)
}

function walkExpr(e: Expr, v: IrVisitor): void {
  v.expr(e)
  for (const child of subExprs(e)) walkExpr(child, v)
  if (e.kind === 'func') {
    for (const p of e.params) if (p.defaultValue !== null) walkExpr(p.defaultValue, v)
    walkStmts(e.body, v)
  }
}

/** Direct sub-expressions (a function literal's body is statements, walked by `walkExpr`). */
function subExprs(e: Expr): readonly Expr[] {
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
    case 'ident':
    case 'string':
    case 'symbol':
    case 'number':
    case 'bool':
    case 'null':
    case 'func':
    case 'opaque':
      return []
    default:
      return assertNever(e)
  }
}

// ---- exits ----------------------------------------------------------------------------------------------------

/** True when control can never fall through the end of `stmts` (it returns, throws, or hits a terminal call). */
export function alwaysExits(stmts: readonly Stmt[], terminal: TerminalCallPredicate): boolean {
  return stmts.some(s => stmtAlwaysExits(s, terminal))
}

function stmtAlwaysExits(s: Stmt, terminal: TerminalCallPredicate): boolean {
  switch (s.kind) {
    case 'return':
    case 'throw':
      return true
    case 'expr':
      return s.expr.kind === 'call' && terminal(s.expr)
    case 'if':
      return alwaysExits(s.then, terminal) && alwaysExits(s.otherwise, terminal)
    case 'try': {
      const handled = s.handlers.every(h => alwaysExits(h, terminal))
      return alwaysExits(s.finalizer, terminal) || (alwaysExits(s.body, terminal) && handled)
    }
    case 'assign':
    case 'loop':
    case 'decl':
    case 'opaque':
      return false
    default:
      return assertNever(s)
  }
}

/**
 * Deny DOMINANCE of a guard's deny arm (stricter than {@link alwaysExits}): every path through `stmts` reaches a deny
 * exit, and no path can leave the arm any other way first. The arm denies only when one of its top-level statements
 * always denies (a `throw`, a terminal call, the arm's own straight-line `return`, or an `if` whose arms both deny),
 * and no statement before it can `return` (a nested `return` may hand the handler result back, e.g. an owner
 * pass-through) or run a loop / `try` (jumps, swallowed denies). A nested `if` may still deny early through `throw` /
 * terminal calls. Every unlowered statement, declaration or expression before the deny exit (an `if` test included)
 * fails closed; only the exit's own operand may carry unlowered data (an object-literal argument), since it is
 * evaluated on the way out.
 */
export function alwaysDeniesDominating(
  stmts: readonly Stmt[],
  terminal: TerminalCallPredicate,
): boolean {
  return deniesBlock(stmts, terminal, true)
}

function deniesBlock(
  stmts: readonly Stmt[],
  terminal: TerminalCallPredicate,
  top: boolean,
): boolean {
  const at = stmts.findIndex(s => stmtDenies(s, terminal, top))
  const prefix = stmts.slice(0, at)
  return at >= 0 && prefix.every(cannotLeave) && fullyLowered(prefix)
}

function stmtDenies(s: Stmt, terminal: TerminalCallPredicate, top: boolean): boolean {
  switch (s.kind) {
    case 'throw':
      return true
    case 'return':
      return top
    case 'expr':
      return s.expr.kind === 'call' && terminal(s.expr)
    case 'if':
      return (
        fullyLowered([{ kind: 'expr', expr: s.test, span: s.span }]) &&
        deniesBlock(s.then, terminal, false) &&
        deniesBlock(s.otherwise, terminal, false)
      )
    case 'assign':
    case 'loop':
    case 'try':
    case 'decl':
    case 'opaque':
      return false
    default:
      return assertNever(s)
  }
}

/** True when `s` either completes normally or denies: it never returns, loops, or hides control flow. */
function cannotLeave(s: Stmt): boolean {
  switch (s.kind) {
    case 'expr':
    case 'assign':
    case 'decl':
    case 'throw':
      return true
    case 'if':
      return [...s.then, ...s.otherwise].every(cannotLeave)
    case 'return':
    case 'loop':
    case 'try':
    case 'opaque':
      return false
    default:
      return assertNever(s)
  }
}

/** No unlowered expression or declaration anywhere in `stmts` (statement-level `opaque` is {@link cannotLeave}'s). */
function fullyLowered(stmts: readonly Stmt[]): boolean {
  let opaque = false
  walkStmts(stmts, {
    expr: e => void (e.kind === 'opaque' && (opaque = true)),
    decl: d => void (d.kind === 'opaque' && (opaque = true)),
  })
  return !opaque
}

// ---- literal bindings -------------------------------------------------------------------------------------------

/** Single-assignment literal bindings of one scope (file or type), recursing into type members. */
export function literalBindings(decls: readonly Decl[], scope: string | null): ConstFact[] {
  const counts = new Map<string, number>()
  for (const d of decls)
    if (d.kind === 'variable') counts.set(d.name, (counts.get(d.name) ?? 0) + 1)
  const facts: ConstFact[] = []
  for (const d of decls) {
    if (d.kind === 'type') facts.push(...literalBindings(d.members, d.name))
    if (d.kind !== 'variable' || d.value === null || counts.get(d.name) !== 1) continue
    const v = d.value
    const value: ConstValue | null =
      v.kind === 'string'
        ? { kind: 'string', value: v.value }
        : v.kind === 'bool'
          ? { kind: 'bool', value: v.value }
          : v.kind === 'number'
            ? { kind: 'number', raw: v.raw }
            : null
    if (value !== null) facts.push({ name: d.name, scope, value, span: d.span })
  }
  return facts
}

function assertNever(value: never): never {
  throw new Error(`unhandled polyglot IR variant: ${JSON.stringify(value)}`)
}
