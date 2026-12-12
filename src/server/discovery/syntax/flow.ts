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
