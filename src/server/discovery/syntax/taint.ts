/**
 * Value-flow helpers over the polyglot syntax IR (C61): identifier reads, nested bodies, flattened statement lists, call
 * roots, and the assignment / loop-header taint fixpoint that tracks which identifiers carry a set of seed values. Pure
 * IR in, plain answers out; no grammar, framework or authorization vocabulary.
 */
import { walkStmts } from './flow.ts'
import type { Decl, Expr, Param, Stmt } from './polyglot-ir.ts'

type CallExpr = Extract<Expr, { kind: 'call' }>

// @syntactic-regex: identifier lexing of an unlowered loop header (Go `range` clause source text)
const IDENT_RE = /[A-Za-z_]\w*/g

/** Every bare identifier an expression reads (nested closures included). */
export function identsIn(e: Expr): string[] {
  const out: string[] = []
  walkStmts([{ kind: 'expr', expr: e, span: e.span }], {
    expr: x => void (x.kind === 'ident' && out.push(x.name)),
    decl: () => undefined,
  })
  return out
}

/** Every sub-expression of `e` (pre-order, `e` itself first, nested closures included). */
export function exprsIn(e: Expr): Expr[] {
  const out: Expr[] = []
  walkStmts([{ kind: 'expr', expr: e, span: e.span }], {
    expr: x => void out.push(x),
    decl: () => undefined,
  })
  return out
}

/** One nested callable of a body: its formal parameters and its statements. */
export interface NestedBody {
  readonly params: readonly Param[]
  readonly body: readonly Stmt[]
}

/** A body plus every nested func literal / local function body (pre-order), each with its own parameters. */
export function nestedBodies(params: readonly Param[], body: readonly Stmt[]): NestedBody[] {
  const out: NestedBody[] = [{ params, body }]
  walkStmts(body, {
    expr: x => void (x.kind === 'func' && out.push({ params: x.params, body: x.body })),
    decl: (d: Decl) =>
      void (
        d.kind === 'function' &&
        d.body !== null &&
        out.push({ params: d.params, body: d.body })
      ),
  })
  return out
}

/** Statements of one list, descending through `if` / loop / `try` blocks (never into nested function bodies). */
export function flatStmts(stmts: readonly Stmt[]): Stmt[] {
  return stmts.flatMap(s => {
    if (s.kind === 'if') return [s, ...flatStmts(s.then), ...flatStmts(s.otherwise)]
    if (s.kind === 'loop') return [s, ...flatStmts(s.body)]
    if (s.kind === 'try')
      return [s, ...flatStmts(s.body), ...s.handlers.flatMap(flatStmts), ...flatStmts(s.finalizer)]
    return [s]
  })
}

/** Root identifier of a callee chain (`next(c)` / `next.ServeHTTP(w, r)` -> `next`). */
export const rootIdent = (e: Expr): string | null =>
  e.kind === 'ident' ? e.name : e.kind === 'member' ? rootIdent(e.object) : null

/** Every call expression of a statement list, nested function bodies included. */
export function callsDeep(stmts: readonly Stmt[]): CallExpr[] {
  const out: CallExpr[] = []
  walkStmts(stmts, { expr: x => void (x.kind === 'call' && out.push(x)), decl: () => undefined })
  return out
}

const targetIdents = (t: Expr): string[] =>
  t.kind === 'ident' ? [t.name] : t.kind === 'list' ? t.items.flatMap(targetIdents) : []

/**
 * Identifiers carrying the seed identifiers' values across `bodies`: a fixpoint over assignments and loop headers. A
 * loop whose header is not lowered (`head: null`, e.g. a Go `range` clause) binds the identifiers of its header source
 * text when `text` (the declaring file's text) is supplied, else binds nothing (fail closed: no taint is invented).
 */
export function taintedIdents(
  bodies: readonly (readonly Stmt[])[],
  seeds: readonly string[],
  text: string | null,
): Set<string> {
  const tainted = new Set(seeds)
  const stmts = bodies.flatMap(flatStmts)
  const add = (ids: readonly string[]): boolean => {
    const before = tainted.size
    for (const id of ids) tainted.add(id)
    return tainted.size > before
  }
  for (let grew = true; grew;) {
    grew = false
    for (const s of stmts) {
      if (s.kind === 'assign' && identsIn(s.value).some(id => tainted.has(id)))
        grew = add(s.targets.flatMap(targetIdents)) || grew
      if (s.kind !== 'loop') continue
      const end = s.body[0]?.span.startOffset ?? s.span.endOffset
      const header =
        s.head !== null
          ? identsIn(s.head)
          : text === null
            ? []
            : // @syntactic-regex: identifier lexing of the unlowered loop header text
              (text.slice(s.span.startOffset, end).match(IDENT_RE) ?? [])
      if (header.some(id => tainted.has(id))) grew = add(header) || grew
    }
  }
  return tainted
}
