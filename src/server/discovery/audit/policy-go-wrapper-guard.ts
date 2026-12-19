/**
 * Structural authorization-gate witness for Go handler wrappers (`pm(h, "perm")`), read from the polyglot syntax IR.
 *
 * A route handler wrapper's literal arguments (`"admin"`, `"items:manage"`) are only role / permission premises when
 * the wrapper is itself an authorization gate over them; a logging, metrics, timeout or description wrapper carrying
 * the same literal guards nothing. The wrapper callee is resolved to its in-repo definition (a func literal or a local
 * / package alias of the current file, else every Go `func` / method declaration of that name). A definition is a gate
 * when, inside a body that directly invokes the wrapped handler, an `if` test reads its non-handler parameters' values
 * (through assignments, loop headers and flags a value-reading branch sets) and either branch denies (exits without
 * invoking or returning the handler), or an allowing branch (`if ok { return next(c) }`) falls through to a
 * handler-free exit of that body; or when it
 * forwards the handler plus those values to a callee that is itself a gate (`return a.auth.Perm(next, perms...)`).
 * A middleware factory application (`requireRole("admin")` returning `func(next http.Handler) http.Handler`) is
 * checked uncurried: the factory's parameters are the gate values, the returned literal's parameter the handler.
 * No name vocabulary: an unresolved callee (no in-repo definition, an unparsed file, a computed callee) or any
 * non-gate definition of an ambiguous name fails closed.
 */
import type { RepoSourceFile } from './data-access-obligations.ts'
import type { PolicySyntaxOf } from './policy-model-types.ts'
import { walkStmts } from '../syntax/flow.ts'
import {
  callsDeep,
  flatStmts,
  identsIn,
  nestedBodies,
  rootIdent,
  taintedIdents,
} from '../syntax/taint.ts'
import type { Decl, Expr, Param, Stmt } from '../syntax/polyglot-ir.ts'

/**
 * One resolved wrapper definition: its formal parameters, body and the text of the file declaring it. A curried
 * application (`F(args)` returning `func(next H) H`) is uncurried: `params` chains F's parameters before the returned
 * literal's, `curried` counts those already applied, `tail` is the body whose exits yield the definition's value.
 */
interface GoFuncDef {
  readonly params: readonly Param[]
  readonly curried: number
  readonly body: readonly Stmt[]
  readonly tail: readonly Stmt[]
  readonly text: string
}
/** Call-site context: the current file's text and its local / package middleware aliases (`pm := a.auth.Perm`). */
export interface GoWrapperSite {
  readonly text: string
  readonly aliasOf: (name: string) => Expr | undefined
}
/**
 * True when the wrapper callee, wrapping its handler at argument `inner`, is a structural authorization gate. A
 * middleware value `mw` gates as the callee of its application `mw(next)` (`inner` 0), a factory call `F(args)` included.
 */
export type GoWrapperGates = (callee: Expr, inner: number, site: GoWrapperSite) => boolean

/** Statement lists of a body: the body itself plus every nested func literal / local function body. */
const bodiesOf = (body: readonly Stmt[]): (readonly Stmt[])[] =>
  nestedBodies([], body).map(b => b.body)
const isExit = (s: Stmt): s is Extract<Stmt, { kind: 'return' | 'throw' }> =>
  s.kind === 'return' || s.kind === 'throw'
/** Call expressions a statement list evaluates itself (never those inside nested func literals / local functions). */
function directCalls(stmts: readonly Stmt[]): ReturnType<typeof callsDeep> {
  const nested = new Set(bodiesOf(stmts).slice(1).flatMap(callsDeep))
  return callsDeep(stmts).filter(c => !nested.has(c))
}
/** Plain identifiers a Go assignment target binds (`x`, `_, ok`); a field / index target binds none. */
const boundIdents = (t: Expr): string[] =>
  t.kind === 'ident' ? [t.name] : t.kind === 'list' ? t.items.flatMap(boundIdents) : []
/**
 * Identifiers carrying the gate parameters' values (a Go `range` header binds through its source text), closed under
 * implicit flow: a variable assigned inside either branch of an `if` whose test reads a carrier carries that decision
 * too (`for _, p = range perms { if _, ok := m[p]; ok { has = true } }; if !has { return deny }`).
 */
function taintOf(def: GoFuncDef, gate: readonly string[]): Set<string> {
  const bodies = bodiesOf(def.body)
  const ifs = bodies
    .flatMap(flatStmts)
    .filter((s): s is Extract<Stmt, { kind: 'if' }> => s.kind === 'if')
  for (let seeds = new Set(gate); ;) {
    const tainted = taintedIdents(bodies, [...seeds], def.text)
    const flags = ifs
      .filter(s => identsIn(s.test).some(id => tainted.has(id)))
      .flatMap(s => flatStmts([...s.then, ...s.otherwise]))
      .flatMap(s => (s.kind === 'assign' ? s.targets.flatMap(boundIdents) : []))
      .filter(id => id !== '_' && !tainted.has(id))
    if (flags.length === 0) return tainted
    seeds = new Set([...tainted, ...flags])
  }
}

/** Gate resolver over every `.go` file: declarations are indexed lazily per name (run-scoped, never persisted). */
export function goWrapperGates(
  files: readonly RepoSourceFile[],
  syntaxOf: PolicySyntaxOf,
): GoWrapperGates {
  const goFiles = files.filter(f => f.ext === '.go')
  const byName = new Map<string, GoFuncDef[]>()
  const declsNamed = (name: string, methods: boolean): GoFuncDef[] => {
    const key = `${methods ? 'm' : 'f'}:${name}`
    const hit = byName.get(key)
    if (hit !== undefined) return hit
    const defs: GoFuncDef[] = []
    const visit = (d: Decl, text: string): void => {
      if (d.kind === 'type') for (const m of d.members) visit(m, text)
      if (d.kind !== 'function' || d.name !== name || d.body === null) return
      if (methods || d.receiver === null)
        defs.push({ params: d.params, curried: 0, body: d.body, tail: d.body, text })
    }
    for (const f of goFiles) {
      if (!f.text.includes(name)) continue
      for (const d of syntaxOf(f)?.decls ?? []) visit(d, f.text)
    }
    byName.set(key, defs)
    return defs
  }

  /** Func literals a definition's value-yielding body returns, uncurried behind its parameters (identity-stable). */
  const applied = new WeakMap<GoFuncDef, GoFuncDef[]>()
  const uncurry = (d: GoFuncDef): GoFuncDef[] => {
    const hit = applied.get(d)
    if (hit !== undefined) return hit
    const out = flatStmts(d.tail).flatMap(s =>
      isExit(s) && s.value?.kind === 'func'
        ? [
            {
              ...d,
              params: [...d.params, ...s.value.params],
              curried: d.params.length,
              tail: s.value.body,
            },
          ]
        : [],
    )
    applied.set(d, out)
    return out
  }
  /** In-repo definitions of a callee expression (`[]`: unresolved). */
  const resolve = (e: Expr, site: GoWrapperSite, seen: Set<string>): GoFuncDef[] => {
    if (e.kind === 'func')
      return [{ params: e.params, curried: 0, body: e.body, tail: e.body, text: site.text }]
    if (e.kind === 'call') return resolve(e.callee, site, seen).flatMap(uncurry)
    if (e.kind === 'member') return declsNamed(e.property, true)
    if (e.kind !== 'ident') return []
    const alias = seen.has(e.name) ? undefined : site.aliasOf(e.name)
    if (alias !== undefined) return resolve(alias, site, new Set([...seen, e.name]))
    return declsNamed(e.name, false)
  }

  const defGates = (def: GoFuncDef, inner: number, path: ReadonlySet<GoFuncDef>): boolean => {
    const handler = def.params[def.curried + inner]?.name
    if (handler === undefined || path.has(def)) return false
    const tainted = taintOf(
      def,
      def.params.map(p => p.name).filter(n => n !== handler),
    )
    const reads = (e: Expr): boolean => identsIn(e).some(id => tainted.has(id))
    const invokes = (stmts: readonly Stmt[]): boolean =>
      directCalls(stmts).some(c => rootIdent(c.callee) === handler)
    const exitsFree = (stmts: readonly Stmt[]): boolean =>
      stmts.some(s => isExit(s) && (s.value === null || !identsIn(s.value).includes(handler)))
    const deny = (stmts: readonly Stmt[]): boolean => exitsFree(flatStmts(stmts)) && !invokes(stmts)
    const allow = (stmts: readonly Stmt[]): boolean =>
      flatStmts(stmts).some(isExit) && invokes(stmts)
    const gatedBody = (b: readonly Stmt[]): boolean =>
      invokes(b) &&
      flatStmts(b).some(
        s =>
          s.kind === 'if' &&
          reads(s.test) &&
          (deny(s.then) ||
            deny(s.otherwise) ||
            ((allow(s.then) || allow(s.otherwise)) && exitsFree(b))),
      )
    if (bodiesOf(def.body).some(gatedBody)) return true
    const next = new Set([...path, def])
    return callsDeep(def.body).some(c => {
      const at = c.args.findIndex(a => a.value.kind === 'ident' && a.value.name === handler)
      if (at < 0 || !c.args.some(a => reads(a.value))) return false
      const defs = resolve(c.callee, { text: def.text, aliasOf: () => undefined }, new Set())
      return defs.length > 0 && defs.every(d => defGates(d, at, next))
    })
  }

  return (callee, inner, site) => {
    const defs = resolve(callee, site, new Set())
    return defs.length > 0 && defs.every(d => defGates(d, inner, new Set<GoFuncDef>()))
  }
}

/** Source text of an expression with every string / template literal blanked (offsets and identifiers preserved). */
export function goLiteralFreeText(e: Expr, text: string): string {
  const base = e.span.startOffset
  const chars = text.slice(base, e.span.endOffset).split('')
  walkStmts([{ kind: 'expr', expr: e, span: e.span }], {
    expr: x => {
      if (x.kind !== 'string' && x.kind !== 'template') return
      for (let i = x.span.startOffset; i < x.span.endOffset; i++) chars[i - base] = ' '
    },
    decl: () => undefined,
  })
  return chars.join('')
}
