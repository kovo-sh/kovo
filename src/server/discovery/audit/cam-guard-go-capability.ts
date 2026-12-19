/**
 * Go route capability guards shared by the policy-model PRODUCER (`policy-model-extractor.ts`) and the `file:line`
 * guard-anchor VERIFIER (`cam-guard-anchor-verifier.ts`), so both decide through the exact same structural check.
 * The checks run at a route registration statement (`R.VERB("/path", ...)`):
 *
 *   - capability-flag middleware `R.Use(Factory(pkg.Flag))` / an argument `Factory(pkg.Flag)`
 *     ({@link capabilityMiddlewareHits}): the flag constant's member name is the opaque role;
 *   - a gate handler wrapper `W(handler, "perm")`: one wrapped handler plus exactly one string literal, where `W`
 *     resolves (aliases followed) to in-repo definitions that are all structural authorization gates over the literal
 *     (`goWrapperGates`, the same witness the producer's route table uses). The literal becomes the opaque
 *     permission token. A logging / metrics / description wrapper, an unresolved (external) wrapper, or several
 *     literals (an any-of set) confer nothing.
 *
 * No role, permission, guard or wrapper NAME is ever read. A miss means no capability guard (fail closed).
 */
import type { RepoSourceFile } from './data-access-obligations.ts'
import type { Decl, Expr, ParsedSyntaxFile, Span, Stmt } from '../syntax/polyglot-ir.ts'
import { walkDecl, walkStmts } from '../syntax/flow.ts'
import { functionDeclsNamed } from '../syntax/capability-guard-facts.ts'
import { callsDeep, exprsIn, identsIn, rootIdent } from '../syntax/taint.ts'
import type { PolicySyntaxOf, PolicySyntaxSource } from './policy-model-types.ts'
import { goWrapperGates, type GoWrapperGates } from './policy-go-wrapper-guard.ts'
import { collectGoRouteTable, type GoRouteBinding } from './policy-go-routes.ts'
import { policySyntaxOf } from './policy-syntax-phase.ts'
import { declStmt, loweredWithin } from './cam-guard-param-bound-ir.ts'
import { exitsOnEveryPath } from './guard-deny-dominance.ts'
import {
  isLoweredComplete,
  loweredComplete,
  mapLoweredIr,
  unwrapLoweredOrFailClosed,
  type LoweredIrResult,
} from '../syntax/lowered-ir-result.ts'
import {
  opaqueRole,
  permissionToken,
  type CapabilityGuardHit,
  type CapabilitySourceIndex,
} from './cam-guard-role-operands.ts'
import {
  CLASS_DECL_RE,
  COMMENT_RE,
  DECL_HEADS,
  TS_EXT_RE,
  wordsOf,
} from './cam-guard-polyglot-grammar.ts'

const HTTP_VERB_RE = /^(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$/

/**
 * Whole-repo declaration index over the bounded policy walk (the `RepoPolicyContext` semantics: non-TS lines whose
 * first word is a declaration head, or a class declaration, naming the symbol), memoized per symbol.
 */
export function capabilitySourceIndexOf(files: readonly RepoSourceFile[]): CapabilitySourceIndex {
  const byRel = new Map(files.map(f => [f.rel, f]))
  const lines = new Map<string, readonly string[]>()
  const decls = new Map<string, { file: string; line: number }[]>()
  const linesOf = (rel: string): readonly string[] | null => {
    const f = byRel.get(rel)
    if (!f) return null
    const hit = lines.get(rel) ?? f.text.split('\n')
    lines.set(rel, hit)
    return hit
  }
  const declarationsOf = (symbol: string): readonly { file: string; line: number }[] => {
    const memo = decls.get(symbol)
    if (memo) return memo
    const out: { file: string; line: number }[] = []
    for (const f of files) {
      if (TS_EXT_RE.test(f.ext) || !f.text.includes(symbol)) continue
      ;(linesOf(f.rel) ?? []).forEach((raw, i) => {
        const t = raw.trim(),
          words = wordsOf(t)
        if (COMMENT_RE.test(t) || !words.includes(symbol)) return
        if (CLASS_DECL_RE.exec(raw)?.[1] === symbol || DECL_HEADS.has(words[0] ?? ''))
          out.push({ file: f.rel, line: i + 1 })
      })
    }
    decls.set(symbol, out)
    return out
  }
  return { linesOf, declarationsOf }
}

/** A Go route registration call `R.Verb("/path", ...)` whose first argument is a literal path. */
function isRouteCall(e: Expr): e is Extract<Expr, { kind: 'call' }> {
  const path = e.kind === 'call' ? e.args[0]?.value : undefined
  return (
    e.kind === 'call' &&
    e.callee.kind === 'member' &&
    e.args.length >= 2 &&
    path?.kind === 'string' &&
    path.value.startsWith('/')
  )
}

/** Simple aliases (`pm := a.auth.Perm`) of one function body and the package-level variables. */
function aliasesOf(pkg: readonly Decl[], body: readonly Stmt[]): Map<string, Expr> {
  const out = new Map<string, Expr>()
  for (const d of pkg)
    if (d.kind === 'variable' && d.value && d.value.kind !== 'func') out.set(d.name, d.value)
  const visit = (ss: readonly Stmt[]): void => {
    for (const s of ss) {
      if (
        s.kind === 'assign' &&
        s.targets.length === 1 &&
        s.targets[0]!.kind === 'ident' &&
        s.value.kind !== 'func'
      )
        out.set(s.targets[0]!.name, s.value)
      if (s.kind === 'if') visit([...s.then, ...s.otherwise])
      if (s.kind === 'loop') visit(s.body)
    }
  }
  visit(body)
  return out
}

/** Every identifier / member name a callee expression and its alias chain spell (the names its definitions carry). */
function calleeNames(
  e: Expr,
  aliases: ReadonlyMap<string, Expr>,
  seen = new Set<string>(),
): string[] {
  if (e.kind === 'member') return [e.property, ...calleeNames(e.object, aliases, seen)]
  if (e.kind !== 'ident' || seen.has(e.name)) return []
  seen.add(e.name)
  const alias = aliases.get(e.name)
  return [e.name, ...(alias ? calleeNames(alias, aliases, seen) : [])]
}

/** Package names a Go file binds by import (`"x/auth"` -> `auth`, `a "x/auth"` -> `a`); dot / blank imports bind none. */
function importedPackages(sf: ParsedSyntaxFile): Set<string> {
  const names = sf.imports.map(i => (i.wildcard ? '' : (i.alias ?? i.source.split('/').at(-1)!)))
  return new Set(names.filter(n => n !== '' && n !== '_' && n !== '.'))
}

/**
 * Index of a gate wrapper's ONE permission argument: the sole string literal (`pm(h, "roles:manage")`), else the sole
 * constant of an imported package (`pm(h, auth.PermRolesManage)`: the root is a package binding, never a parameter,
 * receiver or local); `-1` for none or several (an any-of set).
 */
function permissionArg(args: readonly Expr[], isPackage: (name: string) => boolean): number {
  const at = (ok: (e: Expr) => boolean): number[] => args.flatMap((e, i) => (ok(e) ? [i] : []))
  const lits = at(e => e.kind === 'string')
  const consts = at(
    e => e.kind === 'member' && e.object.kind === 'ident' && isPackage(e.object.name),
  )
  const pick = lits.length ? lits : consts
  return pick.length === 1 ? pick[0]! : -1
}

/** Gate-wrapper permission hits of the route call starting on `line` of one parsed Go file. */
function wrapperHitsAt(
  sf: ParsedSyntaxFile,
  text: string,
  line: number,
  gatesFor: (names: readonly string[]) => GoWrapperGates,
): CapabilityGuardHit[] {
  const hits: CapabilityGuardHit[] = [],
    packages = importedPackages(sf),
    pkg = aliasesOf(sf.decls, [])
  for (const d of sf.decls) {
    if (
      d.kind !== 'function' ||
      d.body === null ||
      d.span.startLine > line ||
      d.span.endLine < line
    )
      continue
    // Fail closed: a parse error before the route may hide a shadowing local; an unlowered `switch` / `select` may
    // rebind a function-local alias (`pm = logOnly` in a case arm), so a callee resolved through one attests nothing.
    if (!isLoweredComplete(loweredWithin(sf, [], d.span.startLine, line))) continue
    const aliases = aliasesOf(sf.decls, d.body)
    const local = new Set([...aliases.keys()].filter(k => aliases.get(k) !== pkg.get(k)))
    const rebindable = !isLoweredComplete(loweredWithin(sf, d.body, d.span.startLine, line))
    const locals = new Set([...d.params, ...(d.receiver ? [d.receiver] : [])].map(p => p.name))
    const isPackage = (n: string): boolean => packages.has(n) && !locals.has(n) && !aliases.has(n)
    const routes: Extract<Expr, { kind: 'call' }>[] = []
    walkStmts(d.body, {
      expr: e => void (isRouteCall(e) && e.span.startLine === line && routes.push(e)),
      decl: () => undefined,
    })
    for (const route of routes) {
      for (const a of route.args.slice(1)) {
        const w = a.value
        if (w.kind !== 'call' || w.args.length !== 2 || w.args.some(x => x.spread)) continue
        const lit = permissionArg(
          w.args.map(x => x.value),
          isPackage,
        )
        const inner = 1 - lit
        const raw = w.args[lit]?.value
        if (lit < 0 || w.args[inner]!.value.kind === 'string') continue
        const role =
          raw?.kind === 'string'
            ? permissionToken(raw.value)
            : raw?.kind === 'member'
              ? opaqueRole(raw.property)
              : undefined
        const names = calleeNames(w.callee, aliases)
        if (rebindable && names.some(n => local.has(n))) continue
        const gates = gatesFor(names)
        if (!role || !gates(w.callee, inner, { text, aliasOf: id => aliases.get(id) })) continue
        hits.push({
          roles: [role],
          line,
          pattern: oneLine(text.slice(route.span.startOffset, route.span.endOffset)).slice(0, 120),
          symbol: d.name,
          crossFile: false,
        })
      }
    }
  }
  return hits
}

// ---- Capability-flag middleware (`R.Use(Factory(pkg.Flag))`) over the Go syntax IR ------------------------------

type CallExpr = Extract<Expr, { kind: 'call' }>
type FuncExpr = Extract<Expr, { kind: 'func' }>
type FunctionDecl = Extract<Decl, { kind: 'function' }>
type IfStmt = Extract<Stmt, { kind: 'if' }>

/** One parsed repo file and the exact text its spans index. */
interface IrSource {
  readonly sf: ParsedSyntaxFile
  readonly text: string
}
/** The capability checks' repo view: the declaration index plus a per-file syntax IR reader (unparsed: null). */
interface CapabilityIr {
  readonly index: CapabilitySourceIndex
  readonly sourceOf: (rel: string) => IrSource | null
}
/** One in-repo function definition of a declared symbol and its home file. */
interface Definition {
  readonly rel: string
  readonly src: IrSource
  readonly fn: FunctionDecl
}
/** One statement of a function (nested blocks and function literals flattened) and the statement list holding it. */
interface Unit {
  readonly stmt: Stmt
  readonly list: readonly Stmt[]
}

const never = (): boolean => false // no terminal-call vocabulary: only `return` / `throw` forms prove a deny exit
/** The probed `method` is unknown or equals the method literal `lit`: the guard may not hold for it. */
const methodMayMatch = (lit: string, method: string): boolean =>
  !method || lit === method.toUpperCase()
const within = (outer: Span, inner: Span): boolean =>
  outer.startOffset <= inner.startOffset && inner.endOffset <= outer.endOffset
/** A statement's source text as one display line (its trimmed source lines joined by single spaces). */
const oneLine = (s: string): string =>
  s
    .split('\n')
    .map(l => l.trim())
    .filter(Boolean)
    .join(' ')
/** Operands of a left-nested `op` chain (`a && b && c` -> `[a, b, c]`). */
const operands = (e: Expr, op: string): Expr[] =>
  e.kind === 'binary' && e.op === op ? [...operands(e.left, op), ...operands(e.right, op)] : [e]
/** Dotted text of a pure identifier member path (`r.Method`, `me.Admin`), else null (a bare identifier included). */
function memberPath(e: Expr): string | null {
  if (e.kind !== 'member') return null
  const head = e.object.kind === 'ident' ? e.object.name : memberPath(e.object)
  return head === null ? null : `${head}.${e.property}`
}
/** A value path (`x`, `a.b`, `perms[r]`, `UserFrom(r).Perms`): never a literal, operator or closure. */
const isValuePath = (e: Expr): boolean =>
  e.kind === 'ident' || e.kind === 'member' || e.kind === 'index' || e.kind === 'call'
/** An upper-case method literal (`"GET"`), else undefined. */
const methodLiteral = (e: Expr): string | undefined =>
  e.kind === 'string' && e.value !== '' && [...e.value].every(c => c >= 'A' && c <= 'Z')
    ? e.value
    : undefined
/** Literal exemption `m.P != "LIT"`: the guard waives requests whose member path equals the literal; its literal. */
const exemptionLiteral = (t: Expr): string | undefined =>
  t.kind === 'binary' && t.op === '!=' && memberPath(t.left) !== null
    ? methodLiteral(t.right)
    : undefined

/** Expressions of `exprs` outside every function literal they contain (closure bodies are separate statements). */
function shallowExprs(exprs: readonly Expr[]): Expr[] {
  const all = exprs.flatMap(exprsIn)
  const funcs = all.filter(x => x.kind === 'func')
  return all.filter(x => !funcs.some(f => f !== x && within(f.span, x.span)))
}
/** The header expressions a statement evaluates itself (a nested block's statements are separate units). */
function headExprs(s: Stmt): readonly Expr[] {
  switch (s.kind) {
    case 'expr':
      return [s.expr]
    case 'assign':
      return [...s.targets, s.value]
    case 'return':
    case 'throw':
      return s.value === null ? [] : [s.value]
    case 'if':
      return [s.test]
    case 'loop':
      return s.head === null ? [] : [s.head]
    case 'decl':
      return s.decl.kind === 'variable' && s.decl.value !== null ? [s.decl.value] : []
    case 'try':
    case 'opaque':
      return []
    default:
      return assertNever(s)
  }
}
const headMentions = (s: Stmt, name: string): boolean =>
  shallowExprs(headExprs(s)).some(x => x.kind === 'ident' && x.name === name)
/** Names a statement binds directly (`x := e`, `x, y = e`, `var x = e`); member / index targets bind none. */
function boundNames(s: Stmt): string[] {
  if (s.kind === 'decl') return s.decl.kind === 'variable' ? [s.decl.name] : []
  if (s.kind !== 'assign') return []
  const items = s.targets.flatMap(t => (t.kind === 'list' ? t.items : [t]))
  return items.flatMap(t => (t.kind === 'ident' ? [t.name] : []))
}
/** The target of a single-identifier assignment whose operator token is exactly `op` (`:=`, `=`), else null. */
function assignedName(s: Stmt, op: string, text: string): string | null {
  const t = s.kind === 'assign' && s.targets.length === 1 ? s.targets[0]! : null
  if (s.kind !== 'assign' || t?.kind !== 'ident') return null
  return text.slice(t.span.endOffset, s.value.span.startOffset).trim() === op ? t.name : null
}

/** Every statement of `stmts`, their nested blocks and the function literals they hold, in source order. */
function unitsOf(stmts: readonly Stmt[]): Unit[] {
  const out: Unit[] = []
  const visit = (list: readonly Stmt[]): void => {
    for (const s of list) {
      out.push({ stmt: s, list })
      if (s.kind === 'if') [s.then, s.otherwise].forEach(visit)
      if (s.kind === 'loop') visit(s.body)
      if (s.kind === 'try') [s.body, ...s.handlers, s.finalizer].forEach(visit)
      const funcs = shallowExprs(headExprs(s)).filter((x): x is FuncExpr => x.kind === 'func')
      for (const f of funcs) visit(f.body)
    }
  }
  visit(stmts)
  return out.sort((a, b) => a.stmt.span.startOffset - b.stmt.span.startOffset)
}

/** Every in-repo function definition of `name` the declaration index lists (unindexed / unparsed: none). */
function definitionsOf(ir: CapabilityIr, name: string): Definition[] {
  return ir.index.declarationsOf(name).flatMap(d => {
    const src = ir.sourceOf(d.file)
    const fn = src && functionDeclsNamed(src.sf, name).find(f => f.nameSpan.startLine === d.line)
    return src && fn ? [{ rel: d.file, src, fn }] : []
  })
}

/** `(a & b) OP k` tests flag `p` HELD (`== p`, `!= 0`) or CLEARED (`== 0`, `!= p`) on a non-literal subject, else null. */
function bitTestOf(e: Expr, p: string): 'held' | 'cleared' | null {
  const mask = e.kind === 'binary' && (e.op === '==' || e.op === '!=') ? e.left : null
  if (e.kind !== 'binary' || mask?.kind !== 'binary' || mask.op !== '&') return null
  const isP = (x: Expr): boolean => x.kind === 'ident' && x.name === p
  if (isP(mask.left) === isP(mask.right)) return null
  const zero = e.right.kind === 'number' && e.right.raw === '0'
  if (!isValuePath(isP(mask.left) ? mask.right : mask.left) || (!zero && !isP(e.right))) return null
  return zero === (e.op === '!=') ? 'held' : 'cleared'
}

/** Function `fn` of `src` whole: `opaque_blocked` when an unlowered statement or parse error overlaps it. */
const loweredFunction = (src: IrSource, fn: FunctionDecl): LoweredIrResult<FunctionDecl> =>
  mapLoweredIr(loweredWithin(src.sf, [declStmt(fn)], fn.span.startLine, fn.span.endLine), () => fn)

/**
 * A predicate every in-repo definition of which is one `return` of a bitwise HELD test of its parameter at `at`
 * (`func (r Role) Can(p Perm) bool { return (perms[r] & p) == p }`); an external / unindexed callee attests nothing.
 */
function isHeldPredicate(ir: CapabilityIr, name: string, at: number): boolean {
  const ds = definitionsOf(ir, name)
  return (
    ds.length > 0 &&
    ds.every(({ fn, src }) => {
      const held = mapLoweredIr(loweredFunction(src, fn), f => {
        const q = f.params[at]?.name
        const ret = f.body?.length === 1 ? f.body[0] : undefined
        return !!q && ret?.kind === 'return' && !!ret.value && bitTestOf(ret.value, q) === 'held'
      })
      return unwrapLoweredOrFailClosed(held, false)
    })
  )
}

/**
 * A deny-condition term that LACKS capability `p`: `!recv.Pred(p)` over a held predicate (flat arguments; a bare
 * `!Pred(p)` tests no principal), or a cleared bit test.
 */
function lacksCapability(ir: CapabilityIr, term: Expr, p: string): boolean {
  if (term.kind !== 'unary' || term.op !== '!') return bitTestOf(term, p) === 'cleared'
  const call = term.operand.kind === 'call' ? term.operand : null
  const callee = call?.callee
  const name =
    callee?.kind === 'ident'
      ? callee.name
      : callee?.kind === 'member' && isValuePath(callee.object)
        ? callee.property
        : null
  if (!call || name === null) return false
  const args = call.args.map(a => a.value)
  const flat = call.args.every(a => !a.spread && exprsIn(a.value).every(x => x.kind !== 'call'))
  const at = args.findIndex(a => a.kind === 'ident' && a.name === p)
  const once = args.filter(a => a.kind === 'ident' && a.name === p).length === 1
  if (!flat || !once || (callee?.kind === 'ident' && args.length < 2)) return false
  return isHeldPredicate(ir, name, at)
}

/**
 * The value a factory's deny `if` tests for its flag parameter `p`: `p` itself (its ONLY use is that `if`), or ONE
 * local alias `name := p` whose only writes are plain `name = X` statements of one `if` beside it, a pure method-literal
 * disjunction (`if r.Method == "GET" || r.Method == "HEAD" { required = X }`) ending before the deny test. Fail closed
 * (null): a probed method the override names (or an unknown method), any other write of the alias (`|=` included), an
 * override that is not a pure method-literal disjunction, or an alias read after the deny test outside its branch.
 */
function capabilitySubject(
  units: readonly Unit[],
  p: string,
  method: string,
  text: string,
): { readonly name: string; readonly guard: IfStmt } | null {
  const uses = units.filter(u => headMentions(u.stmt, p))
  const decl = uses[0]
  if (uses.length !== 1 || decl === undefined) return null
  const s = decl.stmt
  const alias = assignedName(s, ':=', text)
  const bare = s.kind === 'assign' && s.value.kind === 'ident' && s.value.name === p
  if (alias === null || alias === p || !bare) return s.kind === 'if' ? { name: p, guard: s } : null
  const later = units.filter(
    u => u.stmt.span.startOffset > s.span.startOffset && headMentions(u.stmt, alias),
  )
  const guard = later.find(u => u.stmt.kind === 'if')?.stmt
  if (guard?.kind !== 'if') return null
  const writes = later.filter(u => u.stmt.span.startOffset < guard.span.startOffset)
  if (writes.length > 0) {
    const home = writes[0]!.list
    const header = decl.list.find((x): x is IfStmt => x.kind === 'if' && x.then === home)
    const verbs = header ? overrideMethods(header.test) : null
    if (!header || !verbs || verbs.some(v => methodMayMatch(v, method))) return null
    if (header.span.endOffset > guard.span.startOffset) return null
    if (home.some(x => assignedName(x, '=', text) !== alias) || writes.some(w => w.list !== home))
      return null
  }
  const late = later.filter(u => u.stmt.span.startOffset > guard.span.startOffset)
  return late.every(u => guard.then.some(t => within(t.span, u.stmt.span)))
    ? { name: alias, guard }
    : null
}

/** Method literals of a pure `m.P == "LIT" || ...` disjunction over ONE member path, else null. */
function overrideMethods(test: Expr): string[] | null {
  const terms = operands(test, '||')
  const paths = new Set(
    terms.map(t => (t.kind === 'binary' && t.op === '==' ? memberPath(t.left) : null)),
  )
  const lits = terms.map(t => (t.kind === 'binary' ? methodLiteral(t.right) : undefined))
  if (paths.size !== 1 || paths.has(null)) return null
  return lits.every((l): l is string => l !== undefined) ? lits : null
}

/**
 * Guard line of a single-parameter middleware factory whose body denies unless the principal holds the flag bound to
 * that parameter ({@link capabilitySubject}): the deny `if` (no `else`) is an `&&` chain of exactly one
 * capability-lacking test plus principal-attribute bypasses (`!me.Admin`, never read off a request-bound closure
 * parameter) / literal exemptions (`r.Method != "GET"`; one naming the probed `method`, or an unknown method, waives
 * the guard); its branch always exits without the continuation (a closure parameter the pass path invokes), which
 * nothing before the deny test reads. Anything else (no deny, `||`, a logging / no-op factory) is complete null; an
 * unlowered region or parse error through the deny `if` is `opaque_blocked`, which callers must unwrap fail closed.
 */
function capabilityGuardLine(
  ir: CapabilityIr,
  d: Definition,
  method: string,
): LoweredIrResult<number | null> {
  const p = d.fn.params[0]?.name
  if (d.src.sf.lang !== 'go' || d.fn.params.length !== 1 || p === undefined)
    return loweredComplete(null)
  const subject = capabilitySubject(unitsOf(d.fn.body ?? []), p, method, d.src.text)
  const g = subject?.guard
  if (!subject || !g || g.otherwise.length > 0) return loweredComplete(null)
  // Fail closed: an unlowered statement (Go `switch` / `select`) or parse error up to the deny `if`'s end may exit,
  // read the flag, rebind its alias or invoke the continuation; one strictly after the guard cannot bypass the deny.
  const scope = loweredWithin(d.src.sf, d.fn.body ?? [], d.fn.span.startLine, g.span.endLine)
  if (!isLoweredComplete(scope)) return scope
  const body = scope.value
  const no = loweredComplete(null)
  if (exprsIn(g.test).some(x => x.kind === 'binary' && x.op === '||')) return no
  const terms = operands(g.test, '&&')
  const tested = terms.filter(t => identsIn(t).includes(subject.name))
  if (tested.length !== 1 || !lacksCapability(ir, tested[0]!, subject.name)) return no
  const funcs: FuncExpr[] = []
  walkStmts(body, { expr: x => void (x.kind === 'func' && funcs.push(x)), decl: () => undefined })
  const params = funcs
    .filter(f => f.span.startOffset < g.span.startOffset)
    .flatMap(f => f.params.map(x => x.name))
  // A bypass flag read off a request-bound parameter is caller-controlled; an unknown method waives every exemption.
  const waived = terms.some(t => {
    const lit = exemptionLiteral(t)
    const flag = t.kind === 'unary' && t.op === '!' && memberPath(t.operand) !== null
    const bypass = flag && !params.includes(rootIdent(t.operand) ?? '')
    return t !== tested[0] && !bypass && (lit === undefined || methodMayMatch(lit, method))
  })
  if (waived || !exitsOnEveryPath(g.then, never)) return no
  const pass = callsDeep(body)
    .filter(c => c.span.startOffset >= g.span.endOffset)
    .map(c => rootIdent(c.callee))
  const next = params.find(c => pass.includes(c))
  const reads: Expr[] = []
  walkStmts(body, {
    expr: x => void (x.kind === 'ident' && x.name === next && reads.push(x)),
    decl: () => undefined,
  })
  if (next === undefined || reads.some(x => x.span.startOffset < g.span.endOffset)) return no
  return loweredComplete(g.span.startLine)
}

/** The first call of a receiver chain (`R.M(...)...`): R and M, else null. */
function chainHead(e: Expr): { readonly root: string; readonly method: string } | null {
  if (e.kind !== 'call' || e.callee.kind !== 'member') return null
  const o = e.callee.object
  return o.kind === 'ident' ? { root: o.name, method: e.callee.property } : chainHead(o)
}
/** The route statement's receiver: the chain root of `R.M(...)...`, or the target of `R := ...` / `R = ...`. */
const receiverOf = (s: Stmt, text: string): string | null =>
  s.kind === 'expr'
    ? (chainHead(s.expr)?.root ?? null)
    : (assignedName(s, ':=', text) ?? assignedName(s, '=', text))

/**
 * Capability-flag middleware guards of the route statement at `anchor` (a top-level statement `R.<...>` of a named Go
 * function): the receiver's own top-level `R.Use(...)` statements since its last rebinding (a nested block or closure
 * included), plus the anchor, each passing a symbolic member constant (`Factory(pkg.Flag)`, the root never a parameter,
 * receiver or local) to the ONE in-repo factory {@link capabilityGuardLine} verifies. Closure bodies inside a statement
 * register their own routes and never gate it. The flag member is the opaque role; no middleware, guard or flag NAME is
 * ever read, and an unguarded receiver or logging-only middleware yields nothing; a parse error over the anchor is
 * `opaque_blocked`.
 */
function capabilityMiddlewareHits(
  ir: CapabilityIr,
  rel: string,
  src: IrSource,
  anchor: number,
  method: string,
): LoweredIrResult<CapabilityGuardHit[]> {
  const fn = src.sf.decls.find(
    (d): d is FunctionDecl =>
      d.kind === 'function' && !!d.body?.some(s => s.span.startLine === anchor),
  )
  const body = fn?.body ?? []
  const at = body.findIndex(s => s.span.startLine === anchor)
  const recv = at < 0 ? null : receiverOf(body[at]!, src.text)
  if (!fn || recv === null) return loweredComplete([])
  const sites = [body[at]!]
  const anchorSpan = body[at]!.span
  const anchored = loweredWithin(src.sf, [], anchorSpan.startLine, anchorSpan.endLine)
  if (!isLoweredComplete(anchored)) return anchored
  for (let i = at - 1; i >= 0; i -= 1) {
    const s = body[i]!
    // Fail closed: an unlowered statement or parse error (through the gap before the next one) may rebind `recv`.
    const to = Math.max(s.span.endLine, body[i + 1]!.span.startLine - 1)
    const seen = unwrapLoweredOrFailClosed(loweredWithin(src.sf, [s], s.span.startLine, to), null)
    if (seen === null || unitsOf(seen).some(u => boundNames(u.stmt).includes(recv))) break
    const head = s.kind === 'expr' ? chainHead(s.expr) : null
    if (head?.root === recv && head.method === 'Use') sites.push(s)
  }
  const locals = new Set([...fn.params, ...(fn.receiver ? [fn.receiver] : [])].map(x => x.name))
  for (const u of unitsOf(body)) for (const n of boundNames(u.stmt)) locals.add(n)
  const hits: CapabilityGuardHit[] = []
  for (const site of sites) {
    const calls = shallowExprs(headExprs(site)).filter((x): x is CallExpr => x.kind === 'call')
    for (const c of calls) {
      const arg = c.args.length === 1 && !c.args[0]!.spread ? c.args[0]!.value : null
      const name =
        c.callee.kind === 'ident'
          ? c.callee.name
          : c.callee.kind === 'member'
            ? c.callee.property
            : null
      if (arg?.kind !== 'member' || arg.object.kind !== 'ident' || name === null) continue
      const role = opaqueRole(arg.property),
        ds = definitionsOf(ir, name)
      if (!role || locals.has(arg.object.name) || ds.length !== 1) continue
      const g = unwrapLoweredOrFailClosed(capabilityGuardLine(ir, ds[0]!, method), null)
      if (g === null) continue
      const stmt = oneLine(src.text.slice(site.span.startOffset, site.span.endOffset))
      hits.push({
        roles: [role],
        line: site.span.startLine,
        pattern: `${stmt.slice(0, 120)} -> ${ds[0]!.rel}:${g}`,
        symbol: fn.name,
        crossFile: ds[0]!.rel !== rel,
      })
    }
  }
  return loweredComplete(hits)
}

function assertNever(value: never): never {
  throw new Error(`unexpected IR statement: ${JSON.stringify(value)}`)
}

/**
 * Both capability checks at the route statement on `line` of Go file `rel` (`method`: the probed / registered verb,
 * '' when unknown); any other language, or an unparsed file, has none (fail closed).
 */
function routeCapabilityHits(
  ir: CapabilityIr,
  rel: string,
  line: number,
  method: string,
  gatesFor: (names: readonly string[]) => GoWrapperGates,
): CapabilityGuardHit[] {
  const src = ir.sourceOf(rel)
  if (src?.sf.lang !== 'go') return []
  const flags = unwrapLoweredOrFailClosed(capabilityMiddlewareHits(ir, rel, src, line, method), [])
  return [...flags, ...wrapperHitsAt(src.sf, src.text, line, gatesFor)]
}

/** One producer-side capability guard: the opaque role(s) and the route statement anchoring it. */
export interface GoCapabilityRouteGuard {
  readonly roles: readonly string[]
  readonly file: string
  readonly line: number
  readonly text: string
}
/** The route-bound Go unit shape the producer passes (`Unit`, structurally). */
export interface GoCapabilityUnit {
  readonly name: string
  readonly lang: string
  routeHint?: string
}

/**
 * Resolved registrations of the shared Go route table (`policy-go-routes.ts`: group / chi / gorilla/mux subrouter
 * prefixes and `Methods(...)` matchers joined into one `METHOD /path`). Only method / path / symbol / anchor are read,
 * so the role vocabulary callbacks confer nothing here; an unresolved registration binds no route (fail closed).
 */
function resolvedGoRoutes(
  files: readonly RepoSourceFile[],
  syntaxOf: PolicySyntaxOf,
): GoRouteBinding[] {
  return collectGoRouteTable(
    files,
    syntaxOf,
    () => [],
    () => false,
  ).filter((b): b is GoRouteBinding => b.resolved)
}

/**
 * Producer: capability guards of route-bound Go units. Each resolved registration of the shared Go route table whose
 * statement passes the shared check binds to the ONE candidate unit named by its handler symbol whose route hint is
 * exactly the registration's `METHOD /path`; an ambiguous or unbound registration (or a non-verb `ANY`) adds nothing.
 */
export function goCapabilityRouteGuards<U extends GoCapabilityUnit>(
  units: readonly U[],
  files: readonly RepoSourceFile[],
  syntaxOf: PolicySyntaxOf,
  index: CapabilitySourceIndex,
): Map<U, GoCapabilityRouteGuard[]> {
  const out = new Map<U, GoCapabilityRouteGuard[]>()
  const go = units.filter(u => u.lang === 'go' && u.routeHint)
  if (!go.length) return out
  let gates: GoWrapperGates | undefined
  const gatesFor = (): GoWrapperGates => (gates ??= goWrapperGates(files, syntaxOf))
  const fileOf = new Map(files.map(f => [f.rel, f]))
  const sourceOf = (rel: string): IrSource | null => {
    const f = fileOf.get(rel)
    const sf = f === undefined ? null : syntaxOf(f)
    return f && sf ? { sf, text: f.text } : null
  }
  for (const b of resolvedGoRoutes(files, syntaxOf)) {
    const f = fileOf.get(b.file)
    if (f === undefined || !HTTP_VERB_RE.test(b.method)) continue
    const bound = go.filter(u => u.name === b.symbol && u.routeHint === `${b.method} ${b.path}`)
    if (bound.length !== 1) continue
    const lines = index.linesOf(f.rel) ?? []
    const hits = routeCapabilityHits({ index, sourceOf }, f.rel, b.line, b.method, gatesFor)
    if (!hits.length) continue
    const roles = [...new Set(hits.flatMap(h => h.roles))]
    const text = (lines[b.line - 1] ?? '').trim().slice(0, 160)
    out.set(bound[0]!, [...(out.get(bound[0]!) ?? []), { roles, file: f.rel, line: b.line, text }])
  }
  return out
}

/**
 * Verifier: the `METHOD /path` routes the shared Go route table resolves for the registration statement at `anchor`
 * of one Go file (empty for any other file or an unresolved registration: fail closed).
 */
export function goRouteHintsAt(
  ctx: GoCapabilityContext,
  file: { readonly rel: string; readonly lines: readonly string[] },
  anchor: number,
): string[] {
  if (!file.rel.endsWith('.go')) return []
  const text = file.lines.join('\n')
  return resolvedGoRoutes([{ rel: file.rel, ext: '.go', text }], policySyntaxOf(ctx.syntax))
    .filter(b => b.line === anchor)
    .map(b => `${b.method} ${b.path}`)
}

/**
 * The verifier's whole-repo context (`RepoPolicyContext`, structurally): declaration index, syntax source, and its
 * memoized per-file syntax IR reader (`irOf`, the guard-anchor verifier's one IR cache).
 */
export type GoCapabilityContext = CapabilitySourceIndex & {
  readonly syntax: PolicySyntaxSource
  readonly irOf: (rel: string, lines: readonly string[]) => ParsedSyntaxFile | null
}

/**
 * Verifier: capability guards of the route statement at `anchor`, through the producer's exact checks. The wrapper
 * gate resolver sees every Go file declaring a name the wrapper callee, its aliases or a definition's calls spell
 * (the declaration index's closure over the syntax IR), so an ambiguous wrapper name is judged on all its in-repo
 * definitions.
 */
export function goRouteCapabilityHits(
  ctx: GoCapabilityContext,
  file: { readonly rel: string; readonly lines: readonly string[] },
  anchor: number,
  method: string,
): CapabilityGuardHit[] {
  const sourceOf = (rel: string): IrSource | null => {
    const ls = rel === file.rel ? file.lines : ctx.linesOf(rel)
    const sf = ls ? ctx.irOf(rel, ls) : null
    return ls && sf ? { sf, text: ls.join('\n') } : null
  }
  const gatesFor = (names: readonly string[]): GoWrapperGates => {
    const goFiles = new Map<string, RepoSourceFile>()
    const seen = new Set<string>()
    const queue = [...names]
    const route = sourceOf(file.rel)
    if (route?.sf.lang === 'go')
      goFiles.set(file.rel, { rel: file.rel, ext: '.go', text: route.text })
    for (let name = queue.pop(); name !== undefined; name = queue.pop()) {
      if (seen.has(name)) continue
      seen.add(name)
      for (const d of ctx.declarationsOf(name)) {
        const src = sourceOf(d.file)
        if (src?.sf.lang !== 'go') continue
        goFiles.set(d.file, { rel: d.file, ext: '.go', text: src.text })
        queue.push(...declaredCallNames(src.sf, d.line))
      }
    }
    return goWrapperGates([...goFiles.values()], policySyntaxOf(ctx.syntax))
  }
  return routeCapabilityHits({ index: ctx, sourceOf }, file.rel, anchor, method, gatesFor)
}

/** Callee names (`f(`, `x.f(` -> `f`) every declaration starting on `line` of one parsed file spells. */
function declaredCallNames(sf: ParsedSyntaxFile, line: number): string[] {
  const out: string[] = []
  const visit = (d: Decl): void => {
    if (d.kind === 'type') d.members.forEach(visit)
    if (d.kind === 'opaque' || d.nameSpan.startLine !== line) return
    walkDecl(d, {
      expr: e => {
        const c = e.kind === 'call' ? e.callee : null
        if (c?.kind === 'ident' || c?.kind === 'member')
          out.push(c.kind === 'ident' ? c.name : c.property)
      },
      decl: () => undefined,
    })
  }
  sf.decls.forEach(visit)
  return out
}
