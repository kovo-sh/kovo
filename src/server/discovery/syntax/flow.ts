/**
 * Pure flow algorithms over the polyglot syntax IR (C61 Wave 1b): no grammar, no worker, no I/O — plain `Stmt` /
 * `Expr` values in, plain answers out. Exit forms the IR spells as ordinary calls (a language's process-exit or
 * panic builtin) are recognized only through the caller-supplied `TerminalCallPredicate`; this module carries no
 * framework, library, or authorization vocabulary.
 *
 * Every answer is fail-closed: `Opaque` statements may exit (so they bypass), never prove an exit (so they never make
 * a branch a guard), and `Opaque` / general bitwise operands collapse a condition formula to `opaque` rather than
 * yield an operand a caller could read as a guard.
 */
import type { ConstFact, ConstValue, Decl, Expr, Span, Stmt } from './polyglot-ir.ts'

export type CallExpr = Extract<Expr, { kind: 'call' }>
type FuncExpr = Extract<Expr, { kind: 'func' }>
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

/** True when some path through `s` may leave the enclosing unit (an `Opaque` statement always may). */
function mayExit(s: Stmt, terminal: TerminalCallPredicate): boolean {
  switch (s.kind) {
    case 'return':
    case 'throw':
    case 'opaque':
      return true
    case 'expr':
      return s.expr.kind === 'call' && terminal(s.expr)
    case 'if':
      return [...s.then, ...s.otherwise].some(c => mayExit(c, terminal))
    case 'loop':
      return s.body.some(c => mayExit(c, terminal))
    case 'try':
      return [...s.body, ...s.handlers.flat(), ...s.finalizer].some(c => mayExit(c, terminal))
    case 'assign':
    case 'decl':
      return false
    default:
      return assertNever(s)
  }
}

// ---- locating a line --------------------------------------------------------------------------------------------

type Located =
  | { readonly kind: 'found'; readonly index: number; readonly stmt: Stmt }
  | { readonly kind: 'not_found' }
  | { readonly kind: 'ambiguous_line'; readonly spans: readonly Span[] }

const holdsLine = (span: Span, line: number): boolean =>
  span.startLine <= line && line <= span.endLine
const anyHolds = (stmts: readonly Stmt[], line: number): boolean =>
  stmts.some(s => holdsLine(s.span, line))

/** The single statement of `stmts` whose span holds `line`; two on one line is ambiguous (fail closed). */
function locate(stmts: readonly Stmt[], line: number): Located {
  const hits = stmts.flatMap((stmt, index) => (holdsLine(stmt.span, line) ? [{ stmt, index }] : []))
  const [first, second] = hits
  if (first === undefined) return { kind: 'not_found' }
  if (second !== undefined) return { kind: 'ambiguous_line', spans: hits.map(h => h.stmt.span) }
  return { kind: 'found', ...first }
}

/** Outermost function literal inside `s`'s own expressions whose span holds `line`, else `null`. */
function funcHolding(s: Stmt, line: number): FuncExpr | null {
  let found: FuncExpr | null = null
  const visit = (e: Expr): void => {
    if (found === null && e.kind === 'func' && holdsLine(e.span, line)) found = e
  }
  const shallow: Stmt = s.kind === 'if' || s.kind === 'loop' || s.kind === 'try' ? exprOnly(s) : s
  walkStmt(shallow, { expr: visit, decl: () => undefined })
  return found
}

/** The header expression of a compound statement as a lone expression statement (bodies are located separately). */
function exprOnly(s: Extract<Stmt, { kind: 'if' | 'loop' | 'try' }>): Stmt {
  const head = s.kind === 'if' ? s.test : s.kind === 'loop' ? s.head : null
  return head === null
    ? { kind: 'opaque', grammarType: 'header', span: s.span }
    : { kind: 'expr', expr: head, span: s.span }
}

// ---- dominance --------------------------------------------------------------------------------------------------

/** One branch condition every path to the target passes with the given truth value. */
export interface DominatingCond {
  readonly test: Expr
  readonly holds: boolean
  /** Span of the branch statement that contributes the condition. */
  readonly span: Span
}

export type DominanceResult =
  | { readonly kind: 'reached'; readonly conds: readonly DominatingCond[] }
  /** A preceding statement always exits: the target line is dead code. */
  | { readonly kind: 'unreachable'; readonly exitedBy: Span }
  | { readonly kind: 'not_found' }
  | { readonly kind: 'ambiguous_line'; readonly spans: readonly Span[] }

/**
 * Branch conditions that dominate the statement at `line` inside `body`: enclosing `if` branches, plus earlier
 * sibling `if`s whose one arm always exits (an early-return guard). Conditions do not cross into a nested function
 * (it runs when called, not here), loop / try bodies contribute only their enclosing context, and a line holding two
 * statements is ambiguous.
 */
export function dominatingConds(
  body: readonly Stmt[],
  line: number,
  terminal: TerminalCallPredicate,
): DominanceResult {
  return dominate(body, line, [], terminal)
}

function dominate(
  stmts: readonly Stmt[],
  line: number,
  outer: readonly DominatingCond[],
  terminal: TerminalCallPredicate,
): DominanceResult {
  const at = locate(stmts, line)
  if (at.kind !== 'found') return at
  const conds = [...outer]
  for (const s of stmts.slice(0, at.index)) {
    if (stmtAlwaysExits(s, terminal)) return { kind: 'unreachable', exitedBy: s.span }
    if (s.kind !== 'if') continue
    const [thenExits, elseExits] = [
      alwaysExits(s.then, terminal),
      alwaysExits(s.otherwise, terminal),
    ]
    if (thenExits !== elseExits) conds.push({ test: s.test, holds: elseExits, span: s.span })
  }
  const s = at.stmt
  const reached: DominanceResult = { kind: 'reached', conds }
  switch (s.kind) {
    case 'if': {
      if (holdsLine(s.test.span, line)) return reached
      const inThen = anyHolds(s.then, line)
      if (inThen === anyHolds(s.otherwise, line)) return funcFresh(s, line, terminal) ?? reached
      const arm = { test: s.test, holds: inThen, span: s.span }
      return dominate(inThen ? s.then : s.otherwise, line, [...conds, arm], terminal)
    }
    case 'loop':
      return anyHolds(s.body, line)
        ? dominate(s.body, line, conds, terminal)
        : (funcFresh(s, line, terminal) ?? reached)
    case 'try': {
      const block = [s.body, ...s.handlers, s.finalizer].find(b => anyHolds(b, line))
      return block === undefined ? reached : dominate(block, line, conds, terminal)
    }
    case 'decl': {
      const d = s.decl
      if (d.kind === 'variable') return funcFresh(s, line, terminal) ?? reached
      const inBody = d.kind === 'function' && d.body !== null && anyHolds(d.body, line)
      return inBody && d.body !== null
        ? dominate(d.body, line, [], terminal)
        : { kind: 'reached', conds: [] }
    }
    case 'expr':
    case 'assign':
    case 'return':
    case 'throw':
      return funcFresh(s, line, terminal) ?? reached
    case 'opaque':
      return reached
    default:
      return assertNever(s)
  }
}

/** A line inside a function literal restarts dominance in that literal's body with no inherited conditions. */
function funcFresh(s: Stmt, line: number, terminal: TerminalCallPredicate): DominanceResult | null {
  const fn = funcHolding(s, line)
  return fn === null ? null : dominate(fn.body, line, [], terminal)
}

// ---- bypass -----------------------------------------------------------------------------------------------------

export type BypassReason =
  | 'may_exit'
  | 'conditional'
  | 'loop'
  | 'handler'
  | 'nested_function'
  | 'opaque'

export type BypassResult =
  /** Every path from the start of `body` reaches the statement at the line. */
  | { readonly kind: 'unbypassed' }
  | { readonly kind: 'bypassed'; readonly by: Span; readonly reason: BypassReason }
  | { readonly kind: 'not_found' }
  | { readonly kind: 'ambiguous_line'; readonly spans: readonly Span[] }

/**
 * Whether some path through `body` can skip the statement at `line`: an earlier statement that may leave the unit
 * (return, throw, terminal call, or anything `Opaque`), or a target that only runs conditionally (an `if` arm, a loop
 * body, an exception handler, a nested function). `finally` blocks run on every path and are never bypassed by
 * exits inside their `try`.
 */
export function bypassedBefore(
  body: readonly Stmt[],
  line: number,
  terminal: TerminalCallPredicate,
): BypassResult {
  const at = locate(body, line)
  if (at.kind !== 'found') return at
  const exit = body.slice(0, at.index).find(s => mayExit(s, terminal))
  if (exit !== undefined) {
    return {
      kind: 'bypassed',
      by: exit.span,
      reason: exit.kind === 'opaque' ? 'opaque' : 'may_exit',
    }
  }
  const s = at.stmt
  const bypassed = (reason: BypassReason): BypassResult => ({
    kind: 'bypassed',
    by: s.span,
    reason,
  })
  const nested = (): BypassResult =>
    funcHolding(s, line) === null ? { kind: 'unbypassed' } : bypassed('nested_function')
  switch (s.kind) {
    case 'if':
      if (holdsLine(s.test.span, line)) return nested()
      return anyHolds(s.then, line) || anyHolds(s.otherwise, line)
        ? bypassed('conditional')
        : nested()
    case 'loop':
      return anyHolds(s.body, line) ? bypassed('loop') : nested()
    case 'try':
      if (anyHolds(s.finalizer, line)) return bypassedBefore(s.finalizer, line, terminal)
      if (anyHolds(s.body, line)) return bypassedBefore(s.body, line, terminal)
      return bypassed('handler')
    case 'decl':
      return s.decl.kind === 'variable' ? nested() : bypassed('nested_function')
    case 'expr':
    case 'assign':
    case 'return':
    case 'throw':
      return nested()
    case 'opaque':
      return bypassed('opaque')
    default:
      return assertNever(s)
  }
}

// ---- condition formulas (De Morgan) -------------------------------------------------------------------------------

/**
 * Negation-normal form of a branch condition under a required truth value. `all` / `any` are conjunction /
 * disjunction; `compare` carries the comparison operator already negated when `holds` was false; `flag` is the exact
 * capability-flag form `(v & F)` / `(v & F) != 0` / `(v & F) == F` / `(v & F) == 0` with a single-bit literal or a
 * named `F`. `opaque` is fail-closed: an `any` containing it collapses to `opaque` (an unknown alternative may admit
 * every path), while an `all` keeps its known terms beside it.
 */
export type ConditionFormula =
  | { readonly kind: 'all'; readonly terms: readonly ConditionFormula[] }
  | { readonly kind: 'any'; readonly terms: readonly ConditionFormula[] }
  | { readonly kind: 'truthy'; readonly expr: Expr; readonly holds: boolean }
  | { readonly kind: 'compare'; readonly op: string; readonly left: Expr; readonly right: Expr }
  | { readonly kind: 'flag'; readonly value: Expr; readonly flag: Expr; readonly set: boolean }
  | { readonly kind: 'opaque'; readonly reason: 'opaque_operand' | 'bitwise'; readonly span: Span }

const NOT_OPS = new Set(['!', 'not'])
const AND_OPS = new Set(['&&', 'and'])
const OR_OPS = new Set(['||', 'or'])
const BITWISE_OPS = new Set(['&', '|', '^', '~', '<<', '>>', '>>>', '&^'])
const NEGATED_COMPARISON: ReadonlyMap<string, string> = new Map([
  ['==', '!='],
  ['!=', '=='],
  ['===', '!=='],
  ['!==', '==='],
  ['<>', '=='],
  ['<', '>='],
  ['>=', '<'],
  ['>', '<='],
  ['<=', '>'],
  ['is', 'is not'],
  ['is not', 'is'],
  ['in', 'not in'],
  ['not in', 'in'],
])
const EQUALITY_SET = new Set(['==', '==='])
const EQUALITY_CLEAR = new Set(['!=', '!==', '<>'])

/** De Morgan normal form of `test` under truth value `holds` (see `ConditionFormula`). */
export function conditionFormula(test: Expr, holds: boolean): ConditionFormula {
  if (test.kind === 'opaque') return { kind: 'opaque', reason: 'opaque_operand', span: test.span }
  if (test.kind === 'unary' && NOT_OPS.has(test.op)) return conditionFormula(test.operand, !holds)
  if (test.kind === 'binary' && (AND_OPS.has(test.op) || OR_OPS.has(test.op))) {
    const terms = [conditionFormula(test.left, holds), conditionFormula(test.right, holds)]
    return AND_OPS.has(test.op) === holds ? conjoin(terms) : disjoin(terms)
  }
  const flag = flagForm(test)
  if (flag !== null) return flag.kind === 'flag' ? { ...flag, set: flag.set === holds } : flag
  const unknown = firstUnknown(test)
  if (unknown !== null) return unknown
  if (test.kind === 'binary' && NEGATED_COMPARISON.has(test.op)) {
    const op = holds ? test.op : (NEGATED_COMPARISON.get(test.op) ?? test.op)
    return { kind: 'compare', op, left: test.left, right: test.right }
  }
  return { kind: 'truthy', expr: test, holds }
}

function conjoin(terms: readonly ConditionFormula[]): ConditionFormula {
  return { kind: 'all', terms: terms.flatMap(t => (t.kind === 'all' ? t.terms : [t])) }
}

function disjoin(terms: readonly ConditionFormula[]): ConditionFormula {
  const blocked = terms.find(t => t.kind === 'opaque')
  if (blocked !== undefined) return blocked
  return { kind: 'any', terms: terms.flatMap(t => (t.kind === 'any' ? t.terms : [t])) }
}

/** First `Opaque` or bitwise sub-expression of `e` (pre-order), as an `opaque` formula. */
function firstUnknown(e: Expr): ConditionFormula | null {
  let hit: ConditionFormula | null = null
  const visit = (x: Expr): void => {
    if (hit !== null) return
    if (x.kind === 'opaque') hit = { kind: 'opaque', reason: 'opaque_operand', span: x.span }
    else if ((x.kind === 'binary' || x.kind === 'unary') && BITWISE_OPS.has(x.op)) {
      hit = { kind: 'opaque', reason: 'bitwise', span: x.span }
    }
  }
  walkExpr(e, { expr: visit, decl: () => undefined })
  return hit
}

type FlagFormula = Extract<ConditionFormula, { kind: 'flag' | 'opaque' }>

/**
 * `null` when `test` has no top-level bitwise mask; the exact flag form (`set` read as "holds") when it is one;
 * otherwise `opaque` (multi-bit literal masks, combined masks, shifts, xor, or comparisons other than the four forms).
 */
function flagForm(test: Expr): FlagFormula | null {
  const bitwise: FlagFormula = { kind: 'opaque', reason: 'bitwise', span: test.span }
  if (test.kind === 'binary' && test.op === '&') return maskOf(test) ?? bitwise
  if (
    test.kind !== 'binary' ||
    !(EQUALITY_SET.has(test.op) || EQUALITY_CLEAR.has(test.op) || test.op === '>')
  ) {
    return null
  }
  const leftMask = test.left.kind === 'binary' && test.left.op === '&'
  const rightMask = test.right.kind === 'binary' && test.right.op === '&'
  if (!leftMask && !rightMask) return null
  const [maskExpr, other] = leftMask ? [test.left, test.right] : [test.right, test.left]
  const mask = maskExpr.kind === 'binary' ? maskOf(maskExpr) : null
  if (mask === null || (test.op === '>' && !leftMask)) return bitwise
  const zero = other.kind === 'number' && literalValue(other.raw) === 0
  const sameFlag = sameOperand(other, mask.flag)
  if (zero) return { ...mask, set: !EQUALITY_SET.has(test.op) }
  if (sameFlag && test.op !== '>') return { ...mask, set: EQUALITY_SET.has(test.op) }
  return bitwise
}

function maskOf(
  e: Extract<Expr, { kind: 'binary' }>,
): Extract<ConditionFormula, { kind: 'flag' }> | null {
  const named = (x: Expr): boolean => x.kind === 'ident' || x.kind === 'member'
  const singleBit = (x: Expr): boolean => {
    const n = x.kind === 'number' ? literalValue(x.raw) : null
    return n !== null && n > 0 && Number.isInteger(Math.log2(n))
  }
  if (!(named(e.left) || e.left.kind === 'call') || firstUnknown(e.left) !== null) return null
  if (!(named(e.right) || singleBit(e.right))) return null
  return { kind: 'flag', value: e.left, flag: e.right, set: true }
}

/** Integer value of a numeric literal as written (radix prefixes, `_` separators, integer suffixes), else `null`. */
function literalValue(raw: string): number | null {
  const digits = raw.replace(/_/g, '').replace(/[uUlLnN]+$/, '')
  const n = /^0[xXbBoO]/.test(digits)
    ? Number(digits)
    : /^\d+$/.test(digits)
      ? Number.parseInt(digits, 10)
      : NaN
  return Number.isSafeInteger(n) ? n : null
}

/** Structural equality of two flag operands (names, member paths, and numeric literal values). */
function sameOperand(a: Expr, b: Expr): boolean {
  if (a.kind === 'ident' && b.kind === 'ident') return a.name === b.name
  if (a.kind === 'member' && b.kind === 'member')
    return a.property === b.property && sameOperand(a.object, b.object)
  if (a.kind === 'number' && b.kind === 'number')
    return literalValue(a.raw) !== null && literalValue(a.raw) === literalValue(b.raw)
  return false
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
