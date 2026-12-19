/**
 * Guard-anchor verification of structural PHP principal guards (`layer: discovery`), read from the polyglot syntax IR
 * (`../syntax/specs/php.ts` lowering: `elseif`, `switch`, PHP 8 `match` and alternative `if: ... endif;` syntax all lower
 * to plain `if` chains, `exit` to a value-less `throw`). An anchored `if (!<principal predicate>) { <deny> }` verifies
 * only when it dominates its entrypoint scope, its receiver is session-traced (or a free predicate whose in-repo body
 * reads the session), its predicate reads literal arguments only (else `entity_binding_guard`), its consequent exits
 * (natively, or through calls whose every in-repo declaration always exits), and its enclosing request-parameter
 * dispatch branches are selected by the probed operation key's query (else `operation_unbound`). The role is the
 * predicate member itself as an OPAQUE token (`isAdministrator` -> `isadministrator`): a member name is never mapped
 * onto a role vocabulary.
 *
 *   - Dominance: a guard nested in a non-dispatch branch / loop, or preceded in its block (or an enclosing block) by a
 *     statement that may leave (`return` / `throw` / `exit` / `die` / `break` / `continue`, or any `Opaque` statement
 *     other than an include or inline HTML), guards only some requests. In a `try` body it dominates only when every
 *     `catch` exits; the catches' exits join the guard's deny.
 *   - Dispatch binding: the `then` arm of `<subject> == 'v'` (`$_GET['mode']`, or a `$v` every assignment of which reads
 *     one request parameter) binds only operation keys whose query selects `v`; an `||` of labels (joined `switch`
 *     fallthrough labels) binds each; an `else` arm continuing the chain on the same parameter adds no frame, while a
 *     final `else` / `default` arm is a plain branch. An unresolvable subject binds none.
 *   - Callee identity: a deny callee resolves by IR call form (free `f()` -> file-level functions, `$o->f()` /
 *     `C::f()` -> class methods) over its in-repo declarations; no declaration means no deny (fail closed).
 *   - Principal tracing: a receiver is session-traced when it is `$_SESSION`, or derived (transitively, across the
 *     file's literal include closure) from it, and never assigned from request input (or from an `Opaque` right-hand
 *     side, such as a ternary, that may read it unseen) in the anchored file.
 *   - Else-arm guards: `if (!<predicate>) { header('Location: ...'); } else { <protected body> }` denies without
 *     exiting when the `if` has one plain `else` arm (an `else` holding a lone `if` reads as an `elseif` chain: fail
 *     closed), its consequent issues an HTTP redirect / deny status at its top level (natively or through calls whose
 *     every in-repo body does), and nothing operative runs after it: walking out of each enclosing arm / loop, the next
 *     operative sibling must be a bare leave (`return` without calls, `exit` / `die`; `break` / `continue` leave their
 *     loop), with function / file scope ends terminal and `try` blocks fail closed.
 *   - A guard line inside an `Opaque` statement (a `switch` arm the lowering cannot express) never verifies.
 *
 * Syntax: every file is read through the policy context's own deadline-bound syntax source (`RepoPolicyContext.syntax`,
 * the index the whole-repo model was extracted through), so a file lowers once per owner, never per call.
 */
import { posix } from 'node:path'

import type { RepoPolicyContext } from './cam-guard-polyglot-linkage.ts'
import { opaqueRole } from './cam-guard-role-operands.ts'
import { isHttpAuthDeniedStatus } from '../../core/http/next-flight.ts'
import { syntaxFileOf } from './policy-syntax-phase.ts'
import { walkStmts } from '../syntax/flow.ts'
import type { Decl, Expr, ParsedSyntaxFile, Span, Stmt } from '../syntax/polyglot-ir.ts'
import {
  isPhpExitConstruct,
  PHP_INCLUDE_DIR,
  PHP_OPAQUE_CONTROL,
  phpSuperglobalState,
} from '../syntax/specs/php.ts'

export interface PhpStructuralHit {
  readonly roles: readonly string[]
  readonly line: number
  readonly pattern: string
  readonly symbol: string
  readonly crossFile: boolean
}

export type PhpStructuralOutcome =
  | { readonly kind: 'hits'; readonly hits: readonly PhpStructuralHit[] }
  | {
      readonly kind: 'rejected'
      readonly reason:
        | 'entity_binding_guard'
        | 'vacuous_guard'
        | 'no_role_guard_ast'
        | 'operation_unbound'
    }
  /** No structural principal guard heads the anchor line: the shared polyglot path decides. */
  | { readonly kind: 'not_structural' }

export interface PhpAnchorCtx {
  readonly policy: RepoPolicyContext
  readonly relPath: string
  readonly source: string
  readonly line: number
  readonly operationKey: string
}
// @syntactic-regex: Case-insensitive .php filename suffix.
const PHP_EXT_RE = /\.php$/i
export const isPhpSource = (relPath: string): boolean => PHP_EXT_RE.test(relPath)

// ---- grammar facts (language builtins from `../syntax/specs/php.ts`, never framework vocabulary) ------------------

/** Read of an `Opaque` sub-expression (no identifier spells it): may read request input, never the session. */
const UNSEEN_READ = '#opaque'
/** A `$_GET` / `$_POST` / `$_REQUEST` read: the name-addressed request parameters a probed operation key carries. */
const isRequestParamVar = (name: string): boolean =>
  phpSuperglobalState(name) === 'request_parameter'
const isSessionVar = (name: string): boolean => phpSuperglobalState(name) === 'session'
// @syntactic-regex: PHP value-test forms in parsed identifiers (isset, empty, is_*).
const TYPE_TEST_RE = /^(?:isset|empty|is_\w+)$/
const DENY_STATUS_CALL = 'http_response_code'
const HEADER_CALL = 'header'
// @syntactic-regex: Location and selected HTTP status lines in decoded header strings.
const REDIRECT_VALUE_RE = /^\s*(?:Location\s*:|HTTP\/[\d.]+\s+(?:30[1278]|40[13])\b)/i
/** `Opaque` statements that never transfer control: folded includes and inline HTML. */
const isInertOpaque = (grammarType: string): boolean =>
  PHP_OPAQUE_CONTROL.inert.includes(grammarType)
// @syntactic-regex: Word-character spelling for a parsed PHP callable member.
const WORD_RE = /^\w+$/
// @syntactic-regex: Operation-key query up to whitespace or a fragment.
const OPERATION_QUERY_RE = /\?([^\s#]*)/

// ---- context syntax ---------------------------------------------------------------------------------------------

type ParseFile = (rel: string, text: string) => ParsedSyntaxFile | null

/** The anchor's reader over its policy context's syntax source; unparsed files read as `null` (fail closed). */
function parserOf(ctx: PhpAnchorCtx): ParseFile {
  return (rel, text) => {
    const sf = syntaxFileOf(ctx.policy.syntax, rel, text)
    return sf.kind === 'parsed' ? sf : null
  }
}

// ---- IR helpers -------------------------------------------------------------------------------------------------

type Call = Extract<Expr, { kind: 'call' }>
const holds = (span: Span, line: number): boolean => span.startLine <= line && line <= span.endLine
const identName = (e: Expr): string | null =>
  // @syntactic-regex: Strip the PHP root namespace separator from a parsed identifier.
  e.kind === 'ident' ? e.name.replace(/^\\/, '') : null
const isCallTo = (e: Expr, named: (name: string) => boolean): e is Call =>
  e.kind === 'call' && named((identName(e.callee) ?? '').toLowerCase())
/** `die(..)` / `exit(..)` in expression position, or a bare `die` / `exit` name. */
const isExitExpr = (e: Expr): boolean =>
  isCallTo(e, isPhpExitConstruct) || isPhpExitConstruct(identName(e) ?? '')
const isLiteral = (e: Expr): boolean =>
  e.kind === 'string' ||
  e.kind === 'number' ||
  e.kind === 'bool' ||
  e.kind === 'null' ||
  (e.kind === 'unary' && e.op === '-' && e.operand.kind === 'number')
/** Literal argument tokens: literals, bare constants (`ROLE_X`, `true`) and class constants (`Role::ADMIN`). */
const isConstantArg = (e: Expr): boolean =>
  isLiteral(e) ||
  (e.kind === 'ident' && !e.name.startsWith('$')) ||
  (e.kind === 'member' && e.object.kind === 'ident' && !e.object.name.startsWith('$'))

/** Every expression of `stmts` (nested function bodies included), pre-order. */
function exprsOf(stmts: readonly Stmt[]): Expr[] {
  const out: Expr[] = []
  walkStmts(stmts, { expr: e => out.push(e), decl: () => undefined })
  return out
}
const exprStmt = (e: Expr): Stmt => ({ kind: 'expr', expr: e, span: e.span })
const identsIn = (e: Expr): Set<string> =>
  new Set(
    exprsOf([exprStmt(e)]).flatMap(x =>
      x.kind === 'ident' ? [x.name] : x.kind === 'opaque' ? [UNSEEN_READ] : [],
    ),
  )

/** Statements of a file scope in source order: top-level code plus the declarations the lowering hoists out of it. */
function fileStmts(sf: ParsedSyntaxFile): Stmt[] {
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
function assignmentsOf(sf: ParsedSyntaxFile): { readonly name: string; readonly rhs: Expr }[] {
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
function functionsOf(sf: ParsedSyntaxFile): {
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

// ---- guard grammar ----------------------------------------------------------------------------------------------

type CalleeForm = 'free' | 'method'
interface Callee {
  readonly name: string
  readonly form: CalleeForm
}
/** How a guard's consequent exits: a native exit, or calls whose in-repo bodies must always exit. */
type Deny =
  | { readonly kind: 'native' }
  | { readonly kind: 'calls'; readonly callees: readonly Callee[] }
  | { readonly kind: 'none' }
const NONE: Deny = { kind: 'none' }

/** One request-parameter dispatch branch enclosing a statement (`param` null: subject not traced to a parameter). */
interface PhpDispatch {
  readonly param: string | null
  readonly values: readonly string[]
}

type Frame =
  | { readonly kind: 'dispatch'; readonly d: PhpDispatch }
  | { readonly kind: 'branch' }
  /** A `try` body; `exit` joins how its catches exit (`none`: some catch can fall through past the `try`). */
  | { readonly kind: 'try'; readonly exit: Deny }

type BlockKind = 'scope' | 'arm' | 'loop' | 'try'
interface Block {
  readonly kind: BlockKind
  readonly stmts: readonly Stmt[]
  /** The statement holding this block and its own block (`null` for a file / function scope). */
  readonly parent: Placed | null
}
interface Placed {
  readonly stmt: Stmt
  readonly index: number
  readonly block: Block
  readonly frames: readonly Frame[]
}

interface PhpGuard {
  readonly placed: Placed & { readonly stmt: Extract<Stmt, { kind: 'if' }> }
  readonly receiver: string | null
  readonly member: string
  /** False when the predicate reads a non-literal argument: an entity / object check, never a role. */
  readonly literalArgs: boolean
  readonly deny: Deny
  readonly dispatch: readonly PhpDispatch[]
  readonly dominates: boolean
  readonly text: string
}

/** The negated principal predicate of a guard condition, else null (connectives, comparisons, chained receivers). */
function predicateOf(
  test: Expr,
): { receiver: string | null; member: string; literalArgs: boolean } | null {
  if (test.kind !== 'unary' || test.op !== '!') return null
  const e = test.operand
  const receiverOf = (o: Expr): string | null =>
    o.kind === 'ident' && o.name.startsWith('$') ? o.name : null
  const pred = ((): { receiver: string | null; member: string; args: readonly Expr[] } | null => {
    if (e.kind === 'member' && receiverOf(e.object) !== null)
      return { receiver: receiverOf(e.object), member: e.property, args: [] }
    if (e.kind === 'index' && receiverOf(e.object) !== null && e.index.kind === 'string')
      return { receiver: receiverOf(e.object), member: e.index.value, args: [] }
    if (e.kind !== 'call') return null
    const args = e.args.map(a => a.value)
    if (e.callee.kind === 'member' && receiverOf(e.callee.object) !== null)
      return { receiver: receiverOf(e.callee.object), member: e.callee.property, args }
    const fn = identName(e.callee)
    return fn !== null && !fn.startsWith('$') && !TYPE_TEST_RE.test(fn)
      ? { receiver: null, member: fn, args }
      : null
  })()
  if (pred === null || !WORD_RE.test(pred.member)) return null
  return {
    receiver: pred.receiver,
    member: pred.member,
    literalArgs: pred.args.every(isConstantArg),
  }
}

/** Callee of an unconditional call statement (`f(..)` free, `$o->f(..)` / `C::f(..)` method), else null. */
function calleeOf(s: Stmt): Callee | null {
  if (s.kind !== 'expr' || s.expr.kind !== 'call') return null
  const c = s.expr.callee
  const free = identName(c)
  if (free !== null && !free.startsWith('$')) return { name: free, form: 'free' }
  return c.kind === 'member' && WORD_RE.test(c.property)
    ? { name: c.property, form: 'method' }
    : null
}

/** True when `s` always leaves a `catch` (exit / die / throw / non-`true` return; never a deny status). */
function catchExits(s: Stmt): boolean {
  if (s.kind === 'throw') return true
  if (s.kind === 'return') return !(s.value?.kind === 'bool' && s.value.value)
  return s.kind === 'expr' && isExitExpr(s.expr)
}

/** Native deny forms of a guard consequent: catch exits plus `http_response_code(401|403)`. */
function nativeDeny(s: Stmt): boolean {
  if (catchExits(s)) return true
  if (s.kind !== 'expr' || !isCallTo(s.expr, n => n === DENY_STATUS_CALL)) return false
  const status = s.expr.args[0]?.value
  if (status?.kind !== 'number') return false
  // Only a canonical decimal literal names its own code (`0403` is octal 259 in PHP).
  const code = Number(status.raw)
  return String(code) === status.raw && isHttpAuthDeniedStatus(code)
}

function denyOf(body: readonly Stmt[], native: (s: Stmt) => boolean): Deny {
  const callees: Callee[] = []
  for (const s of body) {
    if (native(s)) return { kind: 'native' }
    const c = calleeOf(s)
    if (c !== null) callees.push(c)
  }
  return callees.length > 0 ? { kind: 'calls', callees } : NONE
}

/**
 * Both exits at once: `native` is neutral, `none` absorbs, and two call sets keep only callees both name (each side's
 * `calls` holds when one of its unconditional callees always exits, so a shared one makes both hold).
 */
function joinDeny(a: Deny, b: Deny): Deny {
  if (a.kind === 'native') return b
  if (b.kind === 'native') return a
  if (a.kind === 'none' || b.kind === 'none') return NONE
  const callees = a.callees.filter(c => b.callees.some(o => o.name === c.name && o.form === c.form))
  return callees.length > 0 ? { kind: 'calls', callees } : NONE
}

/** True when `e` names an exit (`die(..)`, bare `die` / `exit`) anywhere outside nested function bodies. */
function exprLeaves(e: Expr): boolean {
  return exprsOf([exprStmt(e)]).some(isExitExpr)
}

/** True when some path through `s` may leave its block (fail closed on every `Opaque` but includes / inline HTML). */
function mayLeave(s: Stmt): boolean {
  switch (s.kind) {
    case 'return':
    case 'throw':
      return true
    case 'opaque':
      return !isInertOpaque(s.grammarType)
    case 'expr':
      return exprLeaves(s.expr)
    case 'assign':
      return exprLeaves(s.value)
    case 'if':
      return exprLeaves(s.test) || [...s.then, ...s.otherwise].some(mayLeave)
    case 'loop':
      return (s.head !== null && exprLeaves(s.head)) || s.body.some(mayLeave)
    case 'try':
      return [...s.body, ...s.handlers.flat(), ...s.finalizer].some(mayLeave)
    case 'decl':
      return s.decl.kind === 'variable' && s.decl.value !== null && exprLeaves(s.decl.value)
    default:
      return assertNever(s)
  }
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
function paramOf(sf: ParsedSyntaxFile, subject: Expr): string | null {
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
function dispatchTest(test: Expr): { readonly subject: Expr; readonly values: string[] } | null {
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

// ---- structure walk ---------------------------------------------------------------------------------------------

interface PhpStructure {
  readonly sf: ParsedSyntaxFile
  readonly guards: readonly PhpGuard[]
  readonly placed: readonly Placed[]
}

function structureOf(sf: ParsedSyntaxFile, source: string): PhpStructure {
  const guards: PhpGuard[] = []
  const placed: Placed[] = []
  const params = new Map<Expr, string | null>()
  const dispatchOf = (test: Expr): PhpDispatch | null => {
    const t = dispatchTest(test)
    if (t === null) return null
    if (!params.has(t.subject)) params.set(t.subject, paramOf(sf, t.subject))
    return { param: params.get(t.subject) ?? null, values: t.values }
  }
  const scope = (stmts: readonly Stmt[]): void =>
    walk({ kind: 'scope', stmts, parent: null }, [], false)
  const decl = (d: Decl): void => {
    if (d.kind === 'function' && d.body !== null) scope(d.body)
    if (d.kind === 'type') for (const m of d.members) decl(m)
  }
  const walk = (block: Block, frames: readonly Frame[], exitedBefore: boolean): void => {
    let left = exitedBefore
    block.stmts.forEach((s, index) => {
      const at: Placed = { stmt: s, index, block, frames }
      placed.push(at)
      const sub = (kind: BlockKind, stmts: readonly Stmt[], fs: readonly Frame[]): void =>
        walk({ kind, stmts, parent: at }, fs, left)
      let isGuard = false
      switch (s.kind) {
        case 'decl':
          decl(s.decl)
          break
        case 'loop':
          sub('loop', s.body, [...frames, { kind: 'branch' }])
          break
        case 'try': {
          const exit = s.handlers
            .map(h => denyOf(h, catchExits))
            .reduce(joinDeny, { kind: 'native' })
          sub('try', s.body, [...frames, { kind: 'try', exit }])
          for (const b of [...s.handlers, s.finalizer])
            sub('try', b, [...frames, { kind: 'branch' }])
          break
        }
        case 'if': {
          const pred = predicateOf(s.test)
          if (pred) {
            const own = denyOf(s.then, nativeDeny)
            isGuard = own.kind !== 'none'
            guards.push({
              placed: { ...at, stmt: s },
              ...pred,
              deny: frames.reduce(
                (d, f) => (f.kind === 'try' && f.exit.kind !== 'none' ? joinDeny(d, f.exit) : d),
                own,
              ),
              dispatch: frames.flatMap(f => (f.kind === 'dispatch' ? [f.d] : [])),
              dominates:
                !left &&
                frames.every(
                  f => f.kind === 'dispatch' || (f.kind === 'try' && f.exit.kind !== 'none'),
                ),
              text: `if (${source.slice(s.test.span.startOffset, s.test.span.endOffset)})`.replace(
                // @syntactic-regex: Fold whitespace in the displayed guard snippet.
                /\s+/g,
                ' ',
              ),
            })
          }
          const d = dispatchOf(s.test)
          sub('arm', s.then, [...frames, d ? { kind: 'dispatch', d } : { kind: 'branch' }])
          const [only, ...more] = s.otherwise
          const next = only?.kind === 'if' && more.length === 0 ? dispatchOf(only.test) : null
          const chained = d !== null && next !== null && d.param !== null && next.param === d.param
          sub('arm', s.otherwise, chained ? frames : [...frames, { kind: 'branch' }])
          break
        }
        case 'expr':
        case 'assign':
        case 'return':
        case 'throw':
        case 'opaque':
          break
        default:
          assertNever(s)
      }
      if (!isGuard && s.kind !== 'decl' && mayLeave(s)) left = true
    })
  }
  scope(fileStmts(sf))
  return { sf, guards, placed }
}

/** The principal guard whose `if` header spans `line`. */
const guardAtLine = (s: PhpStructure, line: number): PhpGuard | undefined =>
  s.guards.find(
    g => g.placed.stmt.span.startLine <= line && line <= g.placed.stmt.test.span.endLine,
  )

/** True when `line` lies inside an `Opaque` statement (structure unknown: never verifies). */
const inOpaque = (s: PhpStructure, line: number): boolean =>
  s.placed.some(p => p.stmt.kind === 'opaque' && holds(p.stmt.span, line))

/** Dispatch branches enclosing the innermost statement spanning `line`. */
function dispatchAt(s: PhpStructure, line: number): readonly PhpDispatch[] {
  const span = (p: Placed): number => p.stmt.span.endOffset - p.stmt.span.startOffset
  const holding = s.placed
    .filter(p => holds(p.stmt.span, line))
    .sort((a, b) => span(a) - span(b))[0]
  return holding ? holding.frames.flatMap(f => (f.kind === 'dispatch' ? [f.d] : [])) : []
}

/** True when the operation key's query (`... ?mode=delete`) selects every dispatch branch (a null param never does). */
function dispatchServes(dispatch: readonly PhpDispatch[], operationKey: string): boolean {
  const rawQuery = OPERATION_QUERY_RE.exec(operationKey)?.[1]
  const query = rawQuery === undefined ? null : new URLSearchParams(rawQuery)
  /** Last value the probed query gives `param` (`null`: no query, or a subject never traced to a parameter). */
  const selected = (param: string | null): string | null =>
    query === null || param === null ? null : (query.getAll(param).at(-1) ?? null)
  return dispatch.every(d => {
    const value = selected(d.param)
    return value !== null && d.values.includes(value)
  })
}

// ---- in-repo resolution -----------------------------------------------------------------------------------------

interface Repo {
  readonly ctx: PhpAnchorCtx
  readonly parse: ParseFile
}

const fileOf = (repo: Repo, rel: string): ParsedSyntaxFile | null => {
  if (rel === repo.ctx.relPath) return repo.parse(rel, repo.ctx.source)
  const lines = isPhpSource(rel) ? repo.ctx.policy.linesOf(rel) : null
  return lines ? repo.parse(rel, lines.join('\n')) : null
}

/** In-repo PHP declarations of `callee`, resolved by IR declaration identity (free function vs class method). */
function declarationsOf(
  repo: Repo,
  callee: Callee,
): readonly Extract<Decl, { kind: 'function' }>[] {
  const files = new Set(repo.ctx.policy.declarationsOf(callee.name).map(d => d.file))
  return [...files].flatMap(rel => {
    const sf = fileOf(repo, rel)
    if (sf === null) return []
    const fns = functionsOf(sf)
    return (callee.form === 'free' ? fns.free : fns.methods).filter(f => f.name === callee.name)
  })
}

/** True when every in-repo declaration of some callee satisfies `body` (none declared: never). */
const calleesSatisfy = (
  repo: Repo,
  deny: Deny,
  body: (stmts: readonly Stmt[]) => boolean,
): boolean =>
  deny.kind === 'calls' &&
  deny.callees.some(c => {
    const decls = declarationsOf(repo, c)
    return decls.length > 0 && decls.every(d => d.body !== null && body(d.body))
  })

/** True when some path through `s` may return, or hide control flow in an `Opaque` statement (closures excluded). */
function mayReturn(s: Stmt): boolean {
  switch (s.kind) {
    case 'return':
      return true
    case 'opaque':
      return !isInertOpaque(s.grammarType)
    case 'if':
      return [...s.then, ...s.otherwise].some(mayReturn)
    case 'loop':
      return s.body.some(mayReturn)
    case 'try':
      return [...s.body, ...s.handlers.flat(), ...s.finalizer].some(mayReturn)
    case 'expr':
    case 'assign':
    case 'throw':
    case 'decl':
      return false
    default:
      return assertNever(s)
  }
}

/**
 * Path dominance: a top-level statement satisfying `hit` is reached on every path through `stmts` that does not exit
 * the process first, i.e. no earlier statement may return or hide control flow (an earlier exit still denies).
 */
function dominatedBy(stmts: readonly Stmt[], hit: (s: Stmt) => boolean): boolean {
  for (const s of stmts) {
    if (hit(s)) return true
    if (mayReturn(s)) return false
  }
  return false
}

/** A body every path of which exits (`exit` / `die` / `throw`): `if ($soft) return; exit;` never does. */
const bodyExits = (stmts: readonly Stmt[]): boolean =>
  dominatedBy(stmts, s => s.kind !== 'return' && catchExits(s))

/** A literal redirect / deny-status `header(...)` call every path of `stmts` reaches at its top level. */
const redirects = (stmts: readonly Stmt[]): boolean =>
  dominatedBy(stmts, s => {
    if (s.kind !== 'expr' || !isCallTo(s.expr, n => n === HEADER_CALL)) return false
    const v = s.expr.args[0]?.value
    const text =
      v?.kind === 'string'
        ? v.value
        : v?.kind === 'template' && v.parts[0]?.kind === 'text'
          ? v.parts[0].value
          : null
    return text !== null && REDIRECT_VALUE_RE.test(text)
  })

/** True when the guard's consequent always exits: natively, or via calls whose every in-repo declaration exits. */
const guardDenies = (repo: Repo, g: PhpGuard): boolean =>
  g.deny.kind === 'native' || calleesSatisfy(repo, g.deny, bodyExits)

type Leave = 'unit' | 'loop' | null
/** A bare leave: call-free `return`, `exit` / `die` with literal operands (`unit`), or `break` / `continue` (`loop`). */
function bareLeave(s: Stmt): Leave {
  if (s.kind === 'return')
    return s.value === null || !exprsOf([exprStmt(s.value)]).some(e => e.kind === 'call')
      ? 'unit'
      : null
  if (s.kind === 'throw') return s.value === null || isLiteral(s.value) ? 'unit' : null
  if (s.kind === 'opaque')
    return PHP_OPAQUE_CONTROL.loopLeave.includes(s.grammarType) ? 'loop' : null
  if (s.kind !== 'expr') return null
  if (isPhpExitConstruct(identName(s.expr) ?? '')) return 'unit'
  return isCallTo(s.expr, isPhpExitConstruct) && s.expr.args.every(a => isLiteral(a.value))
    ? 'unit'
    : null
}

/** True when nothing operative runs after `p` for a principal the guard denied (see module doc). */
function nothingFollows(p: Placed): boolean {
  for (let cur: Placed | null = p; cur !== null;) {
    const rest = cur.block.stmts
      .slice(cur.index + 1)
      .filter(s => s.kind !== 'decl' || s.decl.kind === 'variable')
    const [first] = rest
    if (first !== undefined) {
      const leave = bareLeave(first)
      if (leave === 'unit') return true
      if (leave === null) return false
      let loop: Placed | null = cur.block.parent
      while (loop !== null && loop.stmt.kind !== 'loop') loop = loop.block.parent
      cur = loop
      if (cur === null) return false
      continue
    }
    if (cur.block.kind === 'scope') return true
    if (cur.block.kind === 'try') return false
    cur = cur.block.parent
  }
  return false
}

/** True when the guard protects its body through its `else` arm and its consequent redirects (see module doc). */
function elseArmGuards(repo: Repo, g: PhpGuard): boolean {
  const { then, otherwise } = g.placed.stmt
  const [only, ...more] = otherwise
  if (otherwise.length === 0 || (only?.kind === 'if' && more.length === 0)) return false
  return (redirects(then) || calleesSatisfy(repo, g.deny, redirects)) && nothingFollows(g.placed)
}

/** Includes a file names by literal path (`__DIR__` folded onto the including file's directory). */
function includesOf(rel: string, sf: ParsedSyntaxFile): string[] {
  return sf.imports.flatMap(imp => {
    const lit = imp.source.startsWith(PHP_INCLUDE_DIR)
      ? imp.source.slice(PHP_INCLUDE_DIR.length)
      : imp.source
    if (!isPhpSource(lit)) return []
    // @syntactic-regex: Trim leading POSIX separators before resolving the include path.
    const p = posix.normalize(posix.join(posix.dirname(rel), lit.replace(/^\/+/, '')))
    return p.startsWith('..') ? [] : [p]
  })
}

/** Variables assignments of `files` derive (transitively, fixpoint across files) from a seed identifier. */
function taintedVars(
  files: readonly ParsedSyntaxFile[],
  isSeed: (read: string) => boolean,
): Set<string> {
  const assigns = files.flatMap(assignmentsOf).map(a => ({ name: a.name, reads: identsIn(a.rhs) }))
  const out = new Set<string>()
  for (let grew = true; grew;) {
    grew = false
    for (const a of assigns) {
      if (out.has(a.name) || ![...a.reads].some(x => isSeed(x) || out.has(x))) continue
      out.add(a.name)
      grew = true
    }
  }
  return out
}

/** Session-derived variables of the anchored file and its literal include closure (cycle-safe). */
function sessionVars(repo: Repo, anchored: ParsedSyntaxFile): Set<string> {
  const seen = new Set<string>([repo.ctx.relPath])
  const files: ParsedSyntaxFile[] = []
  const queue: [string, ParsedSyntaxFile][] = [[repo.ctx.relPath, anchored]]
  for (let item = queue.shift(); item; item = queue.shift()) {
    files.push(item[1])
    for (const next of includesOf(item[0], item[1])) {
      if (seen.has(next)) continue
      seen.add(next)
      const sf = fileOf(repo, next)
      if (sf !== null) queue.push([next, sf])
    }
  }
  return taintedVars(files, isSessionVar)
}

/** True when the predicate reads the session principal (see module doc). */
function principalTraced(repo: Repo, s: PhpStructure, g: PhpGuard): boolean {
  if (g.receiver !== null && isSessionVar(g.receiver)) return true
  if (g.receiver !== null) {
    const requestRead = (x: string): boolean => x === UNSEEN_READ || isRequestParamVar(x)
    if (taintedVars([s.sf], requestRead).has(g.receiver)) return false
    return sessionVars(repo, s.sf).has(g.receiver)
  }
  const decls = declarationsOf(repo, { name: g.member, form: 'free' })
  const vars = sessionVars(repo, s.sf)
  const body = decls.length === 1 ? decls[0]!.body : null
  return (
    body !== null &&
    exprsOf(body).some(e => e.kind === 'ident' && (isSessionVar(e.name) || vars.has(e.name)))
  )
}

// ---- entry points -----------------------------------------------------------------------------------------------

/** Structural PHP principal guard verification of one anchor (see module doc). */
export function phpStructuralAnchorHits(ctx: PhpAnchorCtx): PhpStructuralOutcome {
  const repo: Repo = { ctx, parse: parserOf(ctx) }
  const sf = fileOf(repo, ctx.relPath)
  if (sf === null) return { kind: 'rejected', reason: 'no_role_guard_ast' }
  const s = structureOf(sf, ctx.source)
  const g = guardAtLine(s, ctx.line)
  if (!g)
    return inOpaque(s, ctx.line)
      ? { kind: 'rejected', reason: 'no_role_guard_ast' }
      : { kind: 'not_structural' }
  if (!g.literalArgs) return { kind: 'rejected', reason: 'entity_binding_guard' }
  if (!guardDenies(repo, g) && !elseArmGuards(repo, g))
    return { kind: 'rejected', reason: 'vacuous_guard' }
  if (!g.dominates || !principalTraced(repo, s, g))
    return { kind: 'rejected', reason: 'no_role_guard_ast' }
  if (!dispatchServes(g.dispatch, ctx.operationKey))
    return { kind: 'rejected', reason: 'operation_unbound' }
  const role = opaqueRole(g.member)
  if (role === undefined) return { kind: 'rejected', reason: 'no_role_guard_ast' }
  const line = g.placed.stmt.span.startLine
  const hit = {
    roles: [role],
    line,
    pattern: g.text,
    symbol: g.receiver ?? g.member,
    crossFile: false,
  }
  return { kind: 'hits', hits: [hit] }
}

/**
 * True when a polyglot guard at `line` of the anchored PHP source sits in no request-parameter dispatch branch the
 * probed operation key does not select (a `mode=delete` guard never binds `mode=save`); an unparsed source or a line
 * inside an `Opaque` statement never serves.
 */
export function phpGuardLineServes(ctx: PhpAnchorCtx, line: number): boolean {
  const sf = parserOf(ctx)(ctx.relPath, ctx.source)
  if (sf === null) return false
  const s = structureOf(sf, ctx.source)
  return !inOpaque(s, line) && dispatchServes(dispatchAt(s, line), ctx.operationKey)
}

function assertNever(value: never): never {
  throw new Error(`unhandled PHP structural IR variant: ${JSON.stringify(value)}`)
}
