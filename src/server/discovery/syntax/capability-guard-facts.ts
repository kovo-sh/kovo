/**
 * Single-deny-exit capability guard facts over the polyglot syntax IR (C61 / c68 W1-C61-IR): pure `Decl` / `Stmt` /
 * `Expr` values in, plain facts out. A guard confers an opaque capability token ONLY when its in-repo definition is
 * structurally one predicate that denies before the handler runs:
 *
 *   - `dominatesHandlerEntry`: the deny test precedes every invocation of the continuation (the wrapped handler / next)
 *     in the same statement list, or is the handler's first statement (entry guards);
 *   - `pureSinglePredicate`: the test, under leading negations, is ONE operator-free read (identifier / member / call
 *     tree; no `&&` / `||` / comparison, no closure);
 *   - `requestInputFree`: the test reads no literal-keyed or subscripted value (string / number / symbol / template
 *     literal or index), so no path / query / body field can steer it;
 *   - `extraStateBranchFree`: the guard has exactly one branch statement (no ownership / workflow-state `if`, loop or
 *     `try` beside the capability test);
 *   - `alwaysDeniesWithoutContinuation`: the deny branch always denies through a dominating exit (`flow.ts`
 *     `alwaysDeniesDominating`: no nested return, loop, `try` or unlowered region) and never reaches the continuation.
 *
 * The token is the application site's literal (`pm("lists_manage")`, `@has_perm("x")`) bound to the ONE definition
 * parameter the test reads (taint through assignments), or the accessor name an entry guard reads. Tokens stay opaque:
 * no role, permission or guard NAME is ever interpreted, and framework grammar (which annotations are declarative
 * pre-invocation guards) is caller-supplied. Every miss is fail closed: no fact.
 */
import { alwaysDeniesDominating, walkStmts, type TerminalCallPredicate } from './flow.ts'
import {
  loweredComplete,
  loweredOpaqueBlocked,
  unwrapLoweredOrFailClosed,
  type LoweredIrResult,
} from './lowered-ir-result.ts'
import type {
  Annotation,
  Decl,
  Expr,
  Opaque,
  Param,
  ParsedSyntaxFile,
  Stmt,
} from './polyglot-ir.ts'
import {
  callsDeep,
  exprsIn,
  flatStmts,
  identsIn,
  nestedBodies,
  rootIdent,
  taintedIdents,
} from './taint.ts'

/** The five structural premises of a single-deny-exit capability guard (all must hold for a fact). */
export interface CapabilityGuardShape {
  readonly dominatesHandlerEntry: boolean
  readonly pureSinglePredicate: boolean
  readonly requestInputFree: boolean
  readonly extraStateBranchFree: boolean
  readonly alwaysDeniesWithoutContinuation: boolean
}

/** A proven single-deny-exit capability guard at one application site; `token` is opaque, never interpreted. */
export interface SingleDenyExitCapabilityFact {
  readonly kind: 'single_deny_exit_capability'
  /** Guard callee / annotation / accessor name exactly as applied. */
  readonly guard: string
  readonly token: string
  /** Repo-relative file and 1-based line of the application site (decorator, annotation, registration, entry test). */
  readonly file: string
  readonly line: number
}

/** A capability fact applied to one declared handler (route verification happens against the caller's route table). */
export interface HandlerCapabilityApplication {
  readonly handler: string
  /** Enclosing type of a method handler, else `null`. */
  readonly cls: string | null
  readonly fact: SingleDenyExitCapabilityFact
}

/** Shape of one guard definition plus the definition parameter carrying the token (`null`: none or several). */
export interface GuardDefinitionAssessment {
  readonly shape: CapabilityGuardShape
  readonly tokenParam: number | null
}

type IfStmt = Extract<Stmt, { kind: 'if' }>
type FunctionDecl = Extract<Decl, { kind: 'function' }>

/** Syntactic class of one IR expression node: a plain read, an operator / closure, or a literal-keyed input read. */
function exprClass(e: Expr): 'read' | 'operator' | 'input' {
  switch (e.kind) {
    case 'ident':
    case 'member':
    case 'call':
      return 'read'
    case 'binary':
    case 'unary':
    case 'func':
    case 'list':
    case 'map':
    case 'new':
    case 'opaque':
      return 'operator'
    case 'string':
    case 'number':
    case 'symbol':
    case 'template':
    case 'index':
    case 'bool':
    case 'null':
      return 'input'
    default:
      return assertNever(e)
  }
}
const NO_SHAPE: CapabilityGuardShape = {
  dominatesHandlerEntry: false,
  pureSinglePredicate: false,
  requestInputFree: false,
  extraStateBranchFree: false,
  alwaysDeniesWithoutContinuation: false,
}

/** The predicate under leading negations (`!p`, `not p`). */
const predicateOf = (e: Expr): Expr =>
  e.kind === 'unary' && (e.op === '!' || e.op === 'not') ? predicateOf(e.operand) : e
const pureSingle = (test: Expr): boolean =>
  exprsIn(predicateOf(test)).every(x => exprClass(x) !== 'operator')
const inputFree = (test: Expr): boolean => exprsIn(test).every(x => exprClass(x) !== 'input')
const isBranch = (s: Stmt): boolean => s.kind === 'if' || s.kind === 'loop' || s.kind === 'try'
/** Every proven premise: the fact gate. */
export const provesCapability = (s: CapabilityGuardShape): boolean =>
  s.dominatesHandlerEntry &&
  s.pureSinglePredicate &&
  s.requestInputFree &&
  s.extraStateBranchFree &&
  s.alwaysDeniesWithoutContinuation

/** True when `stmts` reference (call or pass on) any of `names`. */
const mentions = (stmts: readonly Stmt[], names: ReadonlySet<string>): boolean =>
  stmts.some(s => flatStmts([s]).some(x => stmtIdents(x).some(id => names.has(id))))
function stmtIdents(s: Stmt): string[] {
  switch (s.kind) {
    case 'expr':
      return identsIn(s.expr)
    case 'assign':
      return [...s.targets.flatMap(identsIn), ...identsIn(s.value)]
    case 'return':
    case 'throw':
      return s.value === null ? [] : identsIn(s.value)
    case 'if':
      return identsIn(s.test)
    case 'loop':
      return s.head === null ? [] : identsIn(s.head)
    case 'try':
    case 'decl':
    case 'opaque':
      return []
    default:
      return assertNever(s)
  }
}

const NO_ASSESSMENT: GuardDefinitionAssessment = { shape: NO_SHAPE, tokenParam: null }

/**
 * Every unlowered region of `stmts`: statements (blocks of every nested callable included), declarations and
 * expressions. Each may hide a branch, an exit or a continuation call no IR read sees.
 */
function opaqueRegionsIn(stmts: readonly Stmt[]): Opaque[] {
  const out: Opaque[] = []
  for (const l of nestedBodies([], stmts))
    for (const s of flatStmts(l.body)) if (s.kind === 'opaque') out.push(s)
  walkStmts(stmts, {
    expr: e => void (e.kind === 'opaque' && out.push(e)),
    decl: d => void (d.kind === 'opaque' && out.push(d)),
  })
  return out
}

/**
 * `opaque_blocked` when an unlowered region of the definition lies anywhere except strictly after the deny `if` in
 * its own statement list (`after`): a region before or around the test may invoke the continuation first, branch on
 * extra state or hold the real guard, so no premise read past it is proven.
 */
function loweredGuardBody(
  body: readonly Stmt[],
  after: readonly Stmt[],
): LoweredIrResult<readonly Stmt[]> {
  const trailing = new Set(opaqueRegionsIn(after))
  const blocking = opaqueRegionsIn(body).filter(o => !trailing.has(o))
  const [first, ...rest] = blocking.map(o => ({ grammarType: o.grammarType, span: o.span }))
  return first === undefined
    ? loweredComplete(body)
    : loweredOpaqueBlocked([first, ...rest], 'unlowered region before or around the deny test')
}

/**
 * Assess one guard definition (`params` + `body`, nested closures / local functions uncurried). The continuation is
 * any parameter of any layer the test's own statement list invokes after the test; the token parameter is the ONE
 * outer parameter (never the continuation) whose value (through assignments / loop headers) the test reads. An
 * unlowered region anywhere but after the deny test fails closed (no premise holds).
 */
export function guardDefinitionShape(
  params: readonly Param[],
  body: readonly Stmt[],
  terminal: TerminalCallPredicate,
  text: string | null,
): GuardDefinitionAssessment {
  return unwrapLoweredOrFailClosed(
    loweredGuardDefinitionShape(params, body, terminal, text),
    NO_ASSESSMENT,
  )
}

function loweredGuardDefinitionShape(
  params: readonly Param[],
  body: readonly Stmt[],
  terminal: TerminalCallPredicate,
  text: string | null,
): LoweredIrResult<GuardDefinitionAssessment> {
  const layers = nestedBodies(params, body)
  const branches = layers.flatMap(l => flatStmts(l.body)).filter(isBranch)
  const g = branches.find((s): s is IfStmt => s.kind === 'if')
  const home = g === undefined ? undefined : layers.find(l => l.body.includes(g))
  if (g === undefined || home === undefined) return loweredComplete(NO_ASSESSMENT)
  const at = home.body.indexOf(g)
  const lowered = loweredGuardBody(body, home.body.slice(at + 1))
  if (lowered.kind === 'opaque_blocked') return lowered
  const invokes = (ss: readonly Stmt[], names: ReadonlySet<string>): boolean =>
    callsDeep(ss).some(c => names.has(rootIdent(c.callee) ?? ''))
  const paramNames = layers.flatMap(l => l.params.map(p => p.name))
  const cont = new Set(paramNames.filter(n => invokes(home.body.slice(at + 1), new Set([n]))))
  const reads = new Set(identsIn(g.test))
  const tokenSlots = params.flatMap((p, i) => {
    if (cont.has(p.name)) return []
    const carried = taintedIdents(
      layers.map(l => l.body),
      [p.name],
      text,
    )
    return [...carried].some(id => reads.has(id)) ? [i] : []
  })
  return loweredComplete({
    shape: {
      dominatesHandlerEntry: cont.size > 0 && !mentions([...home.body.slice(0, at), g], cont),
      pureSinglePredicate: pureSingle(g.test),
      requestInputFree: inputFree(g.test),
      extraStateBranchFree: branches.length === 1,
      alwaysDeniesWithoutContinuation:
        g.otherwise.length === 0 &&
        alwaysDeniesDominating(g.then, terminal) &&
        !mentions(g.then, cont),
    },
    tokenParam: tokenSlots.length === 1 ? tokenSlots[0]! : null,
  })
}

/**
 * Token parameter of a guard definition set (every same-named in-repo function declaration must prove the shape on
 * the same parameter slot); `null` when any definition fails, the slots differ, or there is none (fail closed).
 */
export function capabilityTokenParam(
  defs: readonly { readonly decl: FunctionDecl; readonly text: string | null }[],
  terminal: TerminalCallPredicate,
): number | null {
  const slots = defs.map(({ decl, text }) => {
    if (decl.body === null) return null
    const a = guardDefinitionShape(decl.params, decl.body, terminal, text)
    return provesCapability(a.shape) ? a.tokenParam : null
  })
  const first = slots[0]
  return first === undefined || first === null || slots.some(s => s !== first) ? null : first
}

/** Every function declaration of a file named `name` (top level and type members, nested types included). */
export function functionDeclsNamed(sf: ParsedSyntaxFile, name: string): FunctionDecl[] {
  const out: FunctionDecl[] = []
  const visit = (d: Decl): void => {
    if (d.kind === 'type') for (const m of d.members) visit(m)
    if (d.kind === 'function' && d.name === name) out.push(d)
  }
  for (const d of sf.decls) visit(d)
  return out
}

/** Accessor name the handler's FIRST statement tests (`if (!x.accessor) ...`), else `null`. */
export function entryAccessorRead(handlerBody: readonly Stmt[]): string | null {
  const g = handlerBody[0]
  const read = g?.kind === 'if' ? predicateOf(g.test) : null
  return read?.kind === 'member' ? read.property : null
}

/**
 * Entry-guard assessment: the handler's FIRST statement is `if <negated accessor read> <deny>`, and the accessor's body
 * is exactly one `return` of ONE operator-free call whose only argument is a string literal (`this.perms.has('x')`):
 * that literal is the opaque token. A parameterless accessor reads no request input; a flag / constant / compound
 * accessor names no capability. `accessorBody` is `null` when unresolved or ambiguous (fail closed).
 */
export function entryGuardShape(
  handlerBody: readonly Stmt[],
  accessorBody: readonly Stmt[] | null,
  terminal: TerminalCallPredicate,
): { readonly shape: CapabilityGuardShape; readonly token: string | null } {
  const g = handlerBody[0]
  if (g?.kind !== 'if' || entryAccessorRead(handlerBody) === null)
    return { shape: NO_SHAPE, token: null }
  const ret = accessorBody?.length === 1 ? accessorBody[0] : undefined
  const call = ret?.kind === 'return' && ret.value?.kind === 'call' ? ret.value : null
  const lit = call?.args.length === 1 && !call.args[0]!.spread ? call.args[0]!.value : null
  const callPure = call !== null && pureSingle(call.callee) && call.callee.kind === 'member'
  return {
    shape: {
      dominatesHandlerEntry: true,
      pureSinglePredicate: pureSingle(g.test) && callPure,
      requestInputFree: inputFree(g.test),
      extraStateBranchFree:
        accessorBody !== null && !accessorBody.flatMap(s => flatStmts([s])).some(isBranch),
      alwaysDeniesWithoutContinuation:
        g.otherwise.length === 0 && alwaysDeniesDominating(g.then, terminal),
    },
    token: lit?.kind === 'string' && lit.value !== '' ? lit.value : null,
  }
}

/** Last segment of a dotted / qualified annotation name (`auth.has_perm` -> `has_perm`). */
const lastSegment = (name: string): string =>
  name.slice(Math.max(name.lastIndexOf('.'), name.lastIndexOf('\\')) + 1)

/** Caller-supplied guard resolution for decorator / annotation applications. */
export interface AnnotationGuardGrammar {
  /** Token slot of an in-repo guard definition named `name` (`capabilityTokenParam`), else `null`. */
  readonly tokenParamOf: (name: string) => number | null
  /**
   * For a framework annotation evaluated before handler entry whose ONE argument is the guard expression: the predicate
   * functions that expression may call as a capability check (role predicates excluded: they name roles, which the
   * caller's role vocabulary owns). `null` for any other annotation.
   */
  readonly declarativePredicates: (name: string) => ReadonlySet<string> | null
}

/**
 * The token of a declarative guard expression that is ONE call with ONE quoted literal and nothing else
 * (`hasAuthority('x')`): no operator, no method-argument / principal-field reference, no second predicate.
 */
function declarativeToken(expr: string, predicates: ReadonlySet<string>): string | null {
  // @syntactic-regex: SpEL grammar of one call with one quoted literal (no operator, reference or second atom)
  const m = /^\s*([A-Za-z_]\w*)\s*\(\s*'([^'\\]*)'\s*\)\s*$/.exec(expr)
  return m === null || !predicates.has(m[1]!) ? null : m[2]!
}

function annotationFact(
  a: Annotation,
  grammar: AnnotationGuardGrammar,
  file: string,
): SingleDenyExitCapabilityFact | null {
  const name = lastSegment(a.name)
  const strings = a.args.filter(x => x.value.kind === 'string')
  const only = a.args.length === 1 && !a.args[0]!.spread ? a.args[0]!.value : null
  const predicates = grammar.declarativePredicates(name)
  let token: string | null = null
  if (predicates !== null)
    token = only?.kind === 'string' ? declarativeToken(only.value, predicates) : null
  else {
    const slot = grammar.tokenParamOf(name)
    const arg = slot === null ? undefined : a.args[slot]
    if (arg !== undefined && !arg.spread && arg.value.kind === 'string' && strings.length === 1)
      token = arg.value.value
  }
  return token === null || token === ''
    ? null
    : { kind: 'single_deny_exit_capability', guard: name, token, file, line: a.span.startLine }
}

/** Capability facts of every decorated / annotated function declaration of one parsed file. */
export function annotationCapabilityApplications(
  sf: ParsedSyntaxFile,
  grammar: AnnotationGuardGrammar,
): HandlerCapabilityApplication[] {
  const out: HandlerCapabilityApplication[] = []
  const visit = (d: Decl, cls: string | null): void => {
    if (d.kind === 'type') for (const m of d.members) visit(m, d.name)
    if (d.kind !== 'function') return
    for (const a of d.annotations) {
      const fact = annotationFact(a, grammar, sf.rel)
      if (fact !== null) out.push({ handler: d.name, cls, fact })
    }
  }
  for (const d of sf.decls) visit(d, null)
  return out
}

/** Token of a route middleware argument list that is exactly one string literal (`("lists_manage")`), else `null`. */
export function soleLiteralArgToken(argText: string): string | null {
  // @syntactic-regex: Go argument-list syntax of exactly one interpreted string literal
  const m = /^\(\s*"([^"\\]+)"\s*\)$/.exec(argText.trim())
  return m === null ? null : m[1]!
}

function assertNever(value: never): never {
  throw new Error(`unhandled polyglot IR variant: ${JSON.stringify(value)}`)
}
