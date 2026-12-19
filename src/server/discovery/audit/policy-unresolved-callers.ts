/**
 * Unresolved-callee non-refutation for the polyglot policy-model extractor (`policy-model-extractor.ts`).
 *
 * A TS / JS handler that unconditionally calls (statement level) a distinctive helper reached through an import the
 * RouteIR `ImportGraph` cannot resolve to any walked file (an out-of-walk monorepo service package, a broken import, an
 * unbuilt workspace entry) may inherit a role guard the scan never saw. Such a handler is never a cleanly unguarded
 * operation: it stays `op_unbound` (premise gap) and is never refuted as `premise_not_applicable`. Three call shapes:
 *   - bare `helperName(..)` with `helperName` imported by name / default;
 *   - namespace member `ns.helperName(..)` with `ns` a namespace / default import;
 *   - NestJS injected `this.<field>.<method>(..)` whose field type is an imported class.
 * Structural only (import grammar + statement position), no vocabulary.
 */
import ts from 'typescript-v6'
import { assertNever } from '../../../shared/run-status.ts'
import type { ImportGraph } from '../route-ir/import-graph.ts'

// @syntactic-regex: match TS/JS source-file extensions
const TS_LIKE_RE = /\.[cm]?[jt]sx?$/

/** One statement-level call whose callee binds through local identifier `local` (an import candidate). */
export interface ImportedCallSite {
  readonly local: string
  readonly callee: string
}
/**
 * Statement-level call sites of one handler unit, read from its file's compiler AST. `unparsed`: a parse diagnostic lands
 * inside the unit or no function body lies in its span, so its statements are unknown (fail closed: never cleanly
 * unguarded).
 */
export type UnitCallSites =
  | { readonly kind: 'parsed'; readonly sites: readonly ImportedCallSite[] }
  | { readonly kind: 'unparsed' }
export interface UnresolvedCallerTools {
  /** Full source text of a walked file (the unit body is located in the file's own AST, never re-assembled from lines). */
  readonly source: (rel: string) => string
  /** Injected field type in a file (`private readonly svc: Service` -> `Service`). */
  readonly fieldTypeOf: (rel: string, field: string) => string | undefined
  /** Distinctive helper name (bare verbs never count). */
  readonly distinctive: (name: string) => boolean
}

/** The first call evaluated by a statement expression, before any property/call chain on its result. */
function statementCall(expr: ts.Expression | undefined): ts.CallExpression | undefined {
  let call: ts.CallExpression | undefined
  while (expr) {
    if (ts.isCallExpression(expr)) {
      call = expr.questionDotToken ? undefined : expr
      expr = expr.expression
    } else if (ts.isPropertyAccessExpression(expr)) {
      if (expr.questionDotToken) call = undefined
      expr = expr.expression
    } else if (ts.isAwaitExpression(expr) || ts.isParenthesizedExpression(expr)) {
      expr = expr.expression
    } else break
  }
  return call
}

function importedSite(
  call: ts.CallExpression,
  file: string,
  tools: Pick<UnresolvedCallerTools, 'fieldTypeOf' | 'distinctive'>,
): ImportedCallSite | undefined {
  let access: ts.Expression = call.expression
  while (ts.isParenthesizedExpression(access)) access = access.expression
  if (ts.isIdentifier(access) && tools.distinctive(access.text))
    return { local: access.text, callee: access.text }
  if (!ts.isPropertyAccessExpression(access) || !tools.distinctive(access.name.text))
    return undefined
  const receiver = access.expression
  const local = ts.isIdentifier(receiver)
    ? receiver.text
    : ts.isPropertyAccessExpression(receiver) &&
        receiver.expression.kind === ts.SyntaxKind.ThisKeyword
      ? tools.fieldTypeOf(file, receiver.name.text)
      : undefined
  return local ? { local, callee: access.name.text } : undefined
}

/** Body of a function-like declaration / expression (`undefined` for signatures and non-functions). */
function functionBody(n: ts.Node): ts.ConciseBody | undefined {
  return ts.isFunctionDeclaration(n) ||
    ts.isMethodDeclaration(n) ||
    ts.isFunctionExpression(n) ||
    ts.isArrowFunction(n) ||
    ts.isConstructorDeclaration(n) ||
    ts.isGetAccessorDeclaration(n) ||
    ts.isSetAccessorDeclaration(n)
    ? n.body
    : undefined
}

interface ParsedFile {
  readonly sf: ts.SourceFile
  readonly diagnostics: readonly ts.Diagnostic[]
}
function parseFile(rel: string, text: string): ParsedFile {
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, false)
  const diagnostics = (sf as ts.SourceFile & { parseDiagnostics?: readonly ts.Diagnostic[] })
    .parseDiagnostics
  if (!Array.isArray(diagnostics))
    throw new Error(
      'policy-unresolved-callers: typescript SourceFile.parseDiagnostics is unavailable',
    )
  return { sf, diagnostics }
}

/**
 * Where a unit's statements live. `bodies`: every outermost function body that opens on or after the unit's head line
 * and closes inside its span (a tRPC `.mutation(async () => {..})` callback, a method, an arrow initializer, a wrapper
 * callback followed by trailing arguments such as `withAuth(async () => {..}, { .. })`). Without a parse error or a
 * located body the unit's statements are unknown, so it can never read as a parsed unit with no calls.
 */
type UnitBodies =
  | { readonly kind: 'bodies'; readonly bodies: readonly [ts.ConciseBody, ...ts.ConciseBody[]] }
  | { readonly kind: 'parse_error' }
  | { readonly kind: 'no_function_body' }

function unitBodies(
  p: ParsedFile,
  span: { readonly start: number; readonly end: number },
): UnitBodies {
  const { sf } = p
  const lineOf = (pos: number): number => sf.getLineAndCharacterOfPosition(pos).line + 1
  const lineCount = sf.getLineStarts().length
  const from = sf.getPositionOfLineAndCharacter(Math.min(span.start, lineCount) - 1, 0)
  const to = span.end < lineCount ? sf.getPositionOfLineAndCharacter(span.end, 0) : sf.text.length
  if (p.diagnostics.some(d => d.start !== undefined && d.start >= from && d.start < to))
    return { kind: 'parse_error' }
  const bodies: ts.ConciseBody[] = []
  const visit = (n: ts.Node): void => {
    if (n.end <= from || n.pos >= to) return
    const b = functionBody(n)
    if (b && lineOf(b.getStart(sf)) >= span.start && b.end <= to) bodies.push(b)
    else ts.forEachChild(n, visit)
  }
  visit(sf)
  const [first, ...rest] = bodies
  return first ? { kind: 'bodies', bodies: [first, ...rest] } : { kind: 'no_function_body' }
}

/** Direct statement-level expressions of one body; an expression body is its single return statement. */
function statementExpressions(body: ts.ConciseBody): ReadonlyArray<ts.Expression | undefined> {
  if (!ts.isBlock(body)) return [body]
  return body.statements.flatMap(st =>
    ts.isVariableStatement(st)
      ? st.declarationList.declarations.map(d => d.initializer)
      : ts.isExpressionStatement(st) || ts.isReturnStatement(st)
        ? [st.expression]
        : [],
  )
}

/**
 * Statement-level call sites of the 1-based `[start, end]` unit, read from the direct statements of every located body.
 * A parse error or an unlocated body is `unparsed` (fail closed: never cleanly unguarded).
 */
function unitCallSites(
  p: ParsedFile,
  span: { readonly start: number; readonly end: number },
  file: string,
  tools: Pick<UnresolvedCallerTools, 'fieldTypeOf' | 'distinctive'>,
): UnitCallSites {
  const located = unitBodies(p, span)
  switch (located.kind) {
    case 'parse_error':
    case 'no_function_body':
      return { kind: 'unparsed' }
    case 'bodies': {
      const sites: ImportedCallSite[] = []
      for (const expr of located.bodies.flatMap(statementExpressions)) {
        const call = statementCall(expr)
        const site = call && importedSite(call, file, tools)
        if (site) sites.push(site)
      }
      return { kind: 'parsed', sites }
    }
    default:
      return assertNever(located, 'policy-unresolved-callers: UnitBodies')
  }
}

/**
 * Handler-like TS / JS units with at least one statement-level call through a local identifier, or whose body failed to
 * parse (`unparsed`). Each file is parsed once.
 */
export function unresolvedCallCandidates<
  U extends {
    readonly file: string
    readonly handlerLike: boolean
    readonly start?: number
    readonly end?: number
  },
>(units: readonly U[], tools: UnresolvedCallerTools): Map<U, UnitCallSites> {
  const out = new Map<U, UnitCallSites>()
  const parsed = new Map<string, ParsedFile>()
  for (const u of units) {
    if (!u.handlerLike || !TS_LIKE_RE.test(u.file) || !u.start || !u.end) continue
    let p = parsed.get(u.file)
    if (!p) parsed.set(u.file, (p = parseFile(u.file, tools.source(u.file))))
    const r = unitCallSites(p, { start: u.start, end: u.end }, u.file, tools)
    if (r.kind === 'unparsed' || r.sites.length) out.set(u, r)
  }
  return out
}

/**
 * Candidates with a call imported from a module the graph resolves to no walked file (the callee's guard is unknown), or
 * whose body failed to parse (its calls are unknown).
 */
export function unresolvedCallersOf<U extends { readonly file: string }>(
  candidates: ReadonlyMap<U, UnitCallSites>,
  graph: ImportGraph,
): Set<U> {
  const out = new Set<U>()
  for (const [u, r] of candidates) {
    const unresolved =
      r.kind === 'unparsed' ||
      r.sites.some(s => {
        const imp = graph.importOf(u.file, s.local)
        return imp !== null && graph.resolveModule(u.file, imp.spec) === null
      })
    if (unresolved) out.add(u)
  }
  return out
}

/**
 * Route hint of a cleanly unguarded handler (`none` / `authn_only` tier), else `undefined`. An opaque deny, an ambiguous
 * binding, an unresolved imported callee, or an unproven named guard (`namesUnprovenGuard`, evaluated last and only when
 * needed) keeps it unbound (fail closed). A routed Rails filter / policy check that proves no role already lifts the tier to
 * `weak_perm` (`applyRailsRouteTable` adds an empty-role `policy_authorize` guard). Dependency-free so
 * `policy-callee-guards.ts` can import this module cycle-free.
 */
export function cleanlyUnguardedOperation<
  U extends {
    readonly routeHint?: string | undefined
    readonly ambiguous?: boolean | undefined
    readonly denySignal: boolean
  },
>(
  u: U,
  tier: string,
  callee: { readonly unresolvedCallers: ReadonlySet<U> },
  namesUnprovenGuard: () => boolean,
): string | undefined {
  if (tier !== 'none' && tier !== 'authn_only') return undefined
  if (u.ambiguous || u.denySignal || !u.routeHint) return undefined
  return callee.unresolvedCallers.has(u) || namesUnprovenGuard() ? undefined : u.routeHint
}
