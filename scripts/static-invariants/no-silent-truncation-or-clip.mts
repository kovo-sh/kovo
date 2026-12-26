/**
 * L1-06: a host limit is never silent and never the target's answer. Structural shapes flagged in the verdict-evidence
 * layers ({@link ROOTS}):
 *  - `clipped-loop`: a loop that `break`s once a collection reaches a ceiling, in a function that then returns that bare
 *    collection: the caller cannot tell a prefix from the whole. Return a tagged clipped / complete result instead;
 *  - `clipped-header`: `.slice(0, <ceiling>)` / `.substring(0, <ceiling>)` of a header read outside
 *    {@link HEADER_VALUE_OWNER} (a parse cut at a delimiter index is no ceiling and passes);
 *  - `silent-json-walk` (kernel roots only): a self-recursive walk whose depth / count ceiling ends in a bare `return`, or
 *    returns the partial accumulator, with nothing recording the stop. Walk through `walkJsonBounded`
 *    (`src/server/kernel/support/bounded-json-walk.ts`), which reports `budget_exhausted`;
 *  - `ceiling-as-target-error`: a `json_oversized` reading, or a `<text>.length > <ceiling>` test, answered with
 *    `outcome: 'error'` (use `host_ceiling`); the length test may not answer a bare `truncated: true` (no `kind` tag)
 *    either, which reads like a stream the target cut.
 *
 * Three shapes hold everywhere. `silent-json-walk` does not yet: {@link WALK_DEBT} names the kernel walks that predate the
 * rule, so a new one fails and a migrated one must leave the list.
 *
 * A ceiling is a numeric literal or an UPPER_CASE constant (bare or as a member), never a local index.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const KERNEL_ROOTS = ['src/server/kernel', 'src/server/proof-kernel'] as const
const ROOTS = [
  ...KERNEL_ROOTS,
  'src/server/protocol',
  'src/server/core/http',
  'src/server/core/json',
  'src/server/boundary/identity',
] as const
/** The module that owns `WireHeaderValue`. */
const HEADER_VALUE_OWNER = 'src/server/kernel/evidence-view/wire-leaf-primitives.ts'
/**
 * Shrink-only (`<file>#<function>`, a nested one as `<outer>/<inner>`): each stops silently at its ceiling today. Moving one onto `walkJsonBounded` changes an
 * oracle's behavior on deep bodies, so each needs its own reviewed kernel diff. Never add an entry.
 */
const WALK_DEBT: ReadonlySet<string> = new Set([
  'src/server/kernel/invariants/credential-provenance.ts#affirmativeLeafPaths',
  'src/server/kernel/oracles/effect-typing.ts#collectEcho',
  'src/server/kernel/oracles/field-scope-rls.ts#findObjectNodes/walk',
  'src/server/kernel/oracles/protocol-state-helpers.ts#leafPathsEqual/walk',
  'src/server/kernel/receipts/proof-receipt-2.ts#extractNumericFields',
  'src/server/kernel/support/hydrate-2.ts#collectLeaves',
  'src/server/kernel/support/hydrate-4.ts#serverEchoedEntityId/walk',
  'src/server/kernel/support/hydrate-5.ts#collectMintedEntityIds/walk',
  'src/server/proof-kernel/boolean-differential.ts#bodySignature/walk',
  'src/server/proof-kernel/control-route-template.ts#collectExactLeaves',
  'src/server/proof-kernel/control-route-template.ts#collectLeafPaths',
])
const CUTS: ReadonlySet<string> = new Set(['slice', 'substring'])
const HEADER_RECORDS: ReadonlySet<string> = new Set([
  'headers',
  'requestHeaders',
  'responseHeaders',
])

type Shape = 'clipped-loop' | 'clipped-header' | 'silent-json-walk' | 'ceiling-as-target-error'
interface Hit {
  readonly node: ts.Node
  readonly shape: Shape
  /** The qualified name of a flagged walk. */
  readonly walk?: string
}
type FnNode = ts.FunctionLikeDeclaration & { readonly body: ts.Node }

const K = ts.SyntaxKind
const isFn = (n: ts.Node): n is FnNode =>
  ts.isFunctionLike(n) && (n as { body?: ts.Node }).body !== undefined
const some = (n: ts.Node, test: (x: ts.Node) => boolean): boolean =>
  test(n) || ts.forEachChild(n, c => some(c, test) || undefined) === true
/** Visits `root`'s own nodes, never those of a nested function. */
function own(root: ts.Node, visit: (n: ts.Node) => void): void {
  ts.forEachChild(root, c => {
    if (isFn(c)) return
    visit(c)
    own(c, visit)
  })
}

function isCeiling(expr: ts.Expression): boolean {
  const e = unwrapExpression(expr)
  if (ts.isNumericLiteral(e)) return Number(e.text) > 0 // `depth > 0` asks for the root, not a limit
  const name = ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : ''
  return name.length > 1 && name === name.toUpperCase() && name !== name.toLowerCase()
}
/** The left side of `<left> > <ceiling>` / `<left> >= <ceiling>`. */
function overCeiling(n: ts.Node): ts.Expression | null {
  return ts.isBinaryExpression(n) &&
    (n.operatorToken.kind === K.GreaterThanToken ||
      n.operatorToken.kind === K.GreaterThanEqualsToken) &&
    isCeiling(n.right)
    ? unwrapExpression(n.left)
    : null
}
/** The statements of an `if` branch, one block deep. */
const branch = (s: ts.Statement): readonly ts.Statement[] => (ts.isBlock(s) ? s.statements : [s])
const isLoop = (n: ts.Node): n is ts.IterationStatement =>
  ts.isIterationStatement(n, /* lookInLabeledStatements */ false)

function clippedLoops(fn: FnNode, out: Hit[]): void {
  const returned = new Set<string>()
  own(fn, n => {
    if (!ts.isReturnStatement(n) || !n.expression) return
    const e = unwrapExpression(n.expression)
    const spread =
      ts.isArrayLiteralExpression(e) &&
      e.elements.length === 1 &&
      ts.isSpreadElement(e.elements[0]!)
        ? unwrapExpression(e.elements[0].expression)
        : e
    if (ts.isIdentifier(spread)) returned.add(spread.text)
  })
  if (returned.size === 0) return
  own(fn, loop => {
    if (!isLoop(loop)) return
    own(loop, n => {
      if (!ts.isIfStatement(n) || !branch(n.thenStatement).some(ts.isBreakStatement)) return
      const clipped = some(n.expression, x => {
        const left = overCeiling(x)
        return (
          left !== null &&
          ts.isPropertyAccessExpression(left) &&
          (left.name.text === 'size' || left.name.text === 'length') &&
          ts.isIdentifier(left.expression) &&
          returned.has(left.expression.text)
        )
      })
      if (clipped) out.push({ node: n, shape: 'clipped-loop' })
    })
  })
}

/** `headerCI(…)`, `<…headers>.get(…)`, or `<…headers>[…]`. */
function readsHeader(expr: ts.Expression): boolean {
  const e = unwrapExpression(expr)
  const isRecord = (x: ts.Expression): boolean => {
    const r = unwrapExpression(x)
    const name = ts.isIdentifier(r) ? r.text : ts.isPropertyAccessExpression(r) ? r.name.text : ''
    return HEADER_RECORDS.has(name)
  }
  if (ts.isElementAccessExpression(e)) return isRecord(e.expression)
  if (
    ts.isBinaryExpression(e) &&
    (e.operatorToken.kind === K.QuestionQuestionToken || e.operatorToken.kind === K.BarBarToken)
  )
    return readsHeader(e.left)
  if (!ts.isCallExpression(e)) return false
  if (ts.isIdentifier(e.expression)) return e.expression.text === 'headerCI'
  if (!ts.isPropertyAccessExpression(e.expression)) return false
  const { expression: on, name } = e.expression
  return name.text === 'get' ? isRecord(on) : readsHeader(on) // `headerCI(…).trim()` still is the value
}

function clippedHeaders(sf: ts.SourceFile, out: Hit[]): void {
  const visit = (n: ts.Node, bound: ReadonlySet<string>): void => {
    let scope = bound
    if (isFn(n) || ts.isSourceFile(n)) {
      const names = new Set(bound)
      own(n, d => {
        if (ts.isVariableDeclaration(d) && ts.isIdentifier(d.name) && d.initializer)
          if (readsHeader(d.initializer)) names.add(d.name.text)
          else names.delete(d.name.text)
      })
      scope = names
    }
    if (
      ts.isCallExpression(n) &&
      ts.isPropertyAccessExpression(n.expression) &&
      CUTS.has(n.expression.name.text) &&
      n.arguments.length === 2 &&
      ts.isNumericLiteral(n.arguments[0]!) &&
      n.arguments[0].text === '0' &&
      isCeiling(n.arguments[1]!)
    ) {
      const on = unwrapExpression(n.expression.expression)
      if (readsHeader(on) || (ts.isIdentifier(on) && scope.has(on.text)))
        out.push({ node: n, shape: 'clipped-header' })
    }
    ts.forEachChild(n, c => visit(c, scope))
  }
  visit(sf, new Set())
}

function fnName(fn: FnNode): string | null {
  if (fn.name && ts.isIdentifier(fn.name)) return fn.name.text
  const p = fn.parent
  return ts.isVariableDeclaration(p) && ts.isIdentifier(p.name) ? p.name.text : null
}

/** `fn`'s name behind its nearest named enclosing function's (`leafPathsEqual/walk`). */
function qualifiedName(fn: FnNode, name: string): string {
  for (let p: ts.Node = fn.parent; p !== undefined && !ts.isSourceFile(p); p = p.parent) {
    const outer = isFn(p) ? fnName(p) : null
    if (outer !== null) return `${outer}/${name}`
  }
  return name
}

function silentWalks(fn: FnNode, out: Hit[]): void {
  const name = fnName(fn)
  if (name === null) return
  const recurses = some(
    fn.body,
    n => ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === name,
  )
  if (!recurses) return
  const params = new Set(fn.parameters.flatMap(p => (ts.isIdentifier(p.name) ? [p.name.text] : [])))
  // Returning the walked node itself is a transform, not a partial collection.
  const input = fn.parameters[0]?.name
  own(fn, n => {
    if (!ts.isIfStatement(n)) return
    const bounded = some(n.expression, x => {
      const left = overCeiling(x)
      if (left === null) return false
      if (ts.isIdentifier(left)) return left.text === 'depth'
      return ts.isPropertyAccessExpression(left) && left.name.text === 'size'
    })
    const [only, ...rest] = branch(n.thenStatement)
    if (!bounded || !only || rest.length > 0 || !ts.isReturnStatement(only)) return
    const value = only.expression && unwrapExpression(only.expression)
    const partial =
      value !== undefined &&
      ts.isIdentifier(value) &&
      params.has(value.text) &&
      !(input && ts.isIdentifier(input) && input.text === value.text)
    if (value === undefined || partial)
      out.push({ node: n, shape: 'silent-json-walk', walk: qualifiedName(fn, name) })
  })
}

const isOversized = (n: ts.Node): boolean => ts.isStringLiteral(n) && n.text === 'json_oversized'
const statesError = (n: ts.Node): boolean =>
  some(
    n,
    x =>
      ts.isPropertyAssignment(x) &&
      x.name.getText() === 'outcome' &&
      some(x.initializer, v => ts.isStringLiteral(v) && v.text === 'error'),
  )
/** `<text>.length > <ceiling>` anywhere in a test. */
const overLength = (test: ts.Node): boolean =>
  some(test, x => {
    const left = overCeiling(x)
    return left !== null && ts.isPropertyAccessExpression(left) && left.name.text === 'length'
  })
/** An object literal with `truncated: true` and no `kind` tag naming the cut. */
const statesTruncated = (n: ts.Node): boolean =>
  some(n, x => {
    if (!ts.isObjectLiteralExpression(x)) return false
    const props = x.properties.filter(ts.isPropertyAssignment)
    return (
      !props.some(p => p.name.getText() === 'kind') &&
      props.some(p => p.name.getText() === 'truncated' && p.initializer.kind === K.TrueKeyword)
    )
  })
function ceilingErrors(sf: ts.SourceFile, out: Hit[]): void {
  const visit = (n: ts.Node): void => {
    const test = ts.isIfStatement(n)
      ? n.expression
      : ts.isConditionalExpression(n)
        ? n.condition
        : null
    if (test !== null && some(test, isOversized)) {
      const [yes, no] = ts.isIfStatement(n)
        ? [n.thenStatement, n.elseStatement]
        : [(n as ts.ConditionalExpression).whenTrue, (n as ts.ConditionalExpression).whenFalse]
      const negated = some(
        test,
        x =>
          ts.isBinaryExpression(x) &&
          (x.operatorToken.kind === K.ExclamationEqualsEqualsToken ||
            x.operatorToken.kind === K.ExclamationEqualsToken) &&
          (isOversized(x.left) || isOversized(x.right)),
      )
      const arm = negated ? no : yes
      if (arm && statesError(arm)) out.push({ node: n, shape: 'ceiling-as-target-error' })
    }
    if (test !== null && overLength(test)) {
      const arm = ts.isIfStatement(n) ? n.thenStatement : (n as ts.ConditionalExpression).whenTrue
      if (statesError(arm) || statesTruncated(arm))
        out.push({ node: n, shape: 'ceiling-as-target-error' })
    }
    if (ts.isCaseBlock(n)) {
      const at = n.clauses.findIndex(c => ts.isCaseClause(c) && isOversized(c.expression))
      // An empty clause falls through to the next one with statements.
      const arm = at < 0 ? undefined : n.clauses.slice(at).find(c => c.statements.length > 0)
      if (arm && arm.statements.some(statesError))
        out.push({ node: arm, shape: 'ceiling-as-target-error' })
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
}

const FIX: Readonly<Record<Shape, string>> = {
  'clipped-loop':
    'returns a raw collection cut at a ceiling; return a tagged clipped / complete result',
  'clipped-header': `cuts a header value at a ceiling outside ${HEADER_VALUE_OWNER}; read it whole or fail closed`,
  'silent-json-walk': 'stops at a ceiling and records nothing; walk through `walkJsonBounded`',
  'ceiling-as-target-error':
    "reports the host's size ceiling as a target `error` or a cut stream; name it `host_ceiling`",
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  const owed = new Set<string>()
  for (const root of ROOTS) {
    if (!ctx.exists(root)) continue
    const kernel = (KERNEL_ROOTS as readonly string[]).includes(root)
    for (const rel of ctx.files(root)) {
      if (!rel.endsWith('.ts')) continue
      const sf = ctx.sourceFile(rel)
      const hits: Hit[] = []
      const visit = (n: ts.Node): void => {
        if (isFn(n)) {
          clippedLoops(n, hits)
          if (kernel) silentWalks(n, hits)
        }
        ts.forEachChild(n, visit)
      }
      visit(sf)
      if (rel !== HEADER_VALUE_OWNER) clippedHeaders(sf, hits)
      ceilingErrors(sf, hits)
      for (const h of hits) {
        const debt = h.walk === undefined ? null : `${rel}#${h.walk}`
        if (debt !== null && WALK_DEBT.has(debt)) {
          owed.add(debt)
          continue
        }
        const line = sf.getLineAndCharacterOfPosition(h.node.getStart(sf)).line + 1
        out.push(`${rel}:${line} ${h.shape}: ${FIX[h.shape]}`)
      }
    }
  }
  for (const debt of WALK_DEBT)
    if (ctx.exists(debt.split('#')[0]!) && !owed.has(debt))
      out.push(`stale WALK_DEBT entry '${debt}': the walk no longer stops silently, remove it`)
  return out
}

const CLEAN_WALK = [
  "import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'",
  'export function leaves(root) {',
  '  const out = new Set()',
  '  const walk = walkJsonBounded(root, leafVisitor(v => void out.add(String(v))))',
  "  return walk.kind === 'complete' ? { kind: 'whole', leaves: out } : { kind: 'exhausted' }",
  '}',
  'export function shape(node, depth = 0) {',
  '  if (depth > MAX_DEPTH) return null',
  '  return Array.isArray(node) ? node.map(x => shape(x, depth + 1)) : typeof node',
  '}',
  '',
].join('\n')
const SILENT_WALK = [
  'export function leaves(root) {',
  '  const out = new Set()',
  '  const walk = (node, depth) => {',
  "    if (depth > MAX_DEPTH || node === null || typeof node !== 'object') return",
  '    for (const v of Object.values(node)) { out.add(v); walk(v, depth + 1) }',
  '  }',
  '  walk(root, 0)',
  '  return out',
  '}',
  'export function paths(node, out = [], depth = 0) {',
  '  if (depth >= 8) return out',
  '  for (const v of Object.values(node)) paths(v, out, depth + 1)',
  '  return out',
  '}',
  '',
].join('\n')
const CLEAN_LOOP = [
  'export function pairs(text) {',
  '  const out = []',
  "  for (const part of text.split('&')) {",
  "    if (out.length >= MAX_PAIRS) return { kind: 'clipped', pairs: out }",
  "    if (part === '') break",
  '    out.push(part)',
  '  }',
  "  return { kind: 'whole', pairs: out }",
  '}',
  '',
].join('\n')
const CLIPPED_LOOP = [
  'export function pairs(text) {',
  '  const out = []',
  "  for (const part of text.split('&')) {",
  '    if (out.length >= MAX_PAIRS) break',
  '    out.push(part)',
  '  }',
  '  return out',
  '}',
  '',
].join('\n')
const CLEAN_HEADER = [
  'export function mediaType(headers) {',
  "  const raw = headerCI(headers, 'content-type') ?? ''",
  "  const semi = raw.indexOf(';')",
  '  return semi < 0 ? raw : raw.slice(0, semi)',
  '}',
  '',
].join('\n')
const CLIPPED_HEADER = [
  "export const location = res => res.headers['location']?.slice(0, 200)",
  'export function mediaType(headers) {',
  "  const raw = headerCI(headers, 'content-type') ?? ''",
  '  return raw.substring(0, MAX_HEADER_CHARS)',
  '}',
  '',
].join('\n')
const CLEAN_CEILING = [
  'export const decode = body =>',
  "  body.kind === 'json_oversized' ? { outcome: 'host_ceiling', ceiling: body.kind } : { outcome: 'error' }",
  '',
].join('\n')
const CLEAN_LENGTH = [
  'export function rows(body) {',
  "  if (body.length > MAX_CHARS) return { kind: 'host_ceiling' }",
  "  return body.endsWith(',') ? { rows: [], truncated: true } : { rows: [body], truncated: false }",
  '}',
  '',
].join('\n')
const LENGTH_AS_ERROR = [
  'export function rows(body) {',
  '  if (body.length > MAX_CHARS) return { rows: [], truncated: true }',
  "  return body.length > 65536 ? { outcome: 'error' } : { rows: [body], truncated: false }",
  '}',
  '',
].join('\n')
const CEILING_AS_ERROR = [
  'export function decode(body) {',
  "  if (body.kind === 'json_oversized') return { outcome: 'error', hasSubstantiveData: false }",
  '  switch (body.kind) {',
  "    case 'json_oversized':",
  "    case 'text':",
  "      return { outcome: 'error' }",
  '  }',
  '}',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-silent-truncation-or-clip',
  description: 'a host ceiling is never silent and never reads as an answer of the target',
  check,
  fixtures: {
    clean: {
      'src/server/kernel/support/walk.ts': CLEAN_WALK,
      'src/server/core/json/loop.ts': CLEAN_LOOP,
      'src/server/core/http/header.ts': CLEAN_HEADER,
      'src/server/protocol/ceiling.ts': CLEAN_CEILING,
      'src/server/core/http/rows.ts': CLEAN_LENGTH,
    },
    violating: {
      'src/server/kernel/support/walk.ts': SILENT_WALK,
      'src/server/core/json/loop.ts': CLIPPED_LOOP,
      'src/server/core/http/header.ts': CLIPPED_HEADER,
      'src/server/protocol/ceiling.ts': CEILING_AS_ERROR,
      'src/server/core/http/rows.ts': LENGTH_AS_ERROR,
    },
  },
}
