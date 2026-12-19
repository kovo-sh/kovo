/**
 * check-no-private-ts-unwrap — every `scripts/**` AST gate peels expression wrappers through the one shared
 * primitive, `scripts/lib/ts-unwrap-expression.mts` (QA bug hunt f3b5be6b6).
 *
 * Twelve of twenty gates once wrote a private unwrap loop that skipped `x!` or `<T>x`, so a banned callee or
 * initializer hidden behind the skipped wrapper passed the gate. This parser-only check (`ts.createSourceFile`, no
 * typecheck) fails closed on any new private wrapper handling outside that module. A "wrapper test" is a call to a
 * TypeScript wrapper predicate (`isParenthesizedExpression`, `isAsExpression`, `isSatisfiesExpression`,
 * `isNonNullExpression`, `isTypeAssertionExpression`, `isTypeAssertion`; any receiver) or a `.kind` comparison /
 * `case` against the matching `SyntaxKind` member. Findings:
 *   1. `private-unwrap-step`: a non-negated wrapper test on `x` guarding (if / while / for / do / `?:` / `&&`) code
 *      that reads `x.expression` or `x.parent` — a hand-rolled inward peel or outward wrapper walk;
 *   2. `private-wrapper-table`: an array literal listing two or more wrapper predicates;
 *   3. `private-wrapper-set`: one `||` chain testing two or more wrapper kinds, one of them type-less (`(x)` or
 *      `x!`) — only a "transparent wrapper" set mixes those with casts.
 * Reading a cast's `.type` (brand / proof-token / `as string` classification) is not unwrapping and stays legal.
 *
 *   node scripts/check-no-private-ts-unwrap.mts [--root <dir>] [--json]
 */
import { readdirSync, readFileSync } from 'node:fs'
import { extname, join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import type { StaticCheckContext } from './lib/static-program-cache.mts'
import { isTransparentExpressionWrapper, unwrapExpression } from './lib/ts-unwrap-expression.mts'

const TAG = 'check-no-private-ts-unwrap'
const SCAN_DIR = 'scripts'
const SHARED_HELPER = 'scripts/lib/ts-unwrap-expression.mts'
const SOURCE_EXTS: ReadonlySet<string> = new Set(['.ts', '.mts', '.cts', '.js', '.mjs', '.cjs'])
/** Wrapper predicate -> the wrapper kind it tests. */
const PREDICATE_KIND: ReadonlyMap<string, ts.SyntaxKind> = new Map([
  ['isParenthesizedExpression', ts.SyntaxKind.ParenthesizedExpression],
  ['isAsExpression', ts.SyntaxKind.AsExpression],
  ['isSatisfiesExpression', ts.SyntaxKind.SatisfiesExpression],
  ['isNonNullExpression', ts.SyntaxKind.NonNullExpression],
  ['isTypeAssertionExpression', ts.SyntaxKind.TypeAssertionExpression],
  ['isTypeAssertion', ts.SyntaxKind.TypeAssertionExpression],
])
const KIND_BY_NAME: ReadonlyMap<string, ts.SyntaxKind> = new Map([
  ['ParenthesizedExpression', ts.SyntaxKind.ParenthesizedExpression],
  ['AsExpression', ts.SyntaxKind.AsExpression],
  ['SatisfiesExpression', ts.SyntaxKind.SatisfiesExpression],
  ['NonNullExpression', ts.SyntaxKind.NonNullExpression],
  ['TypeAssertionExpression', ts.SyntaxKind.TypeAssertionExpression],
])
const TYPELESS_KINDS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.ParenthesizedExpression,
  ts.SyntaxKind.NonNullExpression,
])
/** Cheap pre-filter: a file naming no wrapper predicate or kind is never parsed. */
const NAMES = [...PREDICATE_KIND.keys(), ...KIND_BY_NAME.keys()]

export type PrivateUnwrapRule =
  | 'private-unwrap-step'
  | 'private-wrapper-table'
  | 'private-wrapper-set'
export type PrivateUnwrapViolation = {
  readonly file: string
  readonly line: number
  readonly rule: PrivateUnwrapRule
}

/** A wrapper test: the wrapper kind and the tested operand. */
type WrapperTest = { readonly kind: ts.SyntaxKind; readonly operand: ts.Expression }

const predicateKind = (e: ts.Expression): ts.SyntaxKind | undefined => {
  const ref = unwrapExpression(e)
  if (ts.isIdentifier(ref)) return PREDICATE_KIND.get(ref.text)
  return ts.isPropertyAccessExpression(ref) ? PREDICATE_KIND.get(ref.name.text) : undefined
}

/** `SyntaxKind.W` / `ts.SyntaxKind.W` for a wrapper kind W. */
const syntaxKindRef = (e: ts.Expression): ts.SyntaxKind | undefined => {
  const ref = unwrapExpression(e)
  if (!ts.isPropertyAccessExpression(ref)) return undefined
  const owner = unwrapExpression(ref.expression)
  const ownerName = ts.isIdentifier(owner)
    ? owner.text
    : ts.isPropertyAccessExpression(owner)
      ? owner.name.text
      : ''
  return ownerName === 'SyntaxKind' ? KIND_BY_NAME.get(ref.name.text) : undefined
}

/** `x.kind` -> `x`. */
const kindReceiver = (e: ts.Expression): ts.Expression | undefined => {
  const ref = unwrapExpression(e)
  return ts.isPropertyAccessExpression(ref) && ref.name.text === 'kind' ? ref.expression : undefined
}

function wrapperTest(node: ts.Node): WrapperTest | undefined {
  if (ts.isCallExpression(node)) {
    const kind = predicateKind(node.expression)
    const operand = node.arguments[0]
    return kind !== undefined && operand ? { kind, operand } : undefined
  }
  if (!ts.isBinaryExpression(node)) return undefined
  const op = node.operatorToken.kind
  if (op !== ts.SyntaxKind.EqualsEqualsEqualsToken && op !== ts.SyntaxKind.EqualsEqualsToken)
    return undefined
  for (const [side, other] of [
    [node.left, node.right],
    [node.right, node.left],
  ] as const) {
    const kind = syntaxKindRef(side)
    const operand = kindReceiver(other)
    if (kind !== undefined && operand) return { kind, operand }
  }
  return undefined
}

const textOf = (sf: ts.SourceFile, e: ts.Node): string =>
  unwrapExpression(e as ts.Expression).getText(sf)

/** Does `body` read `<operand>.expression` / `<operand>.parent`, or (for `y.parent` operands) `y.parent`? */
function readsThrough(sf: ts.SourceFile, operand: ts.Expression, body: ts.Node): boolean {
  const target = textOf(sf, operand)
  const ascent = ts.isPropertyAccessExpression(operand) && operand.name.text === 'parent'
  let hit = false
  const visit = (n: ts.Node): void => {
    if (hit) return
    if (ts.isPropertyAccessExpression(n)) {
      const name = n.name.text
      if ((name === 'expression' || name === 'parent') && textOf(sf, n.expression) === target)
        hit = true
      else if (ascent && name === 'parent' && n.getText(sf) === target) hit = true
    }
    ts.forEachChild(n, visit)
  }
  visit(body)
  return hit
}

/** The condition a test sits in (`at`) and the code it guards; no bodies when negated or guarding nothing. */
function guardOf(test: ts.Node): { readonly at: ts.Node; readonly bodies: readonly ts.Node[] } {
  const bodies: ts.Node[] = []
  let cur: ts.Node = test
  for (let parent = cur.parent; parent; cur = parent, parent = cur.parent) {
    if (ts.isParenthesizedExpression(parent)) continue
    if (ts.isPrefixUnaryExpression(parent) && parent.operator === ts.SyntaxKind.ExclamationToken)
      return { at: cur, bodies: [] }
    if (ts.isBinaryExpression(parent)) {
      const op = parent.operatorToken.kind
      if (op === ts.SyntaxKind.AmpersandAmpersandToken) {
        if (parent.left === cur) bodies.push(parent.right)
        continue
      }
      if (op === ts.SyntaxKind.BarBarToken) continue
      break
    }
    if (ts.isIfStatement(parent) && parent.expression === cur) bodies.push(parent.thenStatement)
    else if ((ts.isWhileStatement(parent) || ts.isDoStatement(parent)) && parent.expression === cur)
      bodies.push(parent.statement)
    else if (ts.isForStatement(parent) && parent.condition === cur)
      bodies.push(parent.statement, ...(parent.incrementor ? [parent.incrementor] : []))
    else if (ts.isConditionalExpression(parent) && parent.condition === cur)
      bodies.push(parent.whenTrue)
    break
  }
  return { at: cur, bodies }
}

/** Operands of the maximal `||` chain rooted at `node` (through parentheses). */
function orOperands(node: ts.Expression): ts.Expression[] {
  const e = unwrapExpression(node)
  return ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.BarBarToken
    ? [...orOperands(e.left), ...orOperands(e.right)]
    : [e]
}

const isOr = (n: ts.Node): n is ts.BinaryExpression =>
  ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.BarBarToken

/** The outermost `||` of a chain (an inner `||`, even parenthesized, belongs to its enclosing chain). */
function isOrChainRoot(n: ts.Node): n is ts.BinaryExpression {
  if (!isOr(n)) return false
  let up = n.parent
  while (isTransparentExpressionWrapper(up)) up = up.parent
  return !isOr(up)
}

/** Every private-unwrap finding in one source file (`rel` is repo-relative POSIX). */
export function scanSource(rel: string, sf: ts.SourceFile): PrivateUnwrapViolation[] {
  const out: PrivateUnwrapViolation[] = []
  const seen = new Set<string>()
  const report = (n: ts.Node, rule: PrivateUnwrapRule): void => {
    const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
    const key = `${line}`
    if (seen.has(key)) return
    seen.add(key)
    out.push({ file: rel, line, rule })
  }
  const visit = (n: ts.Node): void => {
    const test = wrapperTest(n)
    if (test) {
      const guard = guardOf(n)
      if (guard.bodies.some(body => readsThrough(sf, test.operand, body)))
        report(guard.at, 'private-unwrap-step')
    }
    if (ts.isCaseClause(n) && syntaxKindRef(n.expression) !== undefined) {
      const operand = kindReceiver(n.parent.parent.expression)
      if (operand && n.statements.some(s => readsThrough(sf, operand, s)))
        report(n, 'private-unwrap-step')
    }
    if (
      ts.isArrayLiteralExpression(n) &&
      n.elements.filter(e => !ts.isSpreadElement(e) && predicateKind(e) !== undefined).length >= 2
    )
      report(n, 'private-wrapper-table')
    if (isOrChainRoot(n)) {
      const byOperand = new Map<string, Set<ts.SyntaxKind>>()
      for (const operand of orOperands(n)) {
        const t = wrapperTest(unwrapExpression(operand))
        if (!t) continue
        const key = textOf(sf, t.operand)
        byOperand.set(key, (byOperand.get(key) ?? new Set()).add(t.kind))
      }
      for (const kinds of byOperand.values())
        if (kinds.size >= 2 && [...kinds].some(k => TYPELESS_KINDS.has(k)))
          report(n, 'private-wrapper-set')
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function listSources(root: string): string[] {
  return readdirSync(join(root, SCAN_DIR), { recursive: true, encoding: 'utf8' })
    .map(name => `${SCAN_DIR}/${name.split('\\').join('/')}`)
    .filter(rel => SOURCE_EXTS.has(extname(rel)) && !rel.split('/').includes('node_modules'))
    .filter(rel => rel !== SHARED_HELPER)
    .sort()
}

export function runCheck(root: string, ctx?: StaticCheckContext): PrivateUnwrapViolation[] {
  return listSources(root).flatMap(rel => {
    const text = readFileSync(join(root, rel), 'utf8')
    if (!NAMES.some(name => text.includes(name))) return []
    const sf = ctx
      ? ctx.programs.sourceFile(ctx.tree, rel, text, ts.ScriptTarget.Latest)
      : ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true)
    return scanSource(rel, sf)
  })
}

export function main(args: string[], ctx?: StaticCheckContext): number {
  const i = args.indexOf('--root')
  const root = resolve(
    i >= 0 ? args[i + 1]! : (ctx?.tree.root ?? fileURLToPath(new URL('..', import.meta.url))),
  )
  if (ctx && root !== resolve(ctx.tree.root))
    throw new Error(`${TAG}: --root ${root} is not the ctx checkout ${ctx.tree.root}`)
  const violations = runCheck(root, ctx)
  if (args.includes('--json')) process.stdout.write(`${JSON.stringify({ violations })}\n`)
  if (violations.length === 0) {
    if (!args.includes('--json'))
      console.log(`${TAG}: OK (no private TS expression unwrap outside ${SHARED_HELPER})`)
    return 0
  }
  for (const v of violations)
    console.error(
      `${TAG}: ${v.file}:${v.line} ${v.rule} — import unwrapExpression / unwrapExpressionUntil / ` +
        `isTransparentExpressionWrapper from ${relative(root, join(root, SHARED_HELPER))}`,
    )
  console.error(`${TAG}: FAIL (${violations.length} private unwrap site(s))`)
  return 1
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = main(process.argv.slice(2))
