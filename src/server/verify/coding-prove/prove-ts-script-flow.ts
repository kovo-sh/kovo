/**
 * What a proof script's syntax tree alone says about when a node runs (`layer: verify`), for the `--prove` preflight
 * (`prove-ts-check.ts`): which calls are unconditional, where a throw is caught, which promise is awaited, which global
 * the script probes or creates itself, and a shell command substitution written as JavaScript. No type is read here.
 */
import type ts from 'typescript-v6'
import { compiler } from './ts-compiler.ts'

/** `id` roots an unconditional call / `new` (`id()`, `new id()`, `id.member()`), no optional-chain link on the way. */
export function rootsCall(id: ts.Identifier): boolean {
  const ts = compiler()
  let n: ts.Expression = id
  for (;;) {
    const p: ts.Node = n.parent
    if (ts.isNewExpression(p)) return p.expression === n
    if (ts.isCallExpression(p)) return p.expression === n && p.questionDotToken === undefined
    const link =
      ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)
        ? p.expression === n && p.questionDotToken === undefined
        : ts.isParenthesizedExpression(p) || ts.isNonNullExpression(p) || ts.isAsExpression(p)
    if (!link) return false
    n = p as ts.Expression
  }
}

/** `&&` / `||` / `??` and their assignments evaluate the right operand only on some paths. */
const shortCircuits = (kind: ts.SyntaxKind): boolean => {
  const ts = compiler()
  return (
    kind === ts.SyntaxKind.AmpersandAmpersandToken ||
    kind === ts.SyntaxKind.BarBarToken ||
    kind === ts.SyntaxKind.QuestionQuestionToken ||
    kind === ts.SyntaxKind.AmpersandAmpersandEqualsToken ||
    kind === ts.SyntaxKind.BarBarEqualsToken ||
    kind === ts.SyntaxKind.QuestionQuestionEqualsToken
  )
}

/** `n` under `p` runs only on some paths (a branch, a short-circuit operand, a loop body, a handler), or a throw there lands in a `catch`. */
export function isConditionalOrCaught(p: ts.Node, n: ts.Node): boolean {
  const ts = compiler()
  if (ts.isIfStatement(p)) return n !== p.expression
  if (ts.isConditionalExpression(p)) return n !== p.condition
  if (ts.isBinaryExpression(p)) return n === p.right && shortCircuits(p.operatorToken.kind)
  if (ts.isWhileStatement(p)) return n === p.statement
  if (ts.isForStatement(p)) return n === p.statement || n === p.incrementor
  if (ts.isForInStatement(p) || ts.isForOfStatement(p)) return n !== p.expression
  if (ts.isTryStatement(p)) return n === p.tryBlock && p.catchClause !== undefined
  if (ts.isOptionalChain(p)) return n !== p.expression
  return ts.isCaseBlock(p) || ts.isCatchClause(p) || ts.isClassLike(p)
}

/**
 * An earlier statement of `block` than `n` can complete the block before `n`: a `return`, a `break` / `continue` leaving
 * it, or a `throw` a `catch` inside that statement absorbs (an uncaught throw fails the round on that path anyway).
 */
export function exitsBefore(block: ts.Block, n: ts.Node): boolean {
  const ts = compiler()
  const exits = (s: ts.Node, nested: boolean, caught: boolean): boolean => {
    if (ts.isFunctionLike(s) || ts.isClassLike(s)) return false
    if (ts.isReturnStatement(s)) return true
    if (ts.isThrowStatement(s)) return caught
    if (ts.isBreakOrContinueStatement(s)) return !nested || s.label !== undefined
    const loop = nested || ts.isIterationStatement(s, false) || ts.isSwitchStatement(s)
    return (
      ts.forEachChild(s, c => {
        const inTry = ts.isTryStatement(s) && c === s.tryBlock && s.catchClause !== undefined
        return exits(c, loop, caught || inTry) || undefined
      }) ?? false
    )
  }
  const at = block.statements.findIndex(s => s === n)
  return block.statements.some((s, i) => i < at && exits(s, false, false))
}

/** `e` with the parentheses wrapping it. */
export function outerOf(e: ts.Node): ts.Node {
  const ts = compiler()
  let n = e
  while (ts.isParenthesizedExpression(n.parent)) n = n.parent
  return n
}

/** The `await` of promise `e` (parenthesized or not): the round sees its rejection there; `null` when nothing awaits it. */
export function awaitOf(e: ts.Expression): ts.AwaitExpression | null {
  const ts = compiler()
  const p = outerOf(e).parent
  return ts.isAwaitExpression(p) ? p : null
}

const isAssignment = (n: ts.Node): n is ts.BinaryExpression =>
  compiler().isBinaryExpression(n) &&
  n.operatorToken.kind >= compiler().SyntaxKind.FirstAssignment &&
  n.operatorToken.kind <= compiler().SyntaxKind.LastAssignment

/**
 * The script itself tests for or creates global `name`: `typeof name`, any `globalThis.name` / `globalThis['name']` /
 * `'name' in ...` mention, or a bare assignment to it (sloppy mode creates the global). Its calls may then be reachable.
 */
export function scriptProbesOrDefines(sf: ts.SourceFile, name: string): boolean {
  const ts = compiler()
  const names = (n: ts.Node): boolean =>
    (ts.isIdentifier(n) && n.text === name) || (ts.forEachChild(n, names) ?? false)
  const literal = (n: ts.Node): boolean => ts.isStringLiteralLike(n) && n.text === name
  const visit = (n: ts.Node): boolean => {
    if (ts.isTypeOfExpression(n) && names(n.expression)) return true
    if (isAssignment(n) && names(n.left)) return true
    if ((ts.isForOfStatement(n) || ts.isForInStatement(n)) && names(n.initializer)) return true
    if (ts.isPropertyAccessExpression(n) && n.name.text === name)
      if (ts.isIdentifier(n.expression) && n.expression.text === 'globalThis') return true
    if (ts.isElementAccessExpression(n) && literal(n.argumentExpression)) return true
    if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.InKeyword)
      if (literal(n.left)) return true
    return ts.forEachChild(n, visit) ?? false
  }
  return visit(sf)
}

/** `n` is the JavaScript reading of a shell `$(cat <file>)`: a call of `$` whose first argument starts with `cat`. */
export function isShellCatCall(n: ts.Node): boolean {
  const ts = compiler()
  if (!ts.isCallExpression(n) || !ts.isIdentifier(n.expression) || n.expression.text !== '$')
    return false
  let first: ts.Node | undefined = n.arguments[0]
  while (first !== undefined && !ts.isIdentifier(first)) first = ts.forEachChild(first, c => c)
  return first?.text === 'cat'
}

/** `script` (one that may not compile) writes a shell `$(cat <file>)` as code. */
export function writesShellCat(script: string): boolean {
  const ts = compiler()
  const visit = (n: ts.Node): boolean => isShellCatCall(n) || (ts.forEachChild(n, visit) ?? false)
  const round = `(async () => {\n${script}\n})()`
  return visit(ts.createSourceFile('/script.ts', round, ts.ScriptTarget.ES2022))
}

/** The worker's own mounts: no target file lives there, so a payload for the target never reads one. */
const WORKER_MOUNTS = ['/kovo-scratch/', '/kovo-shared/', '/kovo-sdk/'] as const

/**
 * Every string or template text of `sf` holding a `$(cat <worker file>)` the shell never expanded, as its literal node. A
 * `$(cat ...)` of any other path may be a command-injection payload, so it is never one.
 */
export function unexpandedWorkerCats(sf: ts.SourceFile): readonly ts.Node[] {
  const ts = compiler()
  const found: ts.Node[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isStringLiteralLike(n) || ts.isTemplateHead(n) || ts.isTemplateMiddleOrTemplateTail(n))
      if (WORKER_MOUNTS.some(m => n.text.includes(`$(cat ${m}`))) found.push(n)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return found
}
