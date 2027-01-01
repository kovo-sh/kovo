/**
 * NO-ANSWER-FROM-CATCH: a change adds no `catch` to product code that turns a failure into a plain value.
 *
 * "0 repositories" because the list could not be read is a wrong answer nobody can tell from a right one. Judged are the
 * `catch` block and the inline rejection handler (`.catch(fn)`, second argument of `.then`), path by path. A path is refused
 * when it
 *   - gives back or assigns a plain value: `null`, `undefined`, a boolean, a number, `''`, `[]`, `{}`, an empty Map or Set
 *     (a text such as `'unreadable'` is a name); or
 *   - does nothing at all (an empty block, a lone `return` / `continue`) although the code after it goes on. Code that ends
 *     in a `throw` does not go on, nor does a `try` that returns: there the next statement is the answer to the failure;
 * unless on that path the error is
 *   - thrown (any `throw` is a failure, no answer),
 *   - passed on: the caught error, or a local made from it, is an argument, a part of the answer or of an assigned value;
 *   - narrowed: a condition reads the error and its other side is not refused, or the answer stands inside an `if` whose
 *     other side throws the error or passes it on.
 *
 * New means: not in the gate's base tree (`ctx.base()`), compared as in `no-internal-mocks.mts` by the shared
 * {@link newPlaces}: a moved place and one edited where it stands are old. Without a readable base the rule fails.
 *
 * Syntax only, one file at a time. Not seen: a handler passed by name (`.catch(ignore)`), and a plain value handed to a
 * function (`setRows([])`, `resolve(null)`). Kernel files (`scripts/kernel-manifest.json`) have their own review.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { newPlaces, placeCode } from '../lib/new-places.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const ROOTS = ['src', 'packages/cli/src']
const MANIFEST = 'scripts/kernel-manifest.json'

export interface CatchAnswer {
  /** Where the refused path ends or assigns. */
  readonly line: number
  /** The refused answer as written, or `nothing`. */
  readonly answer: string
  /** The whole `try` statement or handled call without white space: what the base is searched for. */
  readonly code: string
}

const isUndefined = (e: ts.Expression): boolean =>
  (ts.isIdentifier(e) && e.text === 'undefined') ||
  (ts.isVoidExpression(e) && ts.isLiteralExpression(unwrapExpression(e.expression)))

/** A value that says nothing of a failure. */
function isPlain(expr: ts.Expression): boolean {
  const e = unwrapExpression(expr)
  switch (e.kind) {
    case ts.SyntaxKind.NullKeyword:
    case ts.SyntaxKind.TrueKeyword:
    case ts.SyntaxKind.FalseKeyword:
      return true
  }
  if (isUndefined(e) || ts.isNumericLiteral(e)) return true
  if (ts.isStringLiteralLike(e)) return e.text === ''
  if (ts.isPrefixUnaryExpression(e)) return ts.isNumericLiteral(unwrapExpression(e.operand))
  if (ts.isArrayLiteralExpression(e)) return e.elements.length === 0
  if (ts.isObjectLiteralExpression(e)) return e.properties.length === 0
  if (ts.isConditionalExpression(e)) return isPlain(e.whenTrue) && isPlain(e.whenFalse)
  if (ts.isNewExpression(e))
    return (
      ts.isIdentifier(e.expression) &&
      (e.expression.text === 'Map' || e.expression.text === 'Set') &&
      (e.arguments ?? []).every(isPlain)
    )
  return false
}

/** `a += 1` counts, it does not answer. */
const GIVES: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsToken,
  ts.SyntaxKind.BarBarEqualsToken,
  ts.SyntaxKind.QuestionQuestionEqualsToken,
])

/** The value an assignment gives its target(s): `null` of `a = b = null`. */
function assigned(expr: ts.Expression): ts.Expression | null {
  const e = unwrapExpression(expr)
  if (!ts.isBinaryExpression(e) || !GIVES.has(e.operatorToken.kind)) return null
  return assigned(e.right) ?? e.right
}

/** `e` when it only assigns a plain value, also as `void (e)`. */
function plainAssignment(expr: ts.Expression): ts.Expression | null {
  const e = unwrapExpression(expr)
  const value = assigned(ts.isVoidExpression(e) ? e.expression : e)
  return value !== null && isPlain(value) ? e : null
}

const isInside = (n: ts.Node, outer: ts.Node): boolean => n.pos >= outer.pos && n.end <= outer.end

/** Whether `node` reads one of `names`; `void error` and a property or key of that name do not. */
function reads(node: ts.Node, names: ReadonlySet<string>): boolean {
  if (ts.isIdentifier(node)) return names.has(node.text)
  if (ts.isTypeNode(node)) return false
  if (ts.isVoidExpression(node) && ts.isIdentifier(unwrapExpression(node.expression))) return false
  if (ts.isPropertyAccessExpression(node)) return reads(node.expression, names)
  if (ts.isPropertyAssignment(node) && !ts.isComputedPropertyName(node.name))
    return reads(node.initializer, names)
  return ts.forEachChild(node, c => reads(c, names) || undefined) === true
}

function boundNames(name: ts.BindingName): string[] {
  if (ts.isIdentifier(name)) return [name.text]
  return name.elements.flatMap(e => (ts.isBindingElement(e) ? boundNames(e.name) : []))
}

/** The caught error and every local of `body` made from it. */
function errorNames(binding: ts.BindingName | undefined, body: ts.Node): ReadonlySet<string> {
  const names = new Set(binding === undefined ? [] : boundNames(binding))
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && n.initializer && reads(n.initializer, names))
      for (const name of boundNames(n.name)) names.add(name)
    ts.forEachChild(n, visit)
  }
  if (names.size > 0) visit(body)
  return names
}

const functionAround = (n: ts.Node): ts.SignatureDeclaration | null => {
  for (let up = n.parent; up; up = up.parent) if (ts.isFunctionLike(up)) return up
  return null
}

/** Whether `fn` itself (no nested function) returns a value. */
function answersValue(fn: ts.Node | null): boolean {
  const visit = (n: ts.Node): boolean =>
    ts.forEachChild(n, c => {
      if (ts.isFunctionLike(c)) return undefined
      if (ts.isReturnStatement(c) && c.expression && !isUndefined(unwrapExpression(c.expression)))
        return true
      return visit(c) || undefined
    }) === true
  return fn !== null && visit(fn)
}

const isIdle = (s: ts.Statement): boolean =>
  ts.isBreakOrContinueStatement(s) ||
  ts.isEmptyStatement(s) ||
  ts.isFunctionDeclaration(s) ||
  (ts.isReturnStatement(s) && s.expression === undefined)

/** What its block still runs after `n`. */
function following(n: ts.Node): readonly ts.Statement[] {
  const { parent } = n
  if (!ts.isBlock(parent) && !ts.isSourceFile(parent) && !ts.isCaseOrDefaultClause(parent))
    return []
  const list: readonly ts.Node[] = parent.statements
  return parent.statements.slice(list.indexOf(n) + 1).filter(s => !isIdle(s))
}

/**
 * Whether its function has code after `n` that runs as if `n` had worked: a later statement, or the next round of a loop.
 * Statements that end in a `throw` report a failure themselves, unless `n` skips them (`leaves`).
 */
function goesOn(n: ts.Node, leaves = false): boolean {
  for (let at = n; at.parent && !ts.isFunctionLike(at); at = at.parent) {
    if (ts.isIterationStatement(at.parent, false)) return true
    const last = following(at).at(-1)
    if (last !== undefined) return leaves || !ts.isThrowStatement(last)
  }
  return false
}

/** How the paths from one point end: the first refused one, and whether each throws, passes on or narrows the error. */
interface Ending {
  readonly refused: ts.Node | null
  readonly told: boolean
}
const FINE: Ending = { refused: null, told: false }
const TOLD: Ending = { refused: null, told: true }

/** The end of a path, given the plain value it has assigned so far. */
type Next = (answer: ts.Node | null) => Ending

interface Handler {
  readonly body: ts.ConciseBody
  readonly error: ts.BindingName | undefined
  /** Somebody reads what the handler (or the function around the `catch`) gives back. */
  readonly valued: boolean
  /** To do nothing at all is refused too. */
  readonly mustAct: boolean
}

/** The first node of `h` at which a failure becomes a plain answer, `null` when every path is fine. */
function refusedAnswer(h: Handler): ts.Node | null {
  if (ts.isBlock(h.body) && h.body.statements.every(isIdle)) return h.mustAct ? h.body : null
  const names = errorNames(h.error, h.body)
  const end: Next = answer => ({ refused: answer, told: false })

  const fork = (s: ts.Statement, condition: ts.Node, sides: readonly Ending[]): Ending => {
    const refused = sides.find(side => side.refused)?.refused ?? null
    if (reads(condition, names) && sides.some(side => side.refused === null)) return TOLD
    const isKnownState = refused !== null && isInside(refused, s) && sides.some(side => side.told)
    return { refused: isKnownState ? null : refused, told: sides.every(side => side.told) }
  }
  const giveBack = (at: ts.Node, value: ts.Expression | undefined, answer: ts.Node | null) => {
    if (value !== undefined && reads(value, names)) return TOLD
    if (value !== undefined && !isPlain(value)) return FINE
    // A value nobody reads is no answer.
    return end(answer ?? (h.valued ? at : null))
  }

  const run = (
    list: readonly ts.Statement[],
    answer: ts.Node | null,
    next: Next,
    jump: Next,
  ): Ending => {
    const [s, ...rest] = list
    if (s === undefined) return next(answer)
    const after: Next = a => run(rest, a, next, jump)
    const inner = (body: ts.Statement | undefined, out: Next): Ending =>
      body === undefined
        ? after(answer)
        : run(ts.isBlock(body) ? body.statements : [body], answer, after, out)
    if (ts.isThrowStatement(s)) return TOLD
    if (ts.isReturnStatement(s)) return giveBack(s, s.expression, answer)
    if (ts.isBreakOrContinueStatement(s)) return jump(answer)
    if (ts.isBlock(s)) return inner(s, jump)
    if (ts.isLabeledStatement(s)) return inner(s.statement, after)
    if (ts.isExpressionStatement(s))
      return reads(s, names) ? TOLD : after(answer ?? plainAssignment(s.expression))
    if (ts.isIfStatement(s))
      return fork(s, s.expression, [inner(s.thenStatement, jump), inner(s.elseStatement, jump)])
    if (ts.isSwitchStatement(s)) {
      const { clauses } = s.caseBlock
      const sides = clauses.map((_, i) =>
        run(
          clauses.slice(i).flatMap(c => [...c.statements]),
          answer,
          after,
          after,
        ),
      )
      const all = clauses.some(ts.isDefaultClause) ? sides : [...sides, after(answer)]
      return fork(s, s.expression, all)
    }
    if (ts.isTryStatement(s))
      return run(
        [...s.tryBlock.statements, ...(s.finallyBlock?.statements ?? [])],
        answer,
        after,
        jump,
      )
    if (ts.isIterationStatement(s, false))
      return reads(s, names) ? TOLD : inner(s.statement, after)
    return after(answer)
  }

  if (ts.isBlock(h.body)) return run(h.body.statements, null, end, end).refused
  if (reads(h.body, names)) return null
  return plainAssignment(h.body) ?? giveBack(h.body, h.body, null).refused
}

/** Nothing reads the settled value of `call`: only `await` / `void` / wrappers up to a statement or a `void` body. */
function isDiscarded(call: ts.Node): boolean {
  const { parent } = call
  if (ts.isExpressionStatement(parent) || ts.isVoidExpression(parent)) return true
  return (
    (ts.isAwaitExpression(parent) || ts.isParenthesizedExpression(parent)) && isDiscarded(parent)
  )
}

function handlerOf(n: ts.Node): Handler | null {
  if (ts.isCatchClause(n)) {
    const valued = answersValue(functionAround(n))
    const tried = n.parent.tryBlock.statements.at(-1)
    const [next] = following(n.parent)
    const leaves = n.block.statements.some(ts.isReturnStatement)
    const mustAct =
      !leaves && next && tried && ts.isReturnStatement(tried)
        ? ts.isReturnStatement(next) && (!next.expression || isPlain(next.expression))
        : valued || goesOn(n.parent, leaves)
    return { body: n.block, error: n.variableDeclaration?.name, valued, mustAct }
  }
  if (!ts.isCallExpression(n) || !ts.isPropertyAccessExpression(n.expression)) return null
  const { name, expression: receiver } = n.expression
  const given =
    name.text === 'catch' ? n.arguments[0] : name.text === 'then' ? n.arguments[1] : undefined
  const fn = given && unwrapExpression(given)
  if (!fn || !(ts.isArrowFunction(fn) || ts.isFunctionExpression(fn))) return null
  const valued = !isDiscarded(n)
  // `pending.catch(() => {})`: whoever holds `pending` still gets the failure.
  const isHeld = !ts.isCallExpression(unwrapExpression(receiver))
  const mustAct = !isHeld && (valued || goesOn(n))
  const error = fn.parameters[0]?.name
  // `() => null` whose value nobody reads does nothing, like an empty block.
  if (!valued && !ts.isBlock(fn.body) && isPlain(fn.body))
    return mustAct ? { body: fn.body, error, valued: true, mustAct } : null
  return { body: fn.body, error, valued, mustAct }
}

/** The pure detector: every refused `catch` and rejection handler of one file. */
export function scanCatchAnswers(sf: ts.SourceFile): CatchAnswer[] {
  const out: CatchAnswer[] = []
  const visit = (n: ts.Node): void => {
    const handler = handlerOf(n)
    const at = handler && refusedAnswer(handler)
    if (at) {
      const written = ts.isReturnStatement(at) ? at.expression : at
      const place = ts.isCatchClause(n) ? n.parent : n
      out.push({
        line: sf.getLineAndCharacterOfPosition(at.getStart(sf)).line + 1,
        answer:
          written === undefined || ts.isBlock(written) ? 'nothing' : `\`${written.getText(sf)}\``,
        code: placeCode(place.getText(sf)),
      })
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

const parse = (path: string, text: string): ts.SourceFile =>
  ts.createSourceFile(
    path,
    text,
    ts.ScriptTarget.Latest,
    true,
    path.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
  )

function check(ctx: RepoInvariantContext): string[] {
  const loaded = ctx.base()
  if (loaded.kind === 'no_base')
    return [`could not judge which catch answers are new: ${loaded.reason}`]
  const { paths, old } = loaded.base
  const kernel = new Set((JSON.parse(ctx.read(MANIFEST)) as { files: string[] }).files)
  const judged = (rel: string): boolean =>
    ROOTS.some(root => rel.startsWith(`${root}/`)) &&
    /\.[cm]?[jt]sx?$/.test(rel) &&
    !kernel.has(rel)
  const placed = (path: string, sf: ts.SourceFile) =>
    scanCatchAnswers(sf).map(a => ({ ...a, path, kind: 'answer' }))
  // A file that equals its base adds nothing, so only the changed ones are parsed.
  const now = ROOTS.flatMap(root => (ctx.exists(root) ? ctx.files(root) : []))
    .filter(rel => judged(rel) && (!paths.has(rel) || old.has(rel)))
    .flatMap(path => placed(path, ctx.sourceFile(path)))
  const was = [...old]
    .filter(([rel]) => judged(rel))
    .flatMap(([path, text]) => placed(path, parse(path, text)))
  return newPlaces(now, was).map(
    a =>
      `${a.path}:${a.line} a failure is answered with ${a.answer}, which reads like a result. Name it: ` +
      "`return tryResult(() => JSON.parse(text), () => 'not_json')` (src/server/core/fx/result.ts); or answer one known " +
      'case and let the rest go on: `catch (error) { if (isMissing(error)) return null; throw error }`; or ' +
      '`report(error)` before you go on',
  )
}

const KERNEL_FILE = 'src/server/kernel/oracle.ts'
const SHARED = { [MANIFEST]: JSON.stringify({ files: [KERNEL_FILE] }) }
const OLD = 'export function old(t) {\n  try { return JSON.parse(t) } catch { return null }\n}\n'

export const invariant: RepoInvariant = {
  id: 'no-answer-from-catch',
  description:
    'a change adds no `catch` or rejection handler to src/ or packages/cli/src/ that answers a plain value without ' +
    'throwing, passing on or narrowing the error',
  check,
  fixtures: {
    base: { ...SHARED, 'src/old.ts': OLD },
    clean: {
      ...SHARED,
      'src/moved.ts': OLD,
      [KERNEL_FILE]: OLD,
      'src/named.ts': [
        "export const parse = text => tryResult(() => JSON.parse(text), () => 'not_json')",
        'export function read(path) {',
        '  try { return readFileSync(path) } catch (error) { if (isMissing(error)) return null; throw error }',
        '}',
        'export const list = () => listRepos().catch(error => { report(error); return [] })',
        '',
      ].join('\n'),
    },
    violating: {
      ...SHARED,
      'src/old.ts': OLD,
      'src/copy.ts': OLD,
      'packages/cli/src/list.mjs': 'export const repos = await listRepos().catch(() => [])\n',
    },
  },
}
