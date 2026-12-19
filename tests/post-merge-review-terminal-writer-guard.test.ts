/**
 * Class guard (QA 54c1b619a): every terminal row of a post-merge review attempt (`review_done`, `review_error`,
 * `finding`, `findings_filed`, `review_skipped`) goes through the one serialized writer
 * (post-merge-review-writer.mts `commitTerminal`), which drops a late child's row once a newer attempt owns the id.
 * A bare `appendLedger` in the review modules may only carry rows it provably does not settle: object literals of a
 * non-terminal `kind`, or `replayStartedRecord(...)` claims. Anything the syntax cannot prove is a violation.
 * That includes the orphan scan's `review_orphaned` mark (post-merge-review-writer.mts `recordOrphanedReviews`, QA
 * 53303ca53): a bare append after its unlocked read could bury a `review_done` committed in between.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'

const LIB = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'scripts', 'lib')
const TERMINAL_KINDS: ReadonlySet<string> = new Set([
  'review_done',
  'review_error',
  'finding',
  'findings_filed',
  'review_skipped',
])
/** Functions whose `appendLedger` IS the writer, per file (no exemption). */
const WRITERS: Readonly<Record<string, string>> = {
  'post-merge-review-writer.mts': 'commitTerminal',
}

/** True only when `e` syntactically yields rows of non-terminal kinds. */
function provablyNonTerminal(e: ts.Expression): boolean {
  if (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isSatisfiesExpression(e))
    return provablyNonTerminal(e.expression)
  if (ts.isArrayLiteralExpression(e))
    return e.elements.every(x => provablyNonTerminal(ts.isSpreadElement(x) ? x.expression : x))
  if (ts.isObjectLiteralExpression(e)) {
    const kind = e.properties.find(
      (p): p is ts.PropertyAssignment =>
        ts.isPropertyAssignment(p) && ts.isIdentifier(p.name) && p.name.text === 'kind',
    )
    return (
      !!kind && ts.isStringLiteral(kind.initializer) && !TERMINAL_KINDS.has(kind.initializer.text)
    )
  }
  if (ts.isCallExpression(e)) {
    if (ts.isIdentifier(e.expression)) return e.expression.text === 'replayStartedRecord'
    const fn = e.arguments[0]
    if (
      ts.isPropertyAccessExpression(e.expression) &&
      e.expression.name.text === 'map' &&
      fn &&
      ts.isArrowFunction(fn) &&
      !ts.isBlock(fn.body)
    )
      return provablyNonTerminal(fn.body)
  }
  return false
}

const enclosingFunction = (n: ts.Node): string | null => {
  for (let p = n.parent; p; p = p.parent)
    if (ts.isFunctionDeclaration(p)) return p.name?.text ?? null
  return null
}

/** `file:line` of every `appendLedger` call that may append a terminal row outside the writer. */
function bareTerminalAppends(file: string, source: string): string[] {
  const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const out: string[] = []
  const visit = (n: ts.Node): void => {
    if (
      ts.isCallExpression(n) &&
      ((ts.isIdentifier(n.expression) && n.expression.text === 'appendLedger') ||
        (ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === 'appendLedger'))
    ) {
      const rows = n.arguments[1]
      const writer = WRITERS[file] !== undefined && enclosingFunction(n) === WRITERS[file]
      if (!writer && (!rows || !provablyNonTerminal(rows)))
        out.push(`${file}:${sf.getLineAndCharacterOfPosition(n.getStart()).line + 1}`)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

const scanned = readdirSync(LIB).filter(
  f => /^post-merge-review.*\.mts$/.test(f) || f === 'kernel-post-merge-review.mts',
)

test('no post-merge review module appends a terminal row outside commitTerminal', () => {
  assert.ok(
    scanned.includes('post-merge-review.mts') && scanned.includes('kernel-post-merge-review.mts'),
  )
  const bad = scanned.flatMap(f => bareTerminalAppends(f, readFileSync(join(LIB, f), 'utf8')))
  assert.deepEqual(bad, [], 'route these rows through post-merge-review-writer.mts commitTerminal')
})

test('the guard flags a bare terminal append and passes its non-terminal clean twin', () => {
  const flag = (src: string) => bareTerminalAppends('post-merge-review.mts', src)
  assert.equal(flag(`appendLedger(l, [{ kind: 'review_done', ...ctx }])`).length, 1)
  assert.equal(
    flag(`appendLedger(l, [...findings, done])`).length,
    1,
    'unprovable rows fail closed',
  )
  assert.equal(flag(`function commitTerminal() { appendLedger(l, rows) }`).length, 1, 'wrong file')
  assert.deepEqual(flag(`appendLedger(l, [{ kind: 'review_started', ...ctx }])`), [])
  assert.deepEqual(flag(`appendLedger(l, ps.map(p => replayStartedRecord(p, 1, ts)))`), [])
  assert.deepEqual(
    bareTerminalAppends(
      'post-merge-review-writer.mts',
      `function commitTerminal() { appendLedger(l, rows) }`,
    ),
    [],
  )
})
