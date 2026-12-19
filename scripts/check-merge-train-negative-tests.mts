/**
 * Merge-train negative-path test guard (`<2s`, in-process via scripts/run-static-checks.ts).
 *
 * A diff that changes production code under scripts/lib/merge-train-*, scripts/lib/pre-enqueue-* or
 * scripts/lib/merge-batch-* must also add or modify a test block (`test(...)` / `it(...)`) in a related test file whose
 * changed lines hold a negative-path assertion. Related test files live under tests/ and either carry a train-family
 * name (merge-train / pre-enqueue / merge-batch / merge-queue) or import one of the changed modules. A negative-path
 * assertion is recognised structurally from the assertion API, never from prose: `assert.throws|rejects|notEqual|
 * notStrictEqual|notDeepEqual|notDeepStrictEqual|doesNotMatch|doesNotThrow|fail`, `assert.ok(!x)`, an
 * equality assertion against the literal `false`, or a vitest/jest chain through `.not` / `.rejects` / `.toThrow*` /
 * `.toBeFalsy` / `.toBe(false)`. Any change to a watched file counts (comment-only edits included): fail closed.
 *
 * Changed files are the merge-base(--base, HEAD)..working-tree diff plus untracked files, so committed and local
 * edits are both seen. Diffs that touch no watched file exit 0 after one `git diff` (no TypeScript load).
 *
 * Usage: node scripts/check-merge-train-negative-tests.mts [--base main] [--cwd <dir>]
 * Exit:  0 pass / nothing watched changed, 1 missing negative-path test (or git failure: fail closed), 2 usage error.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { basename, join, posix, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import type * as TS from 'typescript-v6'
import type { StaticCheckContext } from './lib/static-program-cache.mts'

/** Production modules whose regressions eject clean members, refuse recovered flakes, or tear the train ledgers. */
export const TRAIN_PRODUCTION_RE =
  /^scripts\/lib\/(?:merge-train|pre-enqueue|merge-batch)-[^/]+\.(?:m?[jt]s|sh)$/
const TRAIN_TEST_NAME_RE =
  /^tests\/(?:[^/]+\/)*[^/]*(?:merge-train|pre-enqueue|merge-batch|merge-queue)[^/]*\.test\.m?[jt]s$/
const TEST_FILE_RE = /^tests\/.+\.test\.m?[jt]s$/

/**
 * Async post-merge review clause (rendered by scripts/opus-diff-review.mjs only when a train path is in the diff).
 * The merge train never blocks on this review; this guard's worker-gate check is the synchronous half.
 */
export const TRAIN_ADVERSARIAL_RULE_TEXT = `Merge-train adversarial scope (P0 when proven, report as ruleId "R6"):
  this diff changes scripts/lib/merge-train-*, scripts/lib/pre-enqueue-* or scripts/lib/merge-batch-* production
  code. These helper modules are NOT covered by the R6 helper-only allowlist: they drive the live merge train. Trace
  every changed branch adversarially and prove or falsify each of these failure modes:
  (a) wrongly-ejected: a clean member is ejected/blamed for a sibling's or infra fault (flake, timeout, lock loss);
  (b) wrongly-refused: a recovered flake or retried member stays permanently refused/held after its cause cleared;
  (c) torn state: an append-only ledger/queue/receipt row is half-written, rewritten in place, or read without
      tolerating a torn trailing row, or a crash between two writes leaves contradictory train state;
  (d) emergency lane: an emergency/critical claim is blocked, queued behind normal members, or silently downgraded.
  Also require that the diff's tests/** changes include a negative-path test (wrong ejection/refusal/hold, torn row,
  or emergency lane) for the changed behavior; scripts/check-merge-train-negative-tests.mts enforces its presence.`

const FIX_MESSAGE = `MERGE_TRAIN_NEGATIVE_TEST_MISSING: merge-train / pre-enqueue / merge-batch production code changed without a
negative-path test. Add or modify a test(...) / it(...) block in tests/*merge-train* | *pre-enqueue* | *merge-batch* |
*merge-queue* (or a test importing the changed module) that pins the failure path: a clean member NOT wrongly ejected,
a recovered flake NOT permanently refused/held, a torn ledger row ignored, an emergency claim not blocked, or a
fail-closed rejection. Assert it structurally: assert.throws/rejects/notEqual/notDeepStrictEqual/doesNotMatch,
assert.ok(!x), assert.equal(x, false), or expect(...).not / .rejects / .toThrow / .toBeFalsy / .toBe(false).`

const NEGATED_ASSERT_METHODS = new Set([
  'throws',
  'rejects',
  'notEqual',
  'notStrictEqual',
  'notDeepEqual',
  'notDeepStrictEqual',
  'doesNotMatch',
  'doesNotThrow',
  'doesNotReject',
  'fail',
])
const EQUALITY_ASSERT_METHODS = new Set(['equal', 'strictEqual', 'deepEqual', 'deepStrictEqual'])
const NEGATED_EXPECT_LINKS = new Set(['not', 'rejects', 'toThrow', 'toThrowError', 'toBeFalsy'])
const TEST_BLOCK_CALLEES = new Set(['test', 'it'])

type Git = (...args: string[]) => string

function gitIn(cwd: string): Git {
  return (...args) =>
    execFileSync('git', ['--literal-pathspecs', ...args], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: 256 << 20,
    })
}

/** Line ranges (1-based, inclusive) added on the new side of a `-U0` diff, keyed by path. */
export function parseAddedLines(diff: string): Map<string, Array<[number, number]>> {
  const out = new Map<string, Array<[number, number]>>()
  let current: Array<[number, number]> | null = null
  for (const line of diff.split('\n')) {
    if (line.startsWith('+++ ')) {
      const path = line.slice(4)
      current = path === '/dev/null' ? null : []
      if (current) out.set(path.replace(/^b\//, ''), current)
      continue
    }
    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/.exec(line)
    if (!hunk || !current) continue
    const start = Number(hunk[1])
    const count = hunk[2] === undefined ? 1 : Number(hunk[2])
    if (count > 0) current.push([start, start + count - 1])
  }
  return out
}

let tsModule: typeof TS | null = null
function loadTs(): typeof TS {
  tsModule ??= createRequire(import.meta.url)('typescript-v6') as typeof TS
  return tsModule
}

function calleeName(ts: typeof TS, expr: TS.Expression): string | null {
  if (ts.isIdentifier(expr)) return expr.text
  if (ts.isPropertyAccessExpression(expr)) return calleeName(ts, expr.expression)
  if (ts.isCallExpression(expr)) return calleeName(ts, expr.expression)
  return null
}

/** True when `call` is a structurally negative assertion (node:assert or expect-chain API). */
function isNegativeAssertion(ts: typeof TS, call: TS.CallExpression): boolean {
  const callee = call.expression
  if (
    ts.isPropertyAccessExpression(callee) &&
    ts.isIdentifier(callee.expression) &&
    callee.expression.text === 'assert'
  ) {
    const method = callee.name.text
    if (NEGATED_ASSERT_METHODS.has(method)) return true
    if (method === 'ok' && call.arguments[0] && ts.isPrefixUnaryExpression(call.arguments[0]))
      return call.arguments[0].operator === ts.SyntaxKind.ExclamationToken
    if (EQUALITY_ASSERT_METHODS.has(method))
      return call.arguments.slice(0, 2).some(arg => arg.kind === ts.SyntaxKind.FalseKeyword)
    return false
  }
  if (
    ts.isIdentifier(callee) &&
    callee.text === 'assert' &&
    call.arguments[0] &&
    ts.isPrefixUnaryExpression(call.arguments[0])
  )
    return call.arguments[0].operator === ts.SyntaxKind.ExclamationToken
  // expect(x).not.toBe(y) / expect(p).rejects.toThrow() / expect(f).toThrow() / expect(x).toBe(false)
  let link: TS.Expression = callee
  let rootedInExpect = false
  const links: string[] = []
  while (ts.isPropertyAccessExpression(link) || ts.isCallExpression(link)) {
    if (ts.isPropertyAccessExpression(link)) {
      links.push(link.name.text)
      link = link.expression
    } else {
      if (ts.isIdentifier(link.expression) && link.expression.text === 'expect')
        rootedInExpect = true
      link = link.expression
    }
  }
  if (!rootedInExpect) return false
  if (links.some(name => NEGATED_EXPECT_LINKS.has(name))) return true
  return links[0] === 'toBe' && call.arguments[0]?.kind === ts.SyntaxKind.FalseKeyword
}

/** True when some test(...)/it(...) block overlapping an added line range holds a negative assertion. */
export function hasChangedNegativeTest(
  fileName: string,
  source: string,
  added: ReadonlyArray<[number, number]>,
): boolean {
  if (added.length === 0) return false
  const ts = loadTs()
  const sf = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1
  const overlapsAdded = (node: TS.Node) => {
    const start = lineOf(node.getStart(sf))
    const end = lineOf(node.getEnd())
    return added.some(([a, b]) => a <= end && b >= start)
  }
  const containsNegative = (node: TS.Node): boolean => {
    if (ts.isCallExpression(node) && overlapsAdded(node) && isNegativeAssertion(ts, node))
      return true
    return ts.forEachChild(node, containsNegative) === true
  }
  const visit = (node: TS.Node): boolean => {
    if (
      ts.isCallExpression(node) &&
      TEST_BLOCK_CALLEES.has(calleeName(ts, node.expression) ?? '') &&
      overlapsAdded(node)
    ) {
      const body = node.arguments.find(arg => ts.isFunctionLike(arg))
      if (body && containsNegative(body)) return true
    }
    return ts.forEachChild(node, visit) === true
  }
  return visit(sf)
}

/** Repo-relative paths of the relative module specifiers `source` imports (static, dynamic, and `new URL`). */
function importedPaths(testPath: string, source: string): Set<string> {
  const ts = loadTs()
  const sf = ts.createSourceFile(testPath, source, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS)
  const out = new Set<string>()
  const add = (spec: string) => {
    if (spec.startsWith('.')) out.add(posix.normalize(posix.join(posix.dirname(testPath), spec)))
  }
  const visit = (node: TS.Node): void => {
    if (
      (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) &&
      node.moduleSpecifier &&
      ts.isStringLiteral(node.moduleSpecifier)
    )
      add(node.moduleSpecifier.text)
    else if (
      ts.isCallExpression(node) &&
      node.expression.kind === ts.SyntaxKind.ImportKeyword &&
      node.arguments[0] &&
      ts.isStringLiteral(node.arguments[0])
    )
      add(node.arguments[0].text)
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

export type GuardResult =
  | { readonly kind: 'unwatched' }
  | { readonly kind: 'covered'; readonly watched: readonly string[]; readonly test: string }
  | {
      readonly kind: 'missing'
      readonly watched: readonly string[]
      readonly relatedTests: readonly string[]
    }

/** Evaluate the guard over the merge-base(base, HEAD)..working-tree diff of the repository at `cwd`. */
export function evaluate(cwd: string, base: string): GuardResult {
  const git = gitIn(cwd)
  const mergeBase = git('merge-base', base, 'HEAD').trim()
  const tracked = git('diff', '--name-only', '-z', '--no-renames', mergeBase)
    .split('\0')
    .filter(Boolean)
  const untracked = git('ls-files', '--others', '--exclude-standard', '-z')
    .split('\0')
    .filter(Boolean)
  const changed = [...new Set([...tracked, ...untracked])].sort()
  const watched = changed.filter(file => TRAIN_PRODUCTION_RE.test(file))
  if (watched.length === 0) return { kind: 'unwatched' }
  const candidates = changed.filter(file => TEST_FILE_RE.test(file) && existsSync(join(cwd, file)))
  const untrackedSet = new Set(untracked)
  const trackedTests = candidates.filter(file => !untrackedSet.has(file))
  const added = trackedTests.length
    ? parseAddedLines(
        git(
          'diff',
          '-U0',
          '--no-color',
          '--no-renames',
          '--no-ext-diff',
          '--src-prefix=a/',
          '--dst-prefix=b/',
          mergeBase,
          '--',
          ...trackedTests,
        ),
      )
    : new Map<string, Array<[number, number]>>()
  const watchedSet = new Set(watched)
  const relatedTests: string[] = []
  for (const test of candidates) {
    const source = readFileSync(join(cwd, test), 'utf8')
    const related =
      TRAIN_TEST_NAME_RE.test(test) ||
      [...importedPaths(test, source)].some(path => watchedSet.has(path))
    if (!related) continue
    relatedTests.push(test)
    const ranges: Array<[number, number]> = untrackedSet.has(test)
      ? [[1, source.split('\n').length]]
      : (added.get(test) ?? [])
    if (hasChangedNegativeTest(test, source, ranges)) return { kind: 'covered', watched, test }
  }
  return { kind: 'missing', watched, relatedTests }
}

export function main(
  args: readonly string[] = process.argv.slice(2),
  _ctx?: StaticCheckContext,
): number {
  let values: { base: string; cwd: string }
  try {
    values = parseArgs({
      args: [...args],
      options: {
        base: { type: 'string', default: 'main' },
        cwd: { type: 'string', default: process.cwd() },
      },
      strict: true,
    }).values as { base: string; cwd: string }
  } catch (err) {
    console.error(
      `usage: node scripts/check-merge-train-negative-tests.mts [--base main] [--cwd <dir>]\n${String(err)}`,
    )
    return 2
  }
  const cwd = resolve(values.cwd)
  let result: GuardResult
  try {
    result = evaluate(cwd, values.base)
  } catch (err) {
    console.error(
      `MERGE_TRAIN_NEGATIVE_TEST_UNVERIFIED (fail closed): ${err instanceof Error ? err.message.trim() : String(err)}`,
    )
    return 1
  }
  if (result.kind === 'unwatched') return 0
  if (result.kind === 'covered') {
    console.log(
      `merge-train negative-path test guard: ${basename(result.test)} covers ${result.watched.length} changed train file(s)`,
    )
    return 0
  }
  console.error(FIX_MESSAGE)
  console.error(
    `  changed train production file(s):\n${result.watched.map(file => `    - ${file}`).join('\n')}`,
  )
  console.error(
    result.relatedTests.length
      ? `  related test file(s) changed without a negative-path assertion in a changed test block:\n${result.relatedTests.map(file => `    - ${file}`).join('\n')}`
      : '  no related test file changed.',
  )
  return 1
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
