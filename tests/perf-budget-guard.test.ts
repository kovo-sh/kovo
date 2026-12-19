/**
 * Wall-clock speed budgets stay out of the shared fast suite (NO-FALSE-RED c). tests/helpers/perf-budget.ts records
 * a measurement and asserts it only under KOVO_PERF_LANE=1; this guard is the shrink-only ratchet that fails when a
 * test asserts a measured duration against a literal budget (`<`/`<=` a numeric literal or a numeric-literal const)
 * inside an `assert` call. A measured duration is a `Date.now()` / `performance.now()` / `process.hrtime` delta, a
 * duration the code under test reports (a numeric coercion of a regex capture whose pattern ends in `ms`, e.g.
 * `Number(/in (\d+)ms/.exec(out)?.[1])`, or an `…Ms` / `…_ms` field read off `JSON.parse` output), or a name bound to
 * one in the same file. Lower bounds (`ms >= window`) are logical facts and stay legal; node:test timeouts are
 * untouched.
 *
 * The baseline (tests/fixtures/perf-budget-baseline.json) is generated:
 *   KOVO_PERF_BUDGET_WRITE_BASELINE=1 node --test tests/perf-budget-guard.test.ts
 * and only shrinks: any growth or new file fails. A shrink passes without regenerating it, so parallel burn-down
 * branches never collide on the JSON (the next regeneration records the lower counts).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, relative, sep } from 'node:path'
import { describe, test } from 'node:test'
import ts from 'typescript-v6'
import { checkPerfBudget, perfBudgetLine, PERF_LANE_ENV } from './helpers/perf-budget.ts'

const REPO_ROOT = join(import.meta.dirname, '..')
const TESTS_DIR = join(REPO_ROOT, 'tests')
const BASELINE = join(TESTS_DIR, 'fixtures', 'perf-budget-baseline.json')
const HELPER = 'tests/helpers/perf-budget.ts'
const SOURCE_EXT = /\.(?:[cm]?ts|[cm]?js)$/
const CLOCK_TEXT = /\b(?:Date\.now|performance\.now|hrtime)\b/
/**
 * Cheap text pre-filters for the reported-duration sources so the AST pass only parses candidate files (the AST pass
 * is authoritative): an `ms`-suffixed regex just after a capture group, or `JSON.parse` plus an `…Ms` / `…_ms` field
 * compared in place. A destructured-and-renamed field compared under another name in a file with no clock read and
 * no in-place `…Ms` comparison is not scanned (cost trade: parsing every JSON-reading test triples the scan time).
 */
const MS_REGEX_TEXT = /\)[^/\n]{0,6}ms(?:\\b|\$|\))*\/[dgimsuvy]*/
const JSON_TEXT = /\bJSON\.parse\b/
const MS_FIELD_COMPARE_TEXT = /\w(?:Ms|_ms)\b['"\]]*\s*[<>]|[<>]=?\s*[\w.?!]*\w(?:Ms|_ms)\b/
/** A regex literal whose pattern ends in an `ms` unit (optionally followed by `\b`, `$` or closing groups). */
const MS_PATTERN_TAIL = /ms(?:\\b|\$|\))*$/
/** A field carrying a millisecond unit suffix (`durationMs`, `elapsed_ms`). */
const MS_FIELD = /[a-z0-9](?:Ms|_ms)$/
const NUMERIC_COERCIONS = new Set([
  'Number',
  'parseInt',
  'parseFloat',
  'Number.parseInt',
  'Number.parseFloat',
])

type Baseline = { readonly description: string; readonly offenders: Record<string, number> }

const chainText = (e: ts.Expression): string =>
  ts.isIdentifier(e)
    ? e.text
    : ts.isPropertyAccessExpression(e)
      ? `${chainText(e.expression)}.${e.name.text}`
      : '?'

const CLOCKS = new Set([
  'Date.now',
  'performance.now',
  'process.hrtime',
  'process.hrtime.bigint',
  'hrtime',
  'hrtime.bigint',
])
const isClockCall = (n: ts.Node): n is ts.CallExpression =>
  ts.isCallExpression(n) && CLOCKS.has(chainText(n.expression))
/** Search one expression, not the bodies of functions it defines (a factory is not itself a duration). */
const someDescendant = (n: ts.Node, pred: (x: ts.Node) => boolean): boolean =>
  pred(n) ||
  (!ts.isFunctionLike(n) &&
    (ts.forEachChild(n, c => someDescendant(c, pred) || undefined) ?? false))

const isAssertCall = (n: ts.Node): boolean => {
  if (!ts.isCallExpression(n)) return false
  const root = chainText(n.expression).split('.')
  return root[0] === 'assert' || root.includes('assert')
}

/** Count `duration < budget` comparisons inside assert calls of one source file. */
function countBudgetAsserts(fileName: string, text: string): number {
  if (
    !CLOCK_TEXT.test(text) &&
    !MS_REGEX_TEXT.test(text) &&
    !(JSON_TEXT.test(text) && MS_FIELD_COMPARE_TEXT.test(text))
  )
    return 0
  const sf = ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, false)
  const numericConsts = new Set<string>()
  const tainted = new Set<string>()
  const bindings: Array<{ name: string; init: ts.Expression }> = []
  /** `const { durationMs } = JSON.parse(out)`: destructured fields, checked once JSON names are known. */
  const destructured: Array<{ name: string; field: string; init: ts.Expression }> = []
  const visit = (n: ts.Node) => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
      if (isLiteralBudget(n.initializer)) numericConsts.add(n.name.text)
      bindings.push({ name: n.name.text, init: n.initializer })
    } else if (ts.isVariableDeclaration(n) && ts.isObjectBindingPattern(n.name) && n.initializer) {
      for (const el of n.name.elements) {
        if (!ts.isIdentifier(el.name)) continue
        const prop = el.propertyName
        const field = !prop
          ? el.name.text
          : ts.isIdentifier(prop) || ts.isStringLiteral(prop)
            ? prop.text
            : ''
        destructured.push({ name: el.name.text, field, init: n.initializer })
      }
    } else if (
      ts.isBinaryExpression(n) &&
      n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      (ts.isIdentifier(n.left) || ts.isPropertyAccessExpression(n.left))
    ) {
      const name = ts.isIdentifier(n.left) ? n.left.text : n.left.name.text
      bindings.push({ name, init: n.right })
    } else if (ts.isPropertyAssignment(n) && ts.isIdentifier(n.name)) {
      bindings.push({ name: n.name.text, init: n.initializer })
    }
    ts.forEachChild(n, visit)
  }
  const isLiteralBudget = (e: ts.Expression): boolean =>
    ts.isNumericLiteral(e) ||
    (ts.isIdentifier(e) && numericConsts.has(e.text)) ||
    (ts.isParenthesizedExpression(e) && isLiteralBudget(e.expression)) ||
    (ts.isBinaryExpression(e) &&
      [ts.SyntaxKind.AsteriskToken, ts.SyntaxKind.PlusToken].includes(e.operatorToken.kind) &&
      isLiteralBudget(e.left) &&
      isLiteralBudget(e.right))
  /**
   * A measured duration: `<clock>() - t0`, or `process.hrtime(t0)` (which returns the delta itself). A clock minus a
   * literal (`Date.now() - SLOW_SETUP_MS`) is a back-dated timestamp, not a duration.
   */
  const isDelta = (n: ts.Node): boolean =>
    (ts.isBinaryExpression(n) &&
      n.operatorToken.kind === ts.SyntaxKind.MinusToken &&
      someDescendant(n.left, isClockOrStamp) &&
      !isLiteralBudget(n.right)) ||
    (isClockCall(n) && chainText(n.expression).endsWith('hrtime') && n.arguments.length > 0)
  const isClockOrStamp = (x: ts.Node): boolean =>
    isClockCall(x) ||
    (ts.isIdentifier(x) && stamps.has(x.text)) ||
    (ts.isPropertyAccessExpression(x) && stamps.has(x.name.text))
  const refersTainted = (x: ts.Node): boolean =>
    (ts.isIdentifier(x) && tainted.has(x.text)) ||
    (ts.isPropertyAccessExpression(x) && tainted.has(x.name.text))
  /** A regex literal whose pattern ends in `ms`: its capture is a duration the code under test printed. */
  const isMsRegex = (x: ts.Node): boolean =>
    ts.isRegularExpressionLiteral(x) &&
    MS_PATTERN_TAIL.test(x.text.slice(1, x.text.lastIndexOf('/')))
  const refersIn = (names: ReadonlySet<string>) => (x: ts.Node) =>
    ts.isIdentifier(x) && names.has(x.text)
  const isJsonParse = (x: ts.Node) =>
    ts.isCallExpression(x) && chainText(x.expression) === 'JSON.parse'
  const fromJson = (e: ts.Node) => someDescendant(e, y => isJsonParse(y) || refersIn(jsonNames)(y))
  /**
   * A duration the code under test reports: `Number(…)` / `parseInt(…)` / `parseFloat(…)` / unary `+` over an
   * `ms`-suffixed regex capture (directly or through a name bound to the match), or an `…Ms` / `…_ms` field read off
   * `JSON.parse` output (directly or through a name bound to the parse).
   */
  const isReported = (x: ts.Node): boolean => {
    if (ts.isPropertyAccessExpression(x))
      return MS_FIELD.test(x.name.text) && fromJson(x.expression)
    if (ts.isElementAccessExpression(x))
      return (
        ts.isStringLiteralLike(x.argumentExpression) &&
        MS_FIELD.test(x.argumentExpression.text) &&
        fromJson(x.expression)
      )
    const arg =
      ts.isCallExpression(x) && NUMERIC_COERCIONS.has(chainText(x.expression))
        ? x.arguments[0]
        : ts.isPrefixUnaryExpression(x) && x.operator === ts.SyntaxKind.PlusToken
          ? x.operand
          : undefined
    return arg !== undefined && someDescendant(arg, y => isMsRegex(y) || refersIn(msMatchNames)(y))
  }
  const isMeasured = (e: ts.Node) =>
    someDescendant(e, x => isDelta(x) || isReported(x) || refersTainted(x))
  visit(sf)
  /** Host timestamps: names bound from a clock read (`returnedAtMs = Date.now()`), the left leg of a delta. */
  const stamps = new Set(bindings.filter(b => someDescendant(b.init, isClockCall)).map(b => b.name))
  /** Names bound to an `ms`-suffixed regex match (`const m = /(\d+)ms/.exec(out)`). */
  const msMatchNames = new Set(
    bindings.filter(b => someDescendant(b.init, isMsRegex)).map(b => b.name),
  )
  /** Names bound to parsed JSON output (`const report = JSON.parse(r.stdout)`). */
  const jsonNames = new Set(
    bindings.filter(b => someDescendant(b.init, isJsonParse)).map(b => b.name),
  )
  for (const d of destructured) if (MS_FIELD.test(d.field) && fromJson(d.init)) tainted.add(d.name)
  // Fixpoint: a name bound (declared, assigned, or an object property) from a measured duration is a duration.
  for (let grew = true; grew;) {
    grew = false
    for (const b of bindings)
      if (!tainted.has(b.name) && isMeasured(b.init)) grew = Boolean(tainted.add(b.name))
  }
  let count = 0
  const scan = (n: ts.Node, inAssert: boolean) => {
    if (inAssert && ts.isBinaryExpression(n)) {
      const op = n.operatorToken.kind
      const under = op === ts.SyntaxKind.LessThanToken || op === ts.SyntaxKind.LessThanEqualsToken
      const over =
        op === ts.SyntaxKind.GreaterThanToken || op === ts.SyntaxKind.GreaterThanEqualsToken
      const [measured, budget] = under ? [n.left, n.right] : over ? [n.right, n.left] : [null, null]
      if (measured && budget && isLiteralBudget(budget) && isMeasured(measured)) count++
    }
    ts.forEachChild(n, c => scan(c, inAssert || isAssertCall(n)))
  }
  scan(sf, false)
  return count
}

function walk(dir: string, out: string[] = []): string[] {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.name === 'node_modules' || e.name.startsWith('.')) continue
    const abs = join(dir, e.name)
    if (e.isDirectory()) walk(abs, out)
    else if (e.isFile() && SOURCE_EXT.test(e.name)) out.push(abs)
  }
  return out
}

function scanTree(): Record<string, number> {
  const offenders: Record<string, number> = {}
  for (const abs of walk(TESTS_DIR).sort()) {
    const rel = relative(REPO_ROOT, abs).split(sep).join('/')
    if (rel === HELPER) continue
    const n = countBudgetAsserts(rel, readFileSync(abs, 'utf8'))
    if (n > 0) offenders[rel] = n
  }
  return offenders
}

describe('perf-budget helper', () => {
  const check = { file: '/x/tests/a.test.ts', name: 'warm path', ms: 29.1, budgetMs: 15 }

  test('records a PERF_BUDGET line and never fails outside the performance lane', () => {
    const lines: string[] = []
    for (const env of [{}, { CI: '1' }, { [PERF_LANE_ENV]: '0' }]) {
      const v = checkPerfBudget(check, env, l => lines.push(l))
      assert.equal(v.kind, 'over_recorded')
    }
    assert.deepEqual(
      lines,
      Array(3).fill('PERF_BUDGET file=a.test.ts name="warm path" ms=29 budget=15'),
    )
    assert.equal(checkPerfBudget({ ...check, ms: 3 }, {}, () => {}).kind, 'within')
  })

  test('KOVO_PERF_LANE=1 fails over budget and passes within it', () => {
    const lane = { [PERF_LANE_ENV]: '1' }
    assert.throws(() => checkPerfBudget(check, lane, () => {}), /over the wall-clock budget/)
    assert.equal(checkPerfBudget({ ...check, ms: 14 }, lane, () => {}).kind, 'within')
    assert.equal(
      perfBudgetLine({ ...check, name: 'x' }),
      'PERF_BUDGET file=a.test.ts name=x ms=29 budget=15',
    )
  })
})

describe('perf-budget guard (shrink-only ratchet)', () => {
  test('flags raw clock deltas asserted against a literal budget', () => {
    const src = [
      'const BUDGET_MS = 5_000',
      'const t0 = Date.now()',
      'assert.ok(Date.now() - t0 < 2000)',
      'const wallMs = Date.now() - t0',
      'assert.ok(wallMs < BUDGET_MS, `took ${wallMs}`)',
      'let best = Infinity',
      'best = Math.min(best, performance.now() - t0)',
      'assert(best <= 15)',
      'const r = { ms: Date.now() - t0 }',
      'assert.ok(10 * 1000 > r.ms)',
      'const d = process.hrtime(start)',
      'assert.equal(d[0] < 1, true)',
      'const returnedAtMs = Date.now()',
      "assert.ok(returnedAtMs - hardStop.hardStopMs < 3_000, 'finalizes promptly')",
    ].join('\n')
    assert.equal(countBudgetAsserts('fixture.test.ts', src), 6)
  })

  test('flags durations the code under test reports (ms regex captures, parsed JSON ms fields)', () => {
    const src = [
      'const inner = Number(/in (\\d+)ms/.exec(r.stdout)?.[1])',
      'assert.ok(inner < 150, `sync runtime ${inner}ms`)',
      'const m = r.stdout.match(/took (\\d+)\\s*ms\\b/)',
      'assert.ok(parseInt(m![1], 10) <= 500)',
      'assert.ok(+m![1] < 900)',
      'const report = JSON.parse(r.stdout)',
      'assert.ok(report.durationMs < 2_000)',
      "assert.ok(JSON.parse(out).stats['elapsed_ms'] <= 50)",
      'const { elapsedMs: e } = JSON.parse(out)',
      'assert(e < 75)',
    ].join('\n')
    assert.equal(countBudgetAsserts('fixture.test.ts', src), 6)
  })

  test('leaves non-duration captures, unparsed fields and lower bounds on reported durations alone', () => {
    const src = [
      'const count = Number(/(\\d+) files/.exec(out)?.[1])',
      'assert.ok(count < 150)',
      'const cfg = { durationMs: 10 }',
      'assert.ok(cfg.durationMs < 20)',
      'const parsed = JSON.parse(out)',
      'assert.ok(parsed.count < 5)',
      "assert.ok(parsed.durationMs >= 600, 'the window was honored')",
      "checkPerfBudget({ file: 'a', name: 'b', ms: parsed.durationMs, budgetMs: 15 })",
      'const raw = /in (\\d+)ms/.exec(out)?.[1]',
      'assert.ok(raw !== undefined)',
      'assert.ok(raw!.length < 6)',
    ].join('\n')
    assert.equal(countBudgetAsserts('fixture.test.ts', src), 0)
  })

  test('leaves lower bounds, deadlines, timeouts, non-literal bounds and the helper call alone', () => {
    const src = [
      'const t0 = Date.now()',
      'const ms = Date.now() - t0',
      'assert.ok(ms >= 600, "the window was honored")',
      'while (Date.now() < t0 + 50) {}',
      'if (Date.now() - t0 > 30_000) throw new Error("poll deadline")',
      'assert.ok(ms < limit)',
      "checkPerfBudget({ file: 'a', name: 'b', ms, budgetMs: 15 })",
      "test('x', { timeout: 5_000 }, () => {})",
      'assert.ok(count < 3)',
      'const backdated = Date.now() - 500',
      'assert.ok(backdated < 2_000_000_000_000)',
    ].join('\n')
    assert.equal(countBudgetAsserts('fixture.test.ts', src), 0)
  })

  test('the tree never grows past the generated baseline (shrinks pass without regenerating)', () => {
    const offenders = scanTree()
    // Migrated files stay at zero. tests/merge-train-coalesce-and-warm-tsc.test.ts left this list when the
    // reported-duration detector landed: its one entry is a `waitedMs < 120 s window` fact (reason is asserted hard),
    // and the baseline caps it at 1.
    for (const migrated of [
      'tests/prove-ts-strip-and-leaf-preflight.test.ts',
      'tests/strict-scope-and-unwired-cache-perf.test.ts',
      'tests/sharded-gate-dynamic-batches.test.ts',
      'tests/priorities-sync.test.ts',
    ])
      assert.equal(offenders[migrated], undefined, `${migrated} asserts a raw wall-clock budget`)
    if (process.env.KOVO_PERF_BUDGET_WRITE_BASELINE === '1') {
      const next: Baseline = {
        description:
          'Generated by KOVO_PERF_BUDGET_WRITE_BASELINE=1 node --test tests/perf-budget-guard.test.ts; ' +
          'shrink-only count of raw wall-clock budget asserts per test file (use tests/helpers/perf-budget.ts).',
        offenders,
      }
      writeFileSync(BASELINE, `${JSON.stringify(next, null, 2)}\n`)
    }
    const baseline = JSON.parse(readFileSync(BASELINE, 'utf8')) as Baseline
    const files = [
      ...new Set([...Object.keys(offenders), ...Object.keys(baseline.offenders)]),
    ].sort()
    const grown = files.filter(f => (offenders[f] ?? 0) > (baseline.offenders[f] ?? 0))
    assert.deepEqual(
      grown.map(f => `${f}: ${offenders[f]} > ${baseline.offenders[f] ?? 0}`),
      [],
      'new wall-clock budget asserts: route them through checkPerfBudget (tests/helpers/perf-budget.ts)',
    )
  })
})
