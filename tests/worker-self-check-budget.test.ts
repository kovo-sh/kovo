/**
 * The worker self-check's test budget holds by the clock, and a selection never quietly does nothing.
 *
 * The incident: a fix enabled a part of the selection that had silently never run, nothing budgeted it, and self-checks
 * went from about a minute to 6-31 minutes. Every case runs the real scripts/worker-self-check.sh in a temp checkout with
 * the real runner and (unless the case is a broken selector) the real selector, over real `node --test` files.
 */
import assert from 'node:assert/strict'
import { readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { selfCheckRuns } from '../scripts/lib/worker-cost.mts'
import { SELF_CHECK_SELECT, selfCheckCheckout } from './helpers/self-check-checkout.ts'

const HUB = 'scripts/lib/hub.mts'
const VALUE = 'export const hub = 1\n'
const TIMINGS = 'scripts/fast-test-timings.json'
/** Every listed suite is expected to take 1 ms: the estimate alone never defers one. */
const estimates = (tests: readonly string[]) =>
  JSON.stringify({ files: Object.fromEntries(tests.map(t => [t, 1])) })
const names = (n: number, stem: string) =>
  Array.from({ length: n }, (_, i) => `tests/${stem}-${i}.test.ts`)
/** A suite importing the hub that takes `ms` and logs `<start> <end>` to $SPANS when set. */
const suite = (ms: number, head = "import '../scripts/lib/hub.mts'") =>
  `${head}\nimport { appendFileSync } from 'node:fs'\nimport test from 'node:test'\n` +
  `test('t', async () => {\n  const start = Date.now()\n  await new Promise(r => setTimeout(r, ${ms}))\n` +
  `  if (process.env.SPANS) appendFileSync(process.env.SPANS, start + ' ' + Date.now() + '\\n')\n})\n`
const all = (tests: readonly string[], body: string) =>
  Object.fromEntries(tests.map(t => [t, body]))

const COST =
  /^worker-self-check: COST wall_s=(\d+) cpu_s=(\d+\.\d) tests_run=(\d+) tests_deferred=(\d+) tests_chosen=(\d+) status=(\w+)$/m
function cost(out: string) {
  const m = COST.exec(out)
  assert.ok(m, out)
  const [wall, cpu, run, deferred, chosen] = m.slice(1, 6).map(Number) as number[]
  // The dispatcher's own reader sees the same run.
  const read = { cpuSec: cpu!, tests: run!, deferred: deferred! }
  assert.deepEqual(selfCheckRuns(out), [{ wallSec: wall!, cost: read }])
  return { chosen: chosen!, run: run!, deferred: deferred!, wall: wall!, cpu: cpu!, status: m[6] }
}
const deferredList = (out: string) =>
  [...out.matchAll(/^ {3}- (tests\/\S+)$/gm)].map(m => m[1]!).sort()

test('a selection estimated inside the budget that really runs far past it stops early and lists the rest', t => {
  const tests = names(12, 'slow')
  const c = selfCheckCheckout(t, {
    [HUB]: VALUE,
    ...all(tests, suite(400)),
    [TIMINGS]: estimates(tests),
  })
  c.put(HUB, 'export const hub = 2\n')
  const { status, out } = c.selfCheck({ KOVO_SELF_CHECK_TEST_BUDGET_MS: '900' })
  assert.equal(status, 0, out)
  const k = cost(out)
  assert.equal(k.chosen, 12, 'the estimate chose them all')
  assert.ok(k.run >= 1 && k.run <= 3, out)
  assert.equal(k.run + k.deferred, 12)
  assert.equal(k.status, 'OK')
  assert.ok(k.cpu > 0, 'the CPU of the child processes is counted')
  assert.match(
    out,
    new RegExp(`^DEFERRED ${k.deferred} test file\\(s\\) to the pre-enqueue check: NOT run`, 'm'),
  )
  const ran = tests.filter(f => !deferredList(out).includes(f))
  assert.equal(ran.length, k.run, 'every test that did not run is named')
  assert.match(out, /worker-self-check: COST .*\nworker-self-check: OK in \d+s\s*$/)
})

test('must-run tests all run when the budget is already spent; a failing one still fails the check', t => {
  const near = names(3, 'near')
  const [changed, own, others] = [
    'tests/changed.test.ts',
    'tests/own.test.ts',
    'tests/others.test.ts',
  ]
  const tests = [...near, changed, own, others]
  const c = selfCheckCheckout(t, {
    [HUB]: VALUE,
    ...all(tests, suite(50)),
    [others]: `${suite(50)}test('broken', () => { throw new Error('x') })\n`,
    [TIMINGS]: JSON.stringify({ files: Object.fromEntries(tests.map(f => [f, 0])) }),
  })
  c.put(HUB, 'export const hub = 2\n')
  c.put(changed, suite(60))
  const history = { overlap: [own], recent: [others], recentOnce: [], unreadable: 0 }
  const { status, out } = c.selfCheck({
    KOVO_SELF_CHECK_TEST_BUDGET_MS: '1',
    KOVO_WORKER_GATE_FAILURES: JSON.stringify(history),
  })
  assert.equal(status, 1, out)
  const { chosen, run, deferred } = cost(out)
  assert.deepEqual([chosen, run, deferred], [6, 3, 3], out)
  assert.match(out, /FAILED_TEST_FILES=1\n {3}- tests\/others\.test\.ts$/m)
  const section = out.slice(out.indexOf('DEFERRED 3'), out.indexOf('\n-- tests/others.test.ts'))
  assert.deepEqual(deferredList(section), near)
})

test('a selector error, an unclassified test and an empty selection for a reachable change each fail', t => {
  const [only] = names(1, 'only')
  const c = selfCheckCheckout(t, {
    [HUB]: "import './leaf.mts'\n",
    'scripts/lib/leaf.mts': VALUE,
    [only!]: suite(1),
  })
  c.put('scripts/lib/leaf.mts', 'export const hub = 2\n')
  const base = { reason: 'stub', deferredTests: [], budgetMs: 1000, jobs: 1, classByTest: {} }
  const cases: [object, RegExp][] = [
    [
      { ...base, mode: 'error', reason: 'graph broke', selectedTests: [] },
      /selection error: graph broke/,
    ],
    [{ ...base, mode: 'scoped', selectedTests: [only] }, /tests\/only-0\.test\.ts has no class/],
    [
      { ...base, mode: 'skip', selectedTests: [] },
      /selector returned no tests, but fast tests reach 1 changed file\(s\): scripts\/lib\/leaf\.mts/,
    ],
  ]
  for (const [selection, message] of cases) {
    c.put(SELF_CHECK_SELECT, `console.log(${JSON.stringify(JSON.stringify(selection))})\n`)
    const { status, out } = c.selfCheck()
    assert.equal(status, 1, out)
    assert.match(out, message)
    assert.match(out, /FAILED_STEPS=changed \/ impacted tests$/m)
    assert.match(
      out,
      /^worker-self-check: COST .* tests_run=unknown tests_deferred=unknown tests_chosen=unknown status=FAILED$/m,
    )
  }
})

test('an empty selection passes for a docs-only change and for code no fast test reaches', t => {
  const [only] = names(1, 'only')
  const c = selfCheckCheckout(t, { [HUB]: VALUE, [only!]: suite(1) })
  for (const rel of ['docs/guide.md', 'scripts/lib/orphan.mts']) {
    c.put(rel, 'export {}\n')
    const { status, out } = c.selfCheck()
    assert.equal(status, 0, out)
    assert.match(out, /^no impacted fast tests$/m)
    const { chosen, run, deferred } = cost(out)
    assert.deepEqual([chosen, run, deferred], [0, 0, 0])
  }
})

test('a change that only deletes a file still runs the tests that import it', t => {
  const [only] = names(1, 'only')
  const c = selfCheckCheckout(t, { [HUB]: VALUE, [only!]: suite(1) })
  rmSync(join(c.wt, HUB))
  const { status, out } = c.selfCheck()
  assert.equal(status, 1, out)
  assert.match(out, /FAILED_TEST_FILES=1\n {3}- tests\/only-0\.test\.ts$/m)
})

test('replay: a hub change with thousands of affected tests ends within the budget plus the longest test', t => {
  // Direct path observers of the hub: the selector chooses every one, whatever its budget.
  const tests = names(3000, 'observer')
  const observer = suite(200, `export const hub = ${JSON.stringify(HUB)}`)
  const c = selfCheckCheckout(t, {
    [HUB]: VALUE,
    ...all(tests, observer),
    [TIMINGS]: estimates(tests),
  })
  c.put(HUB, 'export const hub = 2\n')
  const spans = join(c.dir, 'spans')
  const budgetMs = 1500
  const { status, out } = c.selfCheck({
    KOVO_SELF_CHECK_TEST_BUDGET_MS: String(budgetMs),
    KOVO_FAST_TEST_JOBS: '4',
    SPANS: spans,
  })
  assert.equal(status, 0, out.slice(-3000))
  const k = cost(out)
  assert.equal(k.chosen, 3000)
  assert.equal(k.run + k.deferred, 3000)
  const rows = readFileSync(spans, 'utf8').trim().split('\n')
  const at = rows.map(l => l.split(' ').map(Number) as [number, number])
  assert.equal(at.length, k.run, 'the cost line counts exactly the tests that ran')
  const first = Math.min(...at.map(([start]) => start))
  const last = Math.max(...at.map(([, end]) => end))
  const longest = Math.max(...at.map(([start, end]) => end - start))
  // The spans exclude process start-up; the slack covers it on a loaded host. All 3000 would take 150 s or more.
  assert.ok(last - first <= budgetMs + longest + 10_000, `${last - first}ms`)
})
