/**
 * The worker self-check's test budget holds by the clock, and a selection never quietly does nothing.
 *
 * The incident: a fix enabled a part of the selection that had silently never run, nothing budgeted it, and self-checks
 * went from about a minute to 6-31 minutes. Every case runs the real scripts/worker-self-check.sh in a temp checkout with
 * the real runner and (unless the case is a broken selector) the real selector, over real `node --test` files.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import {
  appendFileSync,
  existsSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { SELF_CHECK_SELECT, selfCheckCheckout } from './helpers/self-check-checkout.ts'
import { sessionChannel } from './helpers/session-channel.ts'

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

test('a change of more paths than one argument can hold still selects and runs its tests', t => {
  const [only] = names(1, 'reached')
  const data = Array.from(
    { length: 1700 },
    (_, i) => `tests/data/${'deleted-case-'.repeat(6)}${i}.json`,
  )
  assert.ok(data.join(',').length > 128 * 1024, 'Linux refuses a longer argument')
  const c = selfCheckCheckout(t, { [HUB]: VALUE, [only!]: suite(1), ...all(data, '{}') })
  c.put(HUB, 'export const hub = 2\n')
  rmSync(join(c.wt, 'tests/data'), { recursive: true })
  const { status, out } = c.selfCheck()
  assert.equal(status, 0, out)
  assert.deepEqual([cost(out).chosen, cost(out).run], [1, 1], out)
})

test('must-run tests all run when the budget is already spent; a failing one still fails the check', t => {
  const near = names(3, 'near')
  const [changed, own, broken] = [
    'tests/changed.test.ts',
    'tests/own.test.ts',
    'tests/broken.test.ts',
  ]
  const tests = [...near, changed, own, broken]
  const c = selfCheckCheckout(t, {
    [HUB]: VALUE,
    ...all(tests, suite(50)),
    [broken]: `${suite(50)}test('broken', () => { throw new Error('x') })\n`,
    [TIMINGS]: JSON.stringify({ files: Object.fromEntries(tests.map(f => [f, 0])) }),
  })
  c.put(HUB, 'export const hub = 2\n')
  c.put(changed, suite(60))
  const history = { overlap: [own, broken], recent: [], recentOnce: [], unreadable: 0 }
  const { status, out } = c.selfCheck({
    KOVO_SELF_CHECK_TEST_BUDGET_MS: '1',
    KOVO_WORKER_GATE_FAILURES: JSON.stringify(history),
  })
  assert.equal(status, 1, out)
  const { chosen, run, deferred } = cost(out)
  assert.deepEqual([chosen, run, deferred], [6, 3, 3], out)
  assert.match(out, /FAILED_TEST_FILES=1\n {3}- tests\/broken\.test\.ts$/m)
  const section = out.slice(out.indexOf('DEFERRED 3'), out.indexOf('\n-- tests/broken.test.ts'))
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

const CHANGED = 'tests/changed.test.ts'
const MACHINE = 'mac-a'

/**
 * A self-check whose session has a channel. The test plays the machine: it writes the answer lines. The one must-run test
 * ends only after `go`, and until then (one job) nothing else starts here.
 */
async function withMachine(
  t: TestContext,
  near: readonly string[],
  budgetMs: number,
  bodies: Readonly<Record<string, string>> = {},
) {
  const tests = [...near, CHANGED]
  const c = selfCheckCheckout(t, {
    [HUB]: VALUE,
    ...all(tests, suite(1)),
    ...bodies,
    // No estimate defers a test: only the clock does.
    [TIMINGS]: JSON.stringify({ files: Object.fromEntries(tests.map(f => [f, 0])) }),
  })
  const go = join(c.dir, 'go')
  c.put(HUB, 'export const hub = 2\n')
  c.put(
    CHANGED,
    `import { existsSync } from 'node:fs'\nimport test from 'node:test'\ntest('t', async () => {\n` +
      `  while (!existsSync(${JSON.stringify(go)})) await new Promise(r => setTimeout(r, 20))\n})\n`,
  )
  const channel = sessionChannel(t, c.wt)
  const spans = join(c.dir, 'spans')
  const run = c.startSelfCheck({ KOVO_SELF_CHECK_TEST_BUDGET_MS: String(budgetMs), SPANS: spans })
  const closed = once(run.child, 'close')
  const until = async (what: string, ready: () => boolean) => {
    while (!ready()) {
      assert.ok(!t.signal.aborted && run.child.exitCode === null, `no ${what}:\n${run.output()}`)
      await delay(20)
    }
  }
  await until('request', () => channel.requests.length > 0)
  const files = channel.requests[0]?.files ?? []
  assert.deepEqual([...files].sort(), [...near].sort(), 'only budgeted files')
  channel.answer({ kind: 'taken', node: MACHINE, files })
  await until('taken run', () => run.output().includes(`${MACHINE} took the run`))
  return {
    answer: channel.answer,
    until,
    output: run.output,
    go: () => writeFileSync(go, ''),
    end: async () => {
      const [status] = (await closed) as [number | null]
      assert.deepEqual(channel.left(), [], 'the request is withdrawn')
      const ranHere = existsSync(spans) ? readFileSync(spans, 'utf8').trim().split('\n').length : 0
      const out = run.output()
      return { status, out, k: cost(out), ranHere }
    },
  }
}

test('files a machine proves after the budget is spent count as run; what it left open is deferred', async t => {
  const near = names(4, 'near')
  const m = await withMachine(t, near, 1)
  await delay(50) // the budget is long spent, and the must-run test still runs
  m.answer(
    { kind: 'proven', files: near.slice(2) },
    { kind: 'open', files: [{ file: near[0]!, reason: `failed on ${MACHINE}: boom` }] },
  )
  await m.until('verdict', () => m.output().includes(`no verdict: ${near[0]} (failed on`))
  m.go()
  const { status, out, k, ranHere } = await m.end()
  assert.equal(status, 0, out)
  assert.deepEqual([k.chosen, k.run, k.deferred], [5, 3, 2], out)
  assert.equal(ranHere, 0, 'no budgeted test started here past the budget')
  assert.deepEqual(deferredList(out), near.slice(0, 2))
  assert.match(out, new RegExp(`^ran 1 here, 2 on ${MACHINE}$`, 'm'))
})

test('a file that is red on a machine fails the self-check only when it is red here too', async t => {
  const near = names(4, 'near')
  const [green, red] = [near[0]!, near[1]!]
  const m = await withMachine(t, near, 600_000, {
    [red]: `${suite(1)}test('broken', () => { throw new Error('broken here') })\n`,
  })
  m.answer(
    { kind: 'proven', files: near.slice(2) },
    { kind: 'open', files: [green, red].map(file => ({ file, reason: 'failed there' })) },
    { kind: 'end' },
  )
  await m.until('verdict', () => m.output().includes(`runs here again: ${red} (failed there)`))
  m.go()
  const { status, out, k, ranHere } = await m.end()
  assert.equal(status, 1, out)
  assert.deepEqual([k.chosen, k.run, k.deferred], [5, 5, 0], out)
  assert.equal(ranHere, 2)
  assert.match(out, /FAILED_TEST_FILES=1\n {3}- tests\/near-1\.test\.ts$/m)
  assert.match(out, /\n-- tests\/near-1\.test\.ts\n[^]*broken here/)
})

test(
  'a machine that takes the files and stays silent holds up nothing',
  { concurrency: 2 },
  async t => {
    const near = names(3, 'near')
    await Promise.all([
      t.test('inside the budget every file runs here', async t => {
        const m = await withMachine(t, near, 600_000)
        m.go()
        const { status, out, k, ranHere } = await m.end()
        assert.equal(status, 0, out)
        assert.deepEqual([k.run, k.deferred, ranHere], [4, 0, 3], out)
      }),
      t.test('past the budget the check ends with the last run here', async t => {
        const m = await withMachine(t, near, 1)
        m.go()
        const { status, out, k, ranHere } = await m.end()
        assert.equal(status, 0, out)
        assert.deepEqual([k.run, k.deferred, ranHere], [1, 3, 0], out)
        assert.deepEqual(deferredList(out), near)
      }),
    ])
  },
)
