/**
 * RED-RERUN-HOSTS a: an N/N base reproduction on pool host A is re-run on a second, distinct pool host B before the
 * MAIN_RED lock is written. B reproduces -> lock; B passes every run -> host-specific FLAKY (no lock, host A named);
 * no eligible B -> lock on A's N/N plus MAIN_RED_SECOND_HOST_UNAVAILABLE.
 * Hermetic: a fake pool scheduler behind the real makeRemoteRerunOnBase + classifier + lock writer (<1s).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  type BaseRerun,
  createMainRedClassifier,
  writeMainRedLock,
} from '../scripts/lib/merge-batch-main-red.mts'
import {
  BASE_RERUN_SENTINEL,
  makeRemoteRerunOnBase,
} from '../scripts/lib/merge-batch-remote-rerun.mts'

const X = 'tests/prove-egress-receipt.test.ts'
const CASE = 'settles the egress receipt'
const BASE = 'c'.repeat(40)
const A = 'kovo-worker-2'
const B = 'kovo-worker-3'
const FAIL = `TEST_FAIL ${X}: 1 of 1 test(s) failed: ${CASE}\n${BASE_RERUN_SENTINEL}1\n`
const PASS = `PASS ${X}: 1 test(s)\n${BASE_RERUN_SENTINEL}0\n`

interface Observed {
  readonly host: string
  readonly verdict: BaseRerun
}

/** Classify a gate failing on X with a fake scheduler whose hosts reply with `outOf(host, nth run on host)`. */
async function run(
  t: TestContext,
  hosts: readonly string[],
  outOf: (host: string, n: number) => string,
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-second-host-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const log = join(dir, 'gate.log')
  writeFileSync(
    log,
    `  FAIL ${X} (1 unlisted / 3 cases, 9ms) — boom\n    - [unlisted] ${CASE} (${X}:9:3)\n`,
  )
  const said: string[] = []
  const observed: Observed[] = []
  const calls: string[] = []
  const rerunOnBase = makeRemoteRerunOnBase({
    // The pool picker's order: A first, so the N/N runs all land there (the measured incident).
    pickHosts: async () => hosts,
    exists: () => true,
    say: l => said.push(l),
    observe: o => observed.push({ host: o.host, verdict: o.verdict }),
    // Production `rerunTestsOnBase` with `local` disabled: a scoped pool re-run it cannot place.
    local: async () => ({ kind: 'inconclusive', fault: 'remote', detail: 'local node disabled' }),
    runRemoteJob: async req => {
      calls.push(req.host)
      req.stdout.write(outOf(req.host, calls.filter(h => h === req.host).length))
      return { ok: true, exitCode: 0 }
    },
  })
  const c = createMainRedClassifier({
    repo: dir,
    rerunOnBase,
    say: l => said.push(l),
    isKernelTest: () => false,
    openFlakyTests: () => new Set(),
    rerunChecksOnBase: async () => ({ kind: 'conclusive', value: { failing: new Map() } }),
  })
  const v = await c.classify({ baseSha: BASE, logPath: log })
  // merge-batch.mjs post-landing: lock only what redOn confirms.
  const lock = join(dir, 'main-red.lock')
  const red = c.redOn(BASE)
  if (red.length)
    writeMainRedLock(lock, {
      base: 'main',
      baseSha: BASE,
      tests: red,
      at: new Date().toISOString(),
    })
  return {
    v,
    red,
    said,
    observed,
    calls,
    locked: existsSync(lock) ? readFileSync(lock, 'utf8') : null,
  }
}

test('3/3 on host A plus any same-case failure on host B writes the MAIN_RED lock', async t => {
  const r = await run(t, [A, B], (h, n) => (h === A || n === 2 ? FAIL : PASS))
  assert.deepEqual(r.calls, [A, A, A, B, B], 'B stops once it reproduced')
  assert.equal(r.v.mainRed, true, r.said.join('\n'))
  assert.deepEqual(r.red, [X])
  assert.match(r.locked ?? '', /source=merge_batch_main_red/)
  assert.ok(r.locked?.includes(X), r.locked ?? '')
  assert.ok(r.said.some(l => l.startsWith(`MAIN_RED_CONFIRMED_TWO_HOSTS first=${A} second=${B}`)))
})

test('3/3 on host A and 0/3 on host B is a host-specific FLAKY: no lock, host A recorded', async t => {
  const r = await run(t, [A, B], h => (h === A ? FAIL : PASS))
  assert.deepEqual(r.calls, [A, A, A, B, B, B])
  assert.deepEqual([r.v.mainRed, r.v.flakyOnly, r.red, r.locked], [false, true, [], null])
  assert.deepEqual(
    r.v.flaky.map(h => [h.test, h.fails, h.runs, h.cases]),
    [[X, 3, 6, [CASE]]],
    'ledgered through the existing FLAKY path',
  )
  assert.ok(
    r.said.some(l => l.startsWith(`MAIN_RED_HOST_SPECIFIC_FLAKY first=${A} second=${B}`)),
    r.said.join('\n'),
  )
  // gate-worker-health evidence (observe): every failing run is A's, every passing run B's.
  const failedOn = r.observed.filter(
    o => o.verdict.kind === 'conclusive' && Object.hasOwn(o.verdict.value, X),
  )
  assert.deepEqual([...new Set(failedOn.map(o => o.host))], [A])
  assert.deepEqual(
    [...new Set(r.observed.filter(o => !failedOn.includes(o)).map(o => o.host))],
    [B],
  )
})

test('no second host: lock on host A N/N plus MAIN_RED_SECOND_HOST_UNAVAILABLE', async t => {
  const r = await run(t, [A], () => FAIL)
  assert.deepEqual(r.calls, [A, A, A], 'A is never re-used as the second host')
  assert.equal(r.v.mainRed, true)
  assert.deepEqual(r.red, [X])
  assert.ok(r.locked?.includes(X))
  const line = r.said.find(l => l.startsWith('MAIN_RED_SECOND_HOST_UNAVAILABLE'))
  assert.match(
    line ?? '',
    new RegExp(`first=${A} reason=remote: local node disabled`),
    r.said.join('\n'),
  )
})

test('B failing a different case only does not confirm: host-specific FLAKY, no lock', async t => {
  const other = `TEST_FAIL ${X}: 1 of 1 test(s) failed: another case\n${BASE_RERUN_SENTINEL}1\n`
  const r = await run(t, [A, B], h => (h === A ? FAIL : other))
  assert.deepEqual([r.v.mainRed, r.red, r.locked], [false, [], null])
})
