/**
 * Every flake-ledger row carries one required host block (scripts/lib/flake-ledger-sink.mts FlakeRowHost): the host
 * name, its pool node, its cores, load1 when the failure was seen, and the failing child's slot wait / slots held / slot total from
 * the real pid-claim slot pool (scripts/run-fast-tests.mjs createTestSlotPool). A shard-harvested row keeps the
 * shard's block; a row written before the block existed is skipped explicitly, never crashed on.
 * A row also carries the `cause` of its failing runs: a test that only ever timed out starts no fix worker
 * (`load_only`); one failure or an unknown cause does (flaky-test-dispatch.mts). A file that stays failed prints the
 * same typed cause into the gate log (`GATE_FILE_FAIL_CAUSE`), which the sharded gate's last try reads. Hermetic, < 10s.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { availableParallelism, hostname, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'

import { retryContendedTimeouts } from '../scripts/lib/contended-timeout-retry.mts'
import {
  type ChildSlotSample,
  type FlakeCause,
  type FlakeRowHost,
  formatFailCause,
  poolNodeOf,
  readFlakeRowHost,
  recordShardFlakeRows,
  sampleFlakeRowHost,
  timeoutCausedFiles,
  writeFlakeRows,
} from '../scripts/lib/flake-ledger-sink.mts'
import { sweepFlakeRecurrence } from '../scripts/lib/flaky-flake-recurrence.mts'
import { type FlakyDispatchDeps, handleFlakyRows } from '../scripts/lib/flaky-test-dispatch.mts'
import {
  appendFlakyRows,
  collectFlakyStatus,
  flakyLedgerPath,
  flakyStatusLines,
  readFlakyRows,
} from '../scripts/lib/flaky-test-ledger.mts'
import { flakyMergeBatchSandbox } from './helpers/flaky-merge-batch-sandbox.ts'

interface SlotLease extends ChildSlotSample {
  release(): number
}
const fast = (await import('../scripts/run-fast-tests.mjs' as string)) as {
  createTestSlotPool(o: { dir: string; slots: number }): {
    acquire(weight?: number): Promise<SlotLease>
    releaseAll(): void
  }
  flakeLedgerEntries(
    flaky: { file: string; reason: string; first: unknown }[],
    o: { sha: string; now?: () => Date },
  ): { reason: string; cause: FlakeCause; host: FlakeRowHost }[]
  isTimeoutFlakeRow(row: unknown): boolean
}

const HOST_KEYS = ['cores', 'load1', 'name', 'node', 'slotWaitMs', 'slotsHeld', 'slotsTotal']

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-flake-host-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const readRows = (path: string): Record<string, unknown>[] =>
  existsSync(path)
    ? readFileSync(path, 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l) as Record<string, unknown>)
    : []

/** A child that waited for a full 2-slot pool: the real lease's wait / held / total, sampled when it finished. */
async function waitedChildHost(t: TestContext): Promise<FlakeRowHost> {
  const pool = fast.createTestSlotPool({ dir: join(tempDir(t), 'test-slots'), slots: 2 })
  t.after(() => pool.releaseAll())
  const blocker = await pool.acquire(2)
  setTimeout(() => blocker.release(), 40)
  const lease = await pool.acquire(1)
  const host = sampleFlakeRowHost(lease)
  lease.release()
  return host
}

test('a timeout flake row carries every host field from the real slot pool', async t => {
  const host = await waitedChildHost(t)
  const rows = fast.flakeLedgerEntries(
    [
      {
        file: 'tests/slow.test.ts',
        reason: '<timeout> — TIMEOUT (>55s)',
        first: { ok: false, host },
      },
    ],
    { sha: 'abc1234' },
  )
  assert.equal(rows.length, 1)
  const row = rows[0]!
  assert.equal(fast.isTimeoutFlakeRow(row), true)
  assert.equal(
    row.reason,
    'contention_fail_isolated_pass: <timeout> — TIMEOUT (>55s)',
    'reason text unchanged',
  )
  assert.deepEqual(Object.keys(row.host).sort(), HOST_KEYS)
  assert.equal(row.host.name, hostname())
  assert.equal(row.host.cores, availableParallelism())
  assert.ok(Number.isFinite(row.host.load1) && row.host.load1 >= 0)
  assert.ok(row.host.slotWaitMs >= 30, `waited for the blocker's release: ${row.host.slotWaitMs}`)
  assert.deepEqual([row.host.slotsHeld, row.host.slotsTotal], [1, 2])
  assert.deepEqual(readFlakeRowHost(row), row.host)

  const ledger = join(tempDir(t), 'flake-ledger.jsonl')
  assert.equal(writeFlakeRows({ kind: 'file', path: ledger }, rows, () => {}).written, 1)
  assert.deepEqual(readRows(ledger)[0]!.host, row.host)

  assert.throws(
    () =>
      fast.flakeLedgerEntries([{ file: 'tests/x.test.ts', reason: 'r', first: { ok: false } }], {
        sha: 'a',
      }),
    /no host block/,
  )
})

/** `reason` texts copied verbatim from real `flake-ledger.jsonl` rows. */
const REAL_REASONS: readonly { readonly timeout: boolean; readonly reason: string }[] = [
  {
    timeout: true,
    reason:
      'contention_fail_isolated_pass: DJ-PROVE S4 shard 8 / 24: every FP corpus fixture x every applicable ' +
      'universal candidate:… — test did not finish before its parent and was cancelled',
  },
  {
    timeout: true,
    reason:
      'contention_fail_isolated_pass: quirk matrix shard query-oob (real seam, zero LLM) > plans a certified ' +
      'pairwise covering … — test did not finish before its parent and was cancelled',
  },
  { timeout: true, reason: 'contention_fail_isolated_pass: <timeout> — TIMEOUT (>55s)' },
  {
    timeout: true,
    reason:
      'contention_fail_isolated_pass: extended recall-killer mutators (loopback, untouched kernel) > every ' +
      'extended mutator fir… — test timed out after 25000ms',
  },
  {
    timeout: false,
    reason:
      'contention_fail_isolated_pass: clean-twin traps: vacuous 500 -> twin_held_unpinned, hung route -> timeout, ' +
      'negative cont… — Expected values to be strictly deep-equal: + actual - expected [',
  },
]

test('timeout flake rows: wall cap, case timeout and cancelled by parent count; an assertion does not', () => {
  for (const { timeout, reason } of REAL_REASONS)
    assert.equal(fast.isTimeoutFlakeRow({ reason }), timeout, reason)
  const cancelled = REAL_REASONS[0]!.reason.replace('contention_fail_isolated_pass: ', '')
  assert.equal(fast.isTimeoutFlakeRow({ reason: cancelled }), false, 'not an isolated-retry pass')
})

test('a cleared contended timeout ledgers its first run host block', async t => {
  const host = await waitedChildHost(t)
  const ledger = join(tempDir(t), 'flake-ledger.jsonl')
  const first = {
    file: 'tests/t.test.ts',
    ok: false,
    ms: 55_000,
    unlistedFailures: [{ failureType: 'timeout' }],
    host,
  }
  const out = await retryContendedTimeouts([first], {
    enabled: true,
    isolated: new Set(),
    load: {
      host: 'h',
      node: 'kovo-worker-7',
      loadavg1m: 0,
      cores: 32,
      slotWaitMs: 0,
      loadShare: 0,
    },
    rerun: async file => ({ file, ok: true, ms: 900, unlistedFailures: [], host }),
    nowMs: () => 0,
    nowIso: () => '2026-12-18T00:00:00.000Z',
    ledger: { kind: 'file', path: ledger },
    write: () => {},
  })
  assert.equal(out.kind, 'cleared')
  const rows = readRows(ledger)
  assert.equal(rows[0]!.kind, 'contention_flake')
  assert.deepEqual(rows[0]!.host, host)
})

test('a shard-harvested row keeps the shard host; a row without a host block is skipped explicitly', t => {
  const shardHost: FlakeRowHost = {
    name: 'shard-node-7',
    node: 'kovo-worker-7',
    cores: 16,
    load1: 22.5,
    slotWaitMs: 6100,
    slotsHeld: 12,
    slotsTotal: 12,
  }
  const lines: string[] = []
  const row = {
    ts: '2026-12-18T00:00:00.000Z',
    sha: 'abc1234',
    file: 'tests/r.test.ts',
    reason: 'x',
    host: shardHost,
  }
  writeFlakeRows({ kind: 'shard_log' }, [row], l => lines.push(l))
  lines.push(
    `FLAKE_LEDGER_ROW ${JSON.stringify({ file: 'tests/old.test.ts', reason: 'pre-host row' })}`,
  )
  assert.equal(readFlakeRowHost({ file: 'tests/old.test.ts' }), null)

  const ledger = join(tempDir(t), 'flake-ledger.jsonl')
  const said: string[] = []
  recordShardFlakeRows(`${lines.join('\n')}\n`, { KOVO_FLAKE_LEDGER: ledger }, l => said.push(l))
  const rows = readRows(ledger)
  assert.equal(rows.length, 1)
  assert.deepEqual(rows[0]!.host, shardHost, 'never overwritten with the coordinator host')
  assert.notEqual((rows[0]!.host as FlakeRowHost).name, hostname())
  assert.ok(said.includes('FLAKE_LEDGER_NO_HOST source=shard-log skipped=1'), said.join('\n'))
})

test('a row names the pool node its run was placed on, and says unknown when nothing did', () => {
  assert.equal(poolNodeOf({ KOVO_POOL_NODE: 'kovo-worker-2' }), 'kovo-worker-2')
  assert.equal(poolNodeOf({}), 'unknown')
  const host = sampleFlakeRowHost({ slotWaitMs: 0, slotsHeld: 1, slotsTotal: 2 })
  assert.equal(host.node, poolNodeOf(process.env))
  const { node: _node, ...before } = host
  assert.deepEqual(
    readFlakeRowHost({ host: before }),
    { ...before, node: 'unknown' },
    'an old row still counts',
  )
})

test("a row's cause is read from the failing cases of every failing run, never from the reason text", () => {
  const host = sampleFlakeRowHost({ slotWaitMs: 0, slotsHeld: 1, slotsTotal: 2 })
  const failed = (...types: string[]) => types.map(failureType => ({ failureType }))
  const cases: readonly [string, FlakeCause, object][] = [
    ['wall-cap kill', 'timeout', { unlistedFailures: failed('timeout') }],
    [
      'case time limit and its cancelled children',
      'timeout',
      { unlistedFailures: failed('cancelledByParent', 'testTimeoutFailure') },
    ],
    ['assertion', 'failure', { unlistedFailures: failed('testCodeFailure') }],
    ['crash', 'failure', { unlistedFailures: failed('processError') }],
    [
      'assertion before the kill',
      'failure',
      { unlistedFailures: failed('timeout', 'testCodeFailure') },
    ],
    [
      'warm run asserted, isolated run timed out',
      'failure',
      { unlistedFailures: failed('timeout'), warmFailures: failed('testCodeFailure') },
    ],
    [
      'both runs timed out',
      'timeout',
      { unlistedFailures: failed('timeout'), warmFailures: failed('testTimeoutFailure') },
    ],
    ['only cancelled children', 'unknown', { unlistedFailures: failed('cancelledByParent') }],
    ['no case list', 'unknown', {}],
  ]
  for (const [name, cause, first] of cases) {
    const reason = 'x — test timed out after 25000ms'
    const flaky = [{ file: 'tests/a.test.ts', reason, first: { ok: false, host, ...first } }]
    assert.equal(fast.flakeLedgerEntries(flaky, { sha: 'abc1234' })[0]!.cause, cause, name)
  }
})

test('GATE_FILE_FAIL_CAUSE: a timeout file is one whose every run and every line says so', () => {
  const failed = (...types: string[]) => types.map(failureType => ({ failureType }))
  const [A, B, C] = ['a', 'b', 'c'].map(n => `tests/${n}.test.ts`) as [string, string, string]
  const lines = [
    formatFailCause(A, [failed('timeout'), failed('cancelledByParent', 'testTimeoutFailure')]),
    formatFailCause(B, [failed('timeout'), failed('testCodeFailure')]),
    formatFailCause(C, [failed('timeout'), undefined]), // its re-run threw
  ]
  assert.deepEqual([...timeoutCausedFiles(lines.join('\n'))], [A])
  assert.deepEqual([...timeoutCausedFiles(`   | ${lines[0]}`)], [], 'a phase tail is no evidence')
  assert.deepEqual([...timeoutCausedFiles([...lines, lines[1]!.replace(B, A)].join('\n'))], [])
  assert.deepEqual([...timeoutCausedFiles([...lines, 'GATE_FILE_FAIL_CAUSE {"fi'].join('\n'))], [])
})

test('the real runner: a re-run that asserts after a timeout is no timeout, though its FAIL row reads as one', t => {
  const dir = tempDir(t)
  const tests = join(dir, 'tests')
  mkdirSync(tests)
  const head = `// @isolated: its own process, so both files overlap\nimport { test } from 'node:test'\n`
  const hang = `await new Promise(r => setTimeout(r, 60_000))`
  const mark = JSON.stringify(join(dir, 'ran'))
  writeFileSync(
    join(tests, 'hangs.test.ts'),
    `${head}test('t', { timeout: 900 }, async () => { ${hang} })\n`,
  )
  writeFileSync(
    join(tests, 'then-asserts.test.ts'),
    `import { existsSync, writeFileSync } from 'node:fs'\n${head}test('t', { timeout: 900 }, async () => {
  if (existsSync(${mark})) throw new Error('broken')
  writeFileSync(${mark}, '')
  ${hang}
})\n`,
  )
  const quarantine = join(dir, 'QUARANTINE.json')
  writeFileSync(quarantine, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
  const args = ['--suites-only', '--jobs', '2', '--tests-dir', tests, '--quarantine', quarantine]
  const r = spawnSync('bash', ['scripts/run-fast-tests.sh', ...args], {
    encoding: 'utf8',
    env: {
      ...process.env,
      KOVO_FAST_TEST_TIMINGS: '0',
      KOVO_FAST_TEST_COMPILE_CACHE: '0',
      KOVO_CACHE_DIR: join(dir, 'cache'),
      KOVO_FLAKE_LEDGER: join(dir, 'flake-ledger.jsonl'),
      KOVO_NO_FLAKE_RETRY: '0',
    },
  })
  assert.equal(r.status, 1, r.stdout + r.stderr)
  for (const f of ['hangs', 'then-asserts'])
    assert.match(r.stdout, new RegExp(`FAIL tests/${f}\\.test\\.ts .* timed out after 900ms`))
  assert.deepEqual([...timeoutCausedFiles(r.stdout)], ['tests/hangs.test.ts'])
  assert.match(r.stdout, /^GATE_FILE_FAIL_CAUSE .*then-asserts\.test\.ts","cause":"failure"}$/m)
})

const SLOW = 'tests/slow.test.ts'
/** One FLAKY_PASS entry of `SLOW`; no `cause` is a row from before the field. */
type Pass = { readonly sha: string; readonly ts: string; readonly cause?: FlakeCause }
const at = (hour: number) => `2026-12-29T${String(hour).padStart(2, '0')}:00:00.000Z`
const pass = (sha: string, hour: number, cause?: FlakeCause): Pass => ({
  sha: sha.repeat(8),
  ts: at(hour),
  ...(cause && { cause }),
})

/** A state dir whose merge-batch flake sweep runs over a real ledger; the spawned fix dispatcher is the live test runner. */
function flakeState(t: TestContext) {
  const dir = tempDir(t)
  const said: string[] = []
  let spawned = 0
  const deps: FlakyDispatchDeps = {
    env: { PATH: process.env.PATH, TMPDIR: dir },
    spawn: (() => {
      spawned += 1
      return Object.assign(new EventEmitter(), { pid: process.ppid, unref: () => {} })
    }) as unknown as FlakyDispatchDeps['spawn'],
    say: l => said.push(l),
    now: () => new Date(at(20)),
    isAlive: () => true,
    headroom: async wanted => ({ slots: wanted, reason: '' }),
  }
  /** The FLAKY_PASS rows of more gates, then one sweep: what it did about each test, and the workers it started. */
  const sweep = async (...rows: Pass[]) => {
    const text = rows.map(r => `${JSON.stringify({ file: SLOW, reason: 'r', ...r })}\n`).join('')
    writeFileSync(join(dir, 'flake-ledger.jsonl'), text, { flag: 'a' })
    spawned = 0
    said.length = 0
    const fresh = sweepFlakeRecurrence(dir, { queueDir: dir, now: deps.now(), say: deps.say })
    const out = await handleFlakyRows({ repo: dir, stateDir: dir, baseSha: 'main' }, fresh, deps)
    return { actions: out.map(o => o.action), spawned }
  }
  const fixLanded = (hour: number) =>
    appendFlakyRows(dir, [
      { kind: 'flaky_fix_landed', test: SLOW, stream: 'fix-flaky-slow', sha: 'f', ts: at(hour) },
    ])
  const kinds = () => readFlakyRows(dir).map(r => r.kind)
  const status = () => flakyStatusLines(collectFlakyStatus(dir)).join('\n')
  return { dir, said, sweep, fixLanded, kinds, status }
}

test('a test that only timed out starts no fix worker; its first failure does, on a ledgered commit too', async t => {
  const f = flakeState(t)
  const LOAD_ONLY = { actions: ['load_only'], spawned: 0 }
  assert.deepEqual(await f.sweep(pass('a', 1, 'timeout'), pass('b', 2, 'timeout')), LOAD_ONLY)
  assert.ok(f.said.includes(`FLAKY_LOAD_ONLY test=${SLOW} rows=2`), f.said.join('\n'))
  assert.deepEqual(f.kinds(), ['flaky_test', 'flaky_test'], 'ledgered as before, never deferred')
  assert.match(f.status(), new RegExp(`${SLOW} x2 .* owner=load_only$`, 'm'))
  assert.deepEqual(await f.sweep(), { actions: [], spawned: 0 }, 'nothing is retried')
  assert.deepEqual(await f.sweep(pass('b', 3, 'timeout')), { actions: [], spawned: 0 })
  assert.deepEqual(await f.sweep(pass('c', 4, 'timeout')), LOAD_ONLY)

  assert.deepEqual(await f.sweep(pass('b', 5, 'failure')), { actions: ['dispatch'], spawned: 1 })
  assert.match(f.status(), /owner=fix-flaky-slow$/m)
  assert.deepEqual(await f.sweep(pass('b', 6, 'failure')), { actions: [], spawned: 0 })
})

test('a failure or an unknown cause among timeouts starts the fix worker', async t => {
  const rows: readonly [string, Pass][] = [
    ['failure', pass('b', 2, 'failure')],
    ['unknown', pass('b', 2, 'unknown')],
    ['a row from before the field', pass('b', 2)],
  ]
  for (const [name, row] of rows) {
    const f = flakeState(t)
    const got = await f.sweep(pass('a', 1, 'timeout'), row, pass('c', 3, 'timeout'))
    assert.deepEqual(got, { actions: ['dispatch'], spawned: 1 }, name)
  }
})

test('ledger rows from before the field neither start nor stop a worker beside rows with a cause', async t => {
  const f = flakeState(t)
  const old = { kind: 'flaky_test', id: 'old', test: SLOW, cases: [], baseSha: 'd', fails: 1 }
  const legacy = { ...old, runs: 2, log: '', quarantine: 'none:gate-passed', ts: at(0) }
  writeFileSync(flakyLedgerPath(f.dir), `${JSON.stringify(legacy)}\n`)
  const [parsed] = readFlakyRows(f.dir)
  assert.equal(parsed?.kind === 'flaky_test' ? parsed.cause : parsed?.kind, null)
  const got = await f.sweep(pass('a', 1, 'timeout'), pass('b', 2, 'timeout'))
  assert.deepEqual(got, { actions: ['load_only'], spawned: 0 })
  const next = await f.sweep(pass('c', 3, 'failure'))
  assert.deepEqual(next, { actions: ['dispatch'], spawned: 1 })
})

test('a landed fix resets the window: later timeouts are load only, a later failure is structural', async t => {
  const f = flakeState(t)
  await f.sweep(pass('a', 1, 'failure'), pass('b', 2, 'failure'))
  f.fixLanded(21)
  assert.deepEqual(await f.sweep(pass('c', 22, 'timeout'), pass('d', 22, 'timeout')), {
    actions: ['load_only'],
    spawned: 0,
  })
  assert.ok(f.said.includes(`FLAKY_LOAD_ONLY test=${SLOW} rows=2`), f.said.join('\n'))
  assert.match(f.status(), /owner=load_only fix_landed=f$/m)
  assert.deepEqual(await f.sweep(pass('e', 23, 'failure')), { actions: ['structural'], spawned: 0 })
  assert.match(f.status(), /owner=fix-flaky-slow fix_landed=f STRUCTURAL$/m)
  assert.deepEqual(await f.sweep(pass('1', 23, 'timeout')), {
    actions: ['structural_open'],
    spawned: 0,
  })
})

test('merge-batch and --status: a timeout-only flake stays without a worker', t => {
  const s = flakyMergeBatchSandbox(t, { availGb: 32 })
  s.seed(SLOW, ['a'.repeat(40), 'b'.repeat(40)], { cause: 'timeout' })
  assert.match(s.mergeBatch(), new RegExp(`FLAKY_LOAD_ONLY test=${SLOW} rows=2`))
  assert.equal(s.dispatched().length, 0)
  assert.match(s.status(), new RegExp(`${SLOW} x2 .* owner=load_only$`, 'm'))
  s.seed(SLOW, ['c'.repeat(40)], { cause: 'failure', hour0: 5 })
  assert.match(s.mergeBatch(), new RegExp(`FLAKY_SPAWNED test=${SLOW}`))
  assert.equal(s.dispatched().length, 1)
})
