/**
 * Every flake-ledger row carries one required host block (scripts/lib/flake-ledger-sink.mts FlakeRowHost): the host
 * name, its cores, load1 when the failure was seen, and the failing child's slot wait / slots held / slot total from
 * the real pid-claim slot pool (scripts/run-fast-tests.mjs createTestSlotPool). A shard-harvested row keeps the
 * shard's block; a row written before the block existed is skipped explicitly, never crashed on. Hermetic, < 5s.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { availableParallelism, hostname, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'

import { retryContendedTimeouts } from '../scripts/lib/contended-timeout-retry.mts'
import {
  type ChildSlotSample,
  type FlakeRowHost,
  readFlakeRowHost,
  recordShardFlakeRows,
  sampleFlakeRowHost,
  writeFlakeRows,
} from '../scripts/lib/flake-ledger-sink.mts'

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
  ): { reason: string; host: FlakeRowHost }[]
  isTimeoutFlakeRow(row: unknown): boolean
}

const HOST_KEYS = ['cores', 'load1', 'name', 'slotWaitMs', 'slotsHeld', 'slotsTotal']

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

test('a timeout flake row carries all six host fields from the real slot pool', async t => {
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
    load: { host: 'h', loadavg1m: 0, cores: 32, slotWaitMs: 0, loadShare: 0 },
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
