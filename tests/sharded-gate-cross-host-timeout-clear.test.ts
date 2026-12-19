/**
 * The sharded gate's cross-host retry clears WALL-CAP TIMEOUTS that pass on another host (lib/sharded-gate-cross-host-
 * retry.mts `host_cleared`), hermetic, < 5s, real shard child processes over fake hosts. A loaded host below the
 * overload threshold never hands a timed-out file off (`CONTENDED_RETRY_CROSS_HOST`); it kills it at the wall cap
 * (`<timeout> — TIMEOUT (>Ns)` / `TEST_TIMEOUT tests/<file>:`). When every failing file is such a timeout and all pass
 * on the retry host, the gate is inconclusive (`unavailable`: re-gated, never a blamed FAIL). An assertion failure,
 * an open-handle hang, a failed-again file, a lost retry or a non-zero retry exit keeps the conclusive FAIL.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'

import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import {
  defaultShardedGateDeps,
  runShardedRemoteGate,
  type Shard,
  type ShardNode,
  type ShardedGateDeps,
  type ShardedGateRequest,
} from '../scripts/lib/remote-sharded-gate.mts'

const TIMED = Array.from({ length: 6 }, (_, i) => `tests/slow-${i + 1}.test.ts`)
const A = 'tests/real-break.test.ts'

/** One fake node's behaviour: files that time out at the wall cap, fail an assertion or hang on open handles; on a
 *  run of the timed-out files (the retry), `lose` emits an out-of-order batch WANT (the dispatch loses the shard) and
 *  `exit` passes but exits non-zero. */
interface NodeCfg {
  readonly timeout?: readonly string[]
  readonly assert?: readonly string[]
  readonly hang?: readonly string[]
  readonly lose?: boolean
  readonly exit?: number
}

/** The runner's verdict lines verbatim in shape (run-fast-tests.sh `[affected-first] FAIL` / `FAIL [node]` +
 *  run-fast-tests.mjs `FLAKE_RETRY_FAIL:`; the last timed-out file as a scoped `TEST_TIMEOUT tests/<file>:`). */
const SHARD_JS = `
const [node, files, token, cfgJson] = process.argv.slice(1)
const cfg = JSON.parse(cfgJson)[node] ?? {}
const list = files.split(',')
const pick = k => list.filter(f => (cfg[k] ?? []).includes(f))
const timeout = pick('timeout'), asserted = pick('assert'), hang = pick('hang')
const bad = new Set([...timeout, ...asserted, ...hang])
const retry = list.includes(${JSON.stringify(TIMED[0])})
console.log('GATE_FILE_MS ' + JSON.stringify(Object.fromEntries(list.filter(f => !bad.has(f)).map(f => [f, 5]))))
for (const f of timeout) {
  if (f === ${JSON.stringify(TIMED.at(-1))}) {
    console.log('TEST_TIMEOUT ' + f + ': suite still running at the 60s wall cap (killed)')
    continue
  }
  console.log('[affected-first] FAIL ' + f + ' at +120.7s — <timeout> — TIMEOUT (>55s) TEST_TIMEOUT ' + f +
    ': suite still running at the 55s wall cap (killed)')
  console.log('FLAKE_RETRY_FAIL: ' + f + ' — failed again in isolation (hard FAIL)')
  console.log('  FAIL [' + node + '] ' + f + ' (1 unlisted / 0 cases, 60064ms) — <timeout> — TIMEOUT (>55s)')
}
for (const f of asserted) console.log('  FAIL [' + node + '] ' + f + ' (1 unlisted / 2 cases, 9ms) — case x — AssertionError')
for (const f of hang)
  console.log('OPEN_HANDLE_HANG ' + f + ': all 3 test(s) passed but process stayed alive past 60s — unclosed timer')
if (cfg.lose && retry) {
  console.log('[gate-batch] WANT ' + token + ' 7 /w/.kovo/gate-batches/' + token)
  setTimeout(() => {}, 10000)
} else if (bad.size > 0) {
  console.log('worker-gate: FAIL (1s)')
  process.exit(1)
} else {
  console.log('worker-gate: PASS (1s)')
  process.exit(retry ? (cfg.exit ?? 0) : 0)
}
`

const nodeOf = (i: number): ShardNode => ({
  name: `kovo-worker-${i}`,
  host: `w${i}`,
  leaseId: `L${i}`,
  capacity: 8,
})

async function gate(t: TestContext, cfg: Readonly<Record<string, NodeCfg>>) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cross-host-timeout-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const runs: Array<{ node: string; files: readonly string[] }> = []
  const lists = { '1/2': ['tests/a.test.ts', ...TIMED, A], '2/2': ['tests/b.test.ts'] }
  const total = Object.values(lists).flat().length
  const deps: ShardedGateDeps = {
    ...defaultShardedGateDeps(),
    placeNodes: async () => ({ nodes: [nodeOf(1), nodeOf(2)], unplaced: [], demand: false }),
    attachNode: async () => ({ node: null, demand: false }),
    attachPollMs: async () => 20,
    clearDemand: () => {},
    release: () => {},
    heartbeat: () => () => {},
    selectFiles: async () => ({
      kind: 'selected',
      lane: 'graph',
      reason: 'graph',
      files: Object.values(lists).flat(),
      total,
    }),
    planShards: async () => ({
      kind: 'planned',
      lane: 'graph',
      reason: 'graph',
      files: total,
      total,
      lists,
      batches: [],
    }),
    shardArgv: (_req: ShardedGateRequest, shard: Shard) => {
      runs.push({ node: shard.node.name, files: shard.files })
      const args = [shard.node.name, shard.files.join(','), shard.token ?? '', JSON.stringify(cfg)]
      return [process.execPath, '-e', SHARD_JS, ...args]
    },
    log: () => {},
  }
  const req: ShardedGateRequest = {
    repo: dir,
    baseSha: 'a'.repeat(40),
    tipSha: 'b'.repeat(40),
    baseRef: 'main',
    label: 'batch',
    logPath: join(dir, 'gate.log'),
    gateCmd: 'bash scripts/worker-gate.sh',
    timingsPath: join(dir, 'gate-test-timings.json'),
    priorityLane: 'landing',
    shardRequest: DEFAULT_SHARD_REQUEST,
    placeFirst: async () => assert.fail('shard 1 is leased at start'),
  }
  const r = await runShardedRemoteGate(req, deps)
  return { r, runs, log: readFileSync(req.logPath, 'utf8') }
}

test('six wall-cap timeouts that all pass on another host: host_cleared, gate inconclusive (re-gated, unblamed)', async t => {
  const { r, runs, log } = await gate(t, { 'kovo-worker-1': { timeout: TIMED } })
  assert.deepEqual([r?.ok, r?.unavailable], [false, true])
  assert.deepEqual(runs.at(-1), { node: 'kovo-worker-2', files: [...TIMED].sort() })
  assert.match(
    log,
    /GATE_CROSS_HOST_RETRY shard=1\/2 from=kovo-worker-1 to=kovo-worker-2 exit=0 files=6 passed=6 failed_again=0 overloaded=0 timed_out=6 decides=host_cleared/,
  )
  assert.match(
    log,
    /^\[sharded-gate\] INCONCLUSIVE \(host_timeout\): shard 1\/2 @ kovo-worker-1 timed out /m,
  )
})

test('one assertion failure among the timeouts: every file passes elsewhere, yet the FAIL stands', async t => {
  const { r, log } = await gate(t, { 'kovo-worker-1': { timeout: TIMED, assert: [A] } })
  assert.deepEqual([r?.ok, r?.unavailable], [false, false])
  assert.match(log, /files=7 passed=7 failed_again=0 overloaded=0 timed_out=6 decides=fail_stands/)
  assert.doesNotMatch(log, /INCONCLUSIVE/)
})

test('an open-handle hang among the timeouts is no wall-cap timeout: the FAIL stands', async t => {
  const { r, log } = await gate(t, {
    'kovo-worker-1': { timeout: TIMED.slice(1), hang: [TIMED[0]] },
  })
  assert.deepEqual([r?.ok, r?.unavailable], [false, false])
  assert.match(log, /files=6 passed=6 failed_again=0 overloaded=0 timed_out=5 decides=fail_stands/)
})

test('a timed-out file that fails again on the retry host: the FAIL stands', async t => {
  const cfg = { 'kovo-worker-1': { timeout: TIMED }, 'kovo-worker-2': { timeout: [TIMED[2]] } }
  const { r, log } = await gate(t, cfg)
  assert.deepEqual([r?.ok, r?.unavailable], [false, false])
  assert.match(log, /files=6 passed=5 failed_again=1 overloaded=0 timed_out=6 decides=fail_stands/)
  assert.doesNotMatch(log, /INCONCLUSIVE/)
})

test('a lost retry (out-of-order batch WANT, cancelled): the FAIL stands', async t => {
  const { r, log } = await gate(t, {
    'kovo-worker-1': { timeout: TIMED },
    'kovo-worker-2': { lose: true },
  })
  assert.deepEqual([r?.ok, r?.unavailable], [false, false])
  assert.match(log, /timed_out=6 decides=fail_stands lost="WANT 7 out of order \(next 1\)"/)
})

test('a retry that prints PASS but exits non-zero: the FAIL stands', async t => {
  const { r, log } = await gate(t, {
    'kovo-worker-1': { timeout: TIMED },
    'kovo-worker-2': { exit: 3 },
  })
  assert.deepEqual([r?.ok, r?.unavailable], [false, false])
  assert.match(
    log,
    /exit=3 files=6 passed=6 failed_again=0 overloaded=0 timed_out=6 decides=fail_stands/,
  )
})
