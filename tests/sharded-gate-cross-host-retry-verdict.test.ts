/**
 * The sharded gate's cross-host retry DECIDES an overloaded-host timeout hand-off (lib/sharded-gate-cross-host-retry.mts
 * `host_cleared`), hermetic, < 5s, real shard child processes over fake hosts. A shard whose only failures are
 * `CONTENDED_RETRY_CROSS_HOST` hand-offs (contended-timeout-retry.mts) re-runs them on another node: all pass there ->
 * the gate is inconclusive (`unavailable`, never a blamed FAIL; its cancelled siblings left the selection unverified,
 * so never a PASS); any fails again -> the conclusive FAIL stands (fail closed). A non-hand-off failure stays
 * evidence only (tests/sharded-cross-host-retry.test.ts).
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

const F = 'tests/starved.test.ts'
const G = 'tests/real-break.test.ts'

/** A fake shard on `node`: on a node in the fail list, F times out (overload hand-off) and G (when `assertG`) fails
 *  its assertion; every other file passes. argv: node, files, failOn, assertG. */
const SHARD_JS = `
const [node, files, failOn, assertG] = process.argv.slice(1)
const list = files.split(',')
const bad = failOn.split(',').includes(node)
const failF = bad && list.includes(${JSON.stringify(F)})
const failG = bad && assertG === '1' && list.includes(${JSON.stringify(G)})
const ok = list.filter(f => !(failF && f === ${JSON.stringify(F)}) && !(failG && f === ${JSON.stringify(G)}))
console.log('GATE_FILE_MS ' + JSON.stringify(Object.fromEntries(ok.map(f => [f, 5]))))
if (failF) {
  console.log('CONTENDED_RETRY_CROSS_HOST file=${F} host=' + node + ' load_per_core=1.81 overload_per_core=1 (x)')
  console.log('  FAIL ${F} (1 unlisted / 1 cases, 55000ms) — <timeout> — TIMEOUT')
}
if (failG) console.log('  FAIL ${G} (1 unlisted / 2 cases, 9ms) — assertion')
if (failF || failG) {
  console.log('worker-gate: FAIL (1s)')
  process.exit(1)
}
console.log('worker-gate: PASS (1s)')
`

const nodeOf = (i: number): ShardNode => ({
  name: `kovo-worker-${i}`,
  host: `w${i}`,
  leaseId: `L${i}`,
  capacity: 8,
})

function harness(t: TestContext, o: { failOn: string[]; assertG: boolean }) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cross-host-verdict-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const runs: Array<{ node: string; files: readonly string[] }> = []
  const lists = { '1/2': ['tests/a.test.ts', F, G], '2/2': ['tests/b.test.ts'] }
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
      total: 4,
    }),
    planShards: async () => ({
      kind: 'planned',
      lane: 'graph',
      reason: 'graph',
      files: 4,
      total: 4,
      lists,
      batches: [],
    }),
    shardArgv: (_req: ShardedGateRequest, shard: Shard) => {
      runs.push({ node: shard.node.name, files: shard.files })
      const args = [
        shard.node.name,
        shard.files.join(','),
        o.failOn.join(','),
        o.assertG ? '1' : '0',
      ]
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
  return { deps, req, runs }
}

test('an overload hand-off that passes on another node: the retry decides, gate inconclusive (unblamed)', async t => {
  const h = harness(t, { failOn: ['kovo-worker-1'], assertG: false })
  const r = await runShardedRemoteGate(h.req, h.deps)
  assert.deepEqual([r?.ok, r?.unavailable], [false, true])
  assert.deepEqual(h.runs.at(-1), { node: 'kovo-worker-2', files: [F] })
  const log = readFileSync(h.req.logPath, 'utf8')
  assert.match(
    log,
    /GATE_CROSS_HOST_RETRY shard=1\/2 .* passed=1 failed_again=0 overloaded=1 timed_out=0 decides=host_cleared/,
  )
  assert.match(
    log,
    /^\[sharded-gate\] INCONCLUSIVE \(host_timeout\): shard 1\/2 @ kovo-worker-1 timed out /m,
  )
})

test('an overload hand-off that fails again on the other node: the conclusive FAIL stands', async t => {
  const h = harness(t, { failOn: ['kovo-worker-1', 'kovo-worker-2'], assertG: false })
  const r = await runShardedRemoteGate(h.req, h.deps)
  assert.deepEqual([r?.ok, r?.unavailable], [false, false])
  const log = readFileSync(h.req.logPath, 'utf8')
  assert.match(log, /failed_again=1 overloaded=1 timed_out=0 decides=fail_stands/)
  assert.doesNotMatch(log, /INCONCLUSIVE/)
})

test('a hand-off beside a genuine failure: both pass elsewhere, yet the FAIL stands (evidence only)', async t => {
  const h = harness(t, { failOn: ['kovo-worker-1'], assertG: true })
  const r = await runShardedRemoteGate(h.req, h.deps)
  assert.deepEqual([r?.ok, r?.unavailable], [false, false])
  assert.match(
    readFileSync(h.req.logPath, 'utf8'),
    /files=2 passed=2 failed_again=0 overloaded=1 timed_out=0 decides=fail_stands/,
  )
})
