/**
 * Sharded merge gate cross-host retry (lib/sharded-gate-cross-host-retry.mts), hermetic, < 5s, real shard child
 * processes over fake hosts: a conclusively failed shard's failing files re-run at the same tip on another pool host
 * as their own `==== shard <spec> @ <node>` gate-log section, so gate-worker-health evidence blames the first host
 * only when the files pass elsewhere. The gate verdict never changes; no free host skips the retry with a logged reason.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  defaultShardedGateDeps,
  runShardedRemoteGate,
  type Shard,
  type ShardNode,
  type ShardedGateDeps,
  type ShardedGateRequest,
} from '../scripts/lib/remote-sharded-gate.mts'
import {
  classifyBatchEvidence,
  gateLogHostRuns,
} from '../scripts/lib/gate-worker-health-evidence.mts'

const SHA_B = 'b'.repeat(40)
const F = 'tests/flaky-on-host.test.ts'

/** A fake shard on `node`: fails F when `node` is in the fail list, else passes every file it runs. */
const SHARD_JS = `
const [node, files, failOn] = process.argv.slice(1)
const list = files.split(',')
const fail = failOn.split(',').includes(node) && list.includes(${JSON.stringify(F)})
const ok = list.filter(f => !(fail && f === ${JSON.stringify(F)}))
console.log('GATE_FILE_MS ' + JSON.stringify(Object.fromEntries(ok.map(f => [f, 5]))))
if (fail) {
  console.log('  FAIL ${F} (1 unlisted / 2 cases, 9ms) — assertion')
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

function harness(t: TestContext, o: { held: number; unplaced: string[]; failOn: string[] }) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cross-host-retry-test-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const nodes = Array.from({ length: o.held }, (_, i) => nodeOf(i + 1))
  const runs: Array<{ node: string; spec: string; files: readonly string[] }> = []
  const released: string[] = []
  const logs: string[] = []
  const attached: number[] = []
  const lists = { '1/2': ['tests/a.test.ts', F], '2/2': ['tests/b.test.ts'] }
  const deps: ShardedGateDeps = {
    ...defaultShardedGateDeps(),
    placeNodes: async () => ({ nodes, unplaced: o.unplaced, demand: false }),
    attachNode: async () => {
      attached.push(1)
      return { node: null, demand: false }
    },
    attachPollMs: async () => 20,
    clearDemand: () => {},
    release: n => void released.push(n.leaseId),
    heartbeat: () => () => {},
    selectFiles: async () => ({
      kind: 'selected',
      lane: 'graph',
      reason: 'graph',
      files: Object.values(lists).flat(),
      total: 3,
    }),
    planShards: async () => ({
      kind: 'planned',
      lane: 'graph',
      reason: 'graph',
      files: 3,
      total: 3,
      lists,
      batches: [],
    }),
    shardArgv: (_req: ShardedGateRequest, shard: Shard) => {
      runs.push({ node: shard.node.name, spec: shard.spec, files: shard.files })
      const args = [shard.node.name, shard.files.join(','), o.failOn.join(',')]
      return [process.execPath, '-e', SHARD_JS, ...args]
    },
    log: m => void logs.push(m),
  }
  const req: ShardedGateRequest = {
    repo: dir,
    baseSha: 'a'.repeat(40),
    tipSha: SHA_B,
    baseRef: 'main',
    label: 'batch',
    logPath: join(dir, 'gate.log'),
    gateCmd: 'bash scripts/worker-gate.sh',
    timingsPath: join(dir, 'gate-test-timings.json'),
    priorityLane: 'landing',
    shardRequest: DEFAULT_SHARD_REQUEST,
    placeFirst: async () => assert.fail('shard 1 is leased at start'),
  }
  return { deps, req, runs, released, logs, attached }
}

const evidenceOf = (logPath: string) =>
  classifyBatchEvidence(gateLogHostRuns(readFileSync(logPath, 'utf8'), 'sharded', SHA_B))

test('a file that fails on host A and passes on host B is host-specific evidence for A; the verdict stays FAIL', async t => {
  const h = harness(t, { held: 2, unplaced: [], failOn: ['kovo-worker-1'] })
  const r = await runShardedRemoteGate(h.req, h.deps)
  assert.deepEqual([r?.ok, r?.rc, r?.unavailable], [false, 1, false])
  assert.deepEqual(h.runs.at(-1), { node: 'kovo-worker-2', spec: '1/2', files: [F] })
  const log = readFileSync(h.req.logPath, 'utf8')
  assert.match(log, /^\[sharded-gate\] FAIL: shard 1\/2 @ kovo-worker-1 exited 1/m)
  assert.match(
    log,
    /^==== shard 1\/2 @ kovo-worker-2 \(exit 0, cross-host retry of kovo-worker-1\)$/m,
  )
  assert.match(
    log,
    /GATE_CROSS_HOST_RETRY shard=1\/2 from=kovo-worker-1 to=kovo-worker-2 .*passed=1 failed_again=0/,
  )
  const a = evidenceOf(h.req.logPath).filter(e => e.node === 'kovo-worker-1')
  assert.deepEqual(a, [{ node: 'kovo-worker-1', hostSpecific: [F], real: [] }])
  assert.deepEqual(h.released.sort(), ['L1', 'L2'])
})

test('a file that fails again on host B is real: no host blame', async t => {
  const h = harness(t, { held: 2, unplaced: [], failOn: ['kovo-worker-1', 'kovo-worker-2'] })
  const r = await runShardedRemoteGate(h.req, h.deps)
  assert.deepEqual([r?.ok, r?.unavailable], [false, false])
  assert.match(readFileSync(h.req.logPath, 'utf8'), /failed_again=1/)
  const ev = evidenceOf(h.req.logPath)
  assert.ok(
    ev.every(e => e.hostSpecific.length === 0),
    JSON.stringify(ev),
  )
  assert.ok(
    ev.some(e => e.node === 'kovo-worker-1' && e.real.includes(F)),
    JSON.stringify(ev),
  )
})

test('no other free host skips the retry with a logged reason and leaves the verdict unchanged', async t => {
  // One held node of a provisional K=2 (one unplaced eligible node): no sibling, and the fresh pick finds none.
  const h = harness(t, { held: 1, unplaced: ['kovo-worker-9'], failOn: ['kovo-worker-1'] })
  const r = await runShardedRemoteGate(h.req, h.deps)
  assert.deepEqual([r?.ok, r?.rc, r?.unavailable], [false, 1, false])
  assert.equal(h.runs.length, 1, 'only the original shard ran')
  assert.ok(h.attached.length >= 1, 'a fresh placement was tried')
  const log = readFileSync(h.req.logPath, 'utf8')
  assert.match(log, /GATE_CROSS_HOST_RETRY_SKIPPED shard=1\/2@kovo-worker-1 reason=no_free_host/)
  assert.ok(h.logs.some(l => l.includes('GATE_CROSS_HOST_RETRY_SKIPPED')))
  assert.deepEqual(evidenceOf(h.req.logPath), [
    { node: 'kovo-worker-1', hostSpecific: [], real: [] },
  ])
  assert.deepEqual(h.released, ['L1'])
})
