/**
 * Sharded merge gate, dedicated check lane: once the `0/K` check shard exits with a conclusive `worker-gate: PASS`,
 * its (still leased) node rejoins the tail as one more `--shard-role tests` slot `(K+1)/(K+1)` through the late-join
 * attach (`SHARD_GATE_LATE_JOIN shard=<spec>@<check node>`), or logs `SHARD_GATE_WIDEN_STOP` when the queue no longer
 * pays for a joiner. Hermetic, < 5s: the real `runShardedRemoteGate` / `runShardSet` / batch dispatch ledger over
 * in-memory shards (`spawnShard` fakes that print the worker-gate shard contract and the `[gate-batch]` markers,
 * `deliverBatch` answering WANTs in memory); no ssh, no real worker-gate.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DEFAULT_GATE_CMD } from '../scripts/lib/merge-batch-landing.mts'
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import {
  runShardedRemoteGate,
  shardGateCmd,
  type Shard,
  type ShardPlan,
  type ShardedGateDeps,
  type ShardedGateRequest,
} from '../scripts/lib/remote-sharded-gate.mts'

const CONSUMER = 'tests/ui/b0.test.ts'
const REST = Array.from({ length: 13 }, (_, i) => `tests/t${String(i).padStart(2, '0')}.test.ts`)
const SELECTION = [CONSUMER, ...REST]
/** Wall of one fake tail batch (the coordinator polls every 50ms). */
const BATCH_MS = 30

/** How the scenario ends the check shard and the rejoined shard. */
interface Script {
  /** Build consumers of the selection (none: the shared lane). */
  readonly consumers: readonly string[]
  /** The check shard's verdict, given once `checkAfter` batches were delivered (`drained`: the whole queue). */
  readonly check: 'pass' | 'fail'
  readonly checkAfter: number | 'drained'
  /** The rejoined shard: a PASS at END, a verdict FAIL at END, or killed (no verdict) at its first batch. */
  readonly rejoined: 'pass' | 'fail' | 'killed'
}

interface Fake {
  readonly shard: Shard
  ran: number
  settled: boolean
  finish(code: number, tail: string): void
}

const passTail = (n: number) =>
  `Fast-test summary (1.0s): ${n}/${n} files passed, 0 failed ` +
  `(1/1 cases passed, 0 unlisted fail, 0 quarantined fail, 0 skipped)\nworker-gate: PASS (1s)\n`
const FAIL_TAIL = 'worker-gate: FAILED_PHASES=fast\n\nworker-gate: FAIL (1s)\n'

/** 3 held nodes (n2 the freest: the check node); heads = one file per test shard, the rest 1-file tail batches. */
function harness(t: TestContext, script: Script) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-check-rejoin-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const nodes = [
    { name: 'n1', host: 'h1', leaseId: 'L1', capacity: 4 },
    { name: 'n2', host: 'h2', leaseId: 'L2', capacity: 9 },
    { name: 'n3', host: 'h3', leaseId: 'L3', capacity: 6 },
  ]
  const byLog = new Map<string, Shard>()
  const fakes: Fake[] = []
  const cmds: string[] = []
  const logs: string[] = []
  let delivered = 0
  let batches = 0
  let checkDone = false
  const check = () => fakes.find(f => f.shard.role === 'checks')
  const maybeEndCheck = () => {
    const c = check()
    const due =
      script.checkAfter === 'drained' ? delivered >= batches : delivered >= script.checkAfter
    if (!c || checkDone || !due) return
    checkDone = true
    if (script.check === 'pass') c.finish(0, 'worker-gate: PASS (1s)\n')
    else c.finish(1, `worker-gate: FAILED_PHASES=tsc\n\n${FAIL_TAIL}`)
  }
  const isRejoined = (s: Shard) => s.node.name === 'n2' && s.role === 'tests'
  const deps: ShardedGateDeps = {
    placeNodes: async () => ({ nodes: [...nodes], unplaced: [], demand: false }),
    attachNode: async () => assert.fail('no unheld slot: the gate never probes for a node'),
    attachPollMs: async () => assert.fail('no late-join slot'),
    clearDemand: () => {},
    sleep: async () => {},
    now: () => Date.now(),
    release: () => {},
    heartbeat: () => () => {},
    selectFiles: async () => ({
      kind: 'selected',
      lane: 'full',
      reason: 'test',
      files: SELECTION,
      total: SELECTION.length,
      buildConsumers: script.consumers,
    }),
    planShards: async (_req, caps, sel): Promise<ShardPlan> => {
      const k = caps.length
      const heads = Object.fromEntries(caps.map((_, s) => [`${s + 1}/${k}`, [sel.files[s]]]))
      const tail = sel.files.slice(k).map(f => [f])
      batches = tail.length
      return {
        kind: 'planned',
        lane: sel.lane,
        reason: sel.reason,
        files: sel.files.length,
        total: sel.total,
        lists: heads,
        batches: tail,
      }
    },
    shardArgv: (req, shard) => {
      byLog.set(shard.logPath, shard)
      cmds.push(shardGateCmd(req, shard))
      return ['fake-shard']
    },
    spawnShard: (_argv, logPath) => {
      const shard = byLog.get(logPath)
      assert.ok(shard, logPath)
      let resolveDone: (code: number) => void = () => {}
      const done = new Promise<number>(r => (resolveDone = r))
      const fake: Fake = {
        shard,
        ran: shard.files.length,
        settled: false,
        finish(code, tail) {
          if (fake.settled) return
          fake.settled = true
          appendFileSync(logPath, tail)
          resolveDone(code)
        },
      }
      fakes.push(fake)
      writeFileSync(logPath, `worker-gate shard: ${shard.spec} (fake)\n`)
      if (shard.token !== null) {
        const inbox = `/fake/${shard.node.name}/.kovo/gate-batches/${shard.token}`
        appendFileSync(logPath, `[gate-batch] WANT ${shard.token} 1 ${inbox}\n`)
      }
      setImmediate(maybeEndCheck)
      return { done, cancel: () => fake.finish(143, 'Terminated\n') }
    },
    deliverBatch: async (bs, inbox, n, files) => {
      const fake = fakes.find(f => f.shard.token === bs.token)
      assert.ok(fake, bs.token)
      const rejoined = isRejoined(fake.shard)
      setTimeout(() => {
        if (fake.settled) return
        if (files === null) {
          const failed = rejoined && script.rejoined === 'fail'
          fake.finish(failed ? 1 : 0, failed ? FAIL_TAIL : passTail(fake.ran))
          return
        }
        if (rejoined && script.rejoined === 'killed') return fake.finish(137, 'Killed\n')
        fake.ran += files.length
        appendFileSync(
          fake.shard.logPath,
          `[gate-batch] DONE ${bs.token} ${n}\n[gate-batch] WANT ${bs.token} ${n + 1} ${inbox}\n`,
        )
      }, BATCH_MS)
      if (files !== null) delivered++
      maybeEndCheck()
      return true
    },
    log: m => void logs.push(m),
  }
  const req: ShardedGateRequest = {
    repo: dir,
    baseSha: 'a'.repeat(40),
    tipSha: 'b'.repeat(40),
    baseRef: 'main',
    label: 'batch',
    logPath: join(dir, 'gate.log'),
    gateCmd: DEFAULT_GATE_CMD,
    shardRequest: DEFAULT_SHARD_REQUEST,
    timingsPath: join(dir, 'timings.json'),
    priorityLane: 'landing',
    placeFirst: async () => assert.fail('3 nodes were leased at start'),
  }
  return { req, deps, fakes, cmds, logs, gateLog: () => readFileSync(req.logPath, 'utf8') }
}

/** Every test file the fakes report: heads + pulled batches, per spec, from the gate log's shard sections. */
const ranSpecs = (log: string) =>
  [...log.matchAll(/^==== shard (\S+) @ (\S+) /gm)].map(m => `${m[1]}@${m[2]}`)

test('check PASS while batches are queued: the check node rejoins as (K+1)/(K+1) and pulls the tail; exact cover', async t => {
  const h = harness(t, { consumers: [CONSUMER], check: 'pass', checkAfter: 1, rejoined: 'pass' })
  const r = await runShardedRemoteGate(h.req, h.deps)
  const log = h.gateLog()
  assert.deepEqual([r?.ok, r?.rc, r?.unavailable], [true, 0, false], log)
  assert.equal(
    r?.host,
    'sharded:n2+n1+n3',
    'one name per node: the rejoined check node is not counted twice',
  )
  assert.match(
    log,
    /^\[sharded-gate\] SHARD_GATE_LATE_JOIN shard=3\/3@n2 late_join_ms=\d+ head=1$/m,
  )
  assert.doesNotMatch(log, /SHARD_GATE_WIDEN_STOP/)
  assert.deepEqual(ranSpecs(log), ['0/2@n2', '1/2@n1', '2/2@n3', '3/3@n2'])
  const pulled = /^\[sharded-gate\] shard 3\/3: head=1 batches=(\S+) /m.exec(log)
  assert.ok(pulled && pulled[1] !== '-', `the rejoined shard pulled >= 1 tail batch\n${log}`)
  assert.match(
    log,
    /^\[sharded-gate\] shard 0\/2: head=0 batches=- /m,
    'the check shard itself pulled nothing',
  )
  // The rejoin is an ordinary tests shard: skips the prebuild, carries its own head and tail token.
  const rejoin = h.cmds.find(c => c.includes('--shard 3/3 '))
  assert.match(
    rejoin ?? '',
    /KOVO_GATE_SKIP_PREBUILD=1 .*--shard 3\/3 --shard-role tests --shard-files tests\/t\d+\.test\.ts --shard-batches [0-9a-f]+-4$/,
  )
  const ran = h.fakes.filter(f => f.shard.role === 'tests').reduce((n, f) => n + f.ran, 0)
  assert.equal(ran, SELECTION.length, 'heads + batches ran every selected file once')
  assert.match(log, /^\[sharded-gate\] PASS$/m)
  assert.ok(
    h.logs.some(l => l.includes('3/3@n2 rejoins after its check shard PASSes')),
    h.logs.join('\n'),
  )
})

test('check shard FAIL: no rejoin, a conclusive FAIL with the siblings cancelled', async t => {
  const h = harness(t, { consumers: [CONSUMER], check: 'fail', checkAfter: 1, rejoined: 'pass' })
  const r = await runShardedRemoteGate(h.req, h.deps)
  const log = h.gateLog()
  assert.deepEqual([r?.ok, r?.unavailable], [false, false], log)
  assert.match(log, /\[sharded-gate\] FAIL: shard 0\/2 @ n2 exited 1; siblings cancelled/)
  assert.doesNotMatch(log, /SHARD_GATE_LATE_JOIN|SHARD_GATE_WIDEN_STOP/)
  assert.deepEqual(ranSpecs(log).sort(), ['0/2@n2', '1/2@n1', '2/2@n3'])
})

test('queue drained before the check PASS: SHARD_GATE_WIDEN_STOP, no join, the gate PASSes', async t => {
  const h = harness(t, {
    consumers: [CONSUMER],
    check: 'pass',
    checkAfter: 'drained',
    rejoined: 'pass',
  })
  const r = await runShardedRemoteGate(h.req, h.deps)
  const log = h.gateLog()
  assert.deepEqual([r?.ok, r?.rc, r?.unavailable], [true, 0, false], log)
  assert.match(
    log,
    /^\[sharded-gate\] SHARD_GATE_WIDEN_STOP joined=0\/1 queued_ms=0 next_ms=0 running=\d$/m,
  )
  assert.doesNotMatch(log, /SHARD_GATE_LATE_JOIN/)
  assert.deepEqual(ranSpecs(log), ['0/2@n2', '1/2@n1', '2/2@n3'])
  assert.match(log, /^\[sharded-gate\] PASS$/m)
})

test('rejoined shard: a verdict FAIL is conclusive; killed mid-batch is inconclusive (unavailable), never blamed', async t => {
  const failed = harness(t, {
    consumers: [CONSUMER],
    check: 'pass',
    checkAfter: 1,
    rejoined: 'fail',
  })
  const f = await runShardedRemoteGate(failed.req, failed.deps)
  const fLog = failed.gateLog()
  assert.deepEqual([f?.ok, f?.unavailable], [false, false], fLog)
  assert.match(fLog, /\[sharded-gate\] FAIL: shard 3\/3 @ n2 exited 1; siblings cancelled/)

  const killed = harness(t, {
    consumers: [CONSUMER],
    check: 'pass',
    checkAfter: 1,
    rejoined: 'killed',
  })
  const k = await runShardedRemoteGate(killed.req, killed.deps)
  const kLog = killed.gateLog()
  assert.deepEqual([k?.ok, k?.unavailable], [false, true], kLog)
  assert.match(
    kLog,
    /\[sharded-gate\] INCONCLUSIVE \(crash\): shard 3\/3 @ n2: killed by \S+; siblings cancelled/,
  )
  assert.doesNotMatch(kLog, /\[sharded-gate\] FAIL:/)
})

test('shared lane (no build consumer): no check shard, no rejoin slot, unchanged', async t => {
  const h = harness(t, { consumers: [], check: 'pass', checkAfter: 1, rejoined: 'pass' })
  const r = await runShardedRemoteGate(h.req, h.deps)
  const log = h.gateLog()
  assert.deepEqual([r?.ok, r?.rc, r?.unavailable], [true, 0, false], log)
  assert.match(log, /^\[sharded-gate\] CHECK_LANE=shared:no_build_consumer$/m)
  assert.doesNotMatch(log, /SHARD_GATE_LATE_JOIN|SHARD_GATE_WIDEN_STOP/)
  assert.deepEqual(ranSpecs(log), ['1/3@n1', '2/3@n2', '3/3@n3'])
  assert.ok(!h.logs.some(l => l.includes('rejoins')), h.logs.join('\n'))
})
