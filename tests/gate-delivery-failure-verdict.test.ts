/**
 * A failed batch delivery never hides a shard's own test failure (gate-batch-dispatch.mts `settleLostShard`), in every
 * caller of the tail queue: the sharded merge gate, its cross-host retry and the pre-enqueue engine. Hermetic: real
 * shard child processes over fake hosts, injected deliveries, no ssh.
 */
import assert from 'node:assert/strict'
import { appendFileSync, existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'

import { openGateBatchSource } from '../scripts/lib/fast-test-file-stream.mts'
import {
  type BatchShard,
  createBatchDispatch,
  type DeliverBatch,
} from '../scripts/lib/gate-batch-dispatch.mts'
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { conclusive } from '../scripts/lib/merge-infra-verdict.mts'
import { runStreamedShards, streamToken } from '../scripts/lib/pre-enqueue-shard-run.mts'
import {
  defaultShardedGateDeps,
  runShardedRemoteGate,
  type Shard,
  type ShardedGateDeps,
  type ShardedGateRequest,
} from '../scripts/lib/remote-sharded-gate.mts'

const RED = 'tests/red.test.ts'
const OTHER = 'tests/other.test.ts'
const TAIL = 'tests/tail.test.ts'

/** Shard scripts: `say` prints a line, `want(n)` announces a WANT, `fail(file)` / `pass()` end like worker-gate. */
const PRELUDE = `
const token = process.argv[1]
const say = l => console.log(l)
const want = n => say('[gate-batch] WANT ' + token + ' ' + n + ' /w/.kovo/gate-batches/' + token)
const fail = file => {
  say('  FAIL ' + file + ' (1 unlisted / 16 cases, 6054ms) — case x — AssertionError')
  say('worker-gate: FAILED_PHASES=fast behavioral suites / quarantine / orphan check')
  say('worker-gate: FAIL (1s)')
  process.exitCode = 1
}
const pass = () => say('worker-gate: PASS (1s)')
const hang = () => setInterval(() => {}, 1000)
`
const IDLE = 'hang()'

interface Script {
  readonly one: string
  readonly two: string
  /** The cross-host retry's script. */
  readonly retry: string
  readonly deliver: (shard: BatchShard, log: () => string) => Promise<boolean>
}

async function gate(t: TestContext, script: Script) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-delivery-verdict-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const node = (i: number) => ({ name: `n${i}`, host: `h${i}`, leaseId: `L${i}`, capacity: 8 })
  const lists = { '1/2': [RED], '2/2': [OTHER] }
  const deps: ShardedGateDeps = {
    ...defaultShardedGateDeps(),
    placeNodes: async () => ({ nodes: [node(1), node(2)], unplaced: [], demand: false }),
    attachNode: async () => ({ node: null, demand: false }),
    attachPollMs: async () => 20,
    clearDemand: () => {},
    release: () => {},
    heartbeat: () => () => {},
    selectFiles: async () => ({
      kind: 'selected',
      lane: 'graph',
      reason: 'graph',
      files: [RED, OTHER, TAIL],
      total: 3,
    }),
    planShards: async () => ({
      kind: 'planned',
      lane: 'graph',
      reason: 'graph',
      files: 3,
      total: 3,
      lists,
      batches: [[TAIL]],
    }),
    shardArgv: (_req: ShardedGateRequest, s: Shard) => {
      const body = s.logPath.endsWith('.retry')
        ? script.retry
        : s.spec === '1/2'
          ? script.one
          : script.two
      return [process.execPath, '-e', `${PRELUDE}\n${body}`, s.token ?? '']
    },
    deliverBatch: shard => script.deliver(shard, () => readFileSync(shard.logPath, 'utf8')),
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
    dropped: null,
    placeFirst: async () => assert.fail('shard 1 is leased at start'),
  }
  const r = await runShardedRemoteGate(req, deps)
  assert.ok(r, 'the sharded gate settled the run')
  return { ok: r.ok, unavailable: r.unavailable, log: readFileSync(req.logPath, 'utf8') }
}

const failNow = async () => false
/** The delivery stays in flight until the shard printed its gate verdict, then fails (its inbox is gone). */
const failAfterVerdict: Script['deliver'] = async (_s, log) => {
  while (!/^worker-gate: (?:PASS|FAIL) /m.test(log())) await delay(10)
  return false
}
const LOST =
  /^\[sharded-gate\] INCONCLUSIVE \(no_verdict\): shard 1\/2 @ n1: delivery of batch 1 to h1 failed/m

test('a shard fails a test while its next delivery is in flight: the gate FAILs and names the test', async t => {
  const r = await gate(t, {
    one: `want(1); setTimeout(() => fail('${RED}'), 100)`,
    two: IDLE,
    retry: `fail('${RED}')`,
    deliver: failAfterVerdict,
  })
  assert.deepEqual([r.ok, r.unavailable], [false, false], r.log)
  assert.match(r.log, /^\[sharded-gate\] FAIL: shard 1\/2 @ n1 exited 1/m)
  assert.match(r.log, /^ {2}FAIL tests\/red\.test\.ts /m)
  assert.doesNotMatch(r.log, /INCONCLUSIVE/)
})

test('the delivery fails first, the shard is not cancelled and its later failure still decides', async t => {
  const r = await gate(t, {
    one: `want(1); setTimeout(() => fail('${RED}'), 400)`,
    two: IDLE,
    retry: `fail('${RED}')`,
    deliver: failNow,
  })
  assert.deepEqual([r.ok, r.unavailable], [false, false], r.log)
  assert.match(r.log, /its own failure decides/)
})

for (const [name, end] of [
  ['is killed', "process.kill(process.pid, 'SIGKILL')"],
  ['exits 1 without a verdict', 'process.exit(1)'],
  ['exits 75 (infra fault)', 'process.exit(75)'],
  ['exits 0: its claimed batch never ran', 'pass(); process.exit(0)'],
  [
    'gave up waiting for the batch: that red exit is no test failure',
    `say('[gate-batch] STARVED ' + token + ' 1 t=9'); say('worker-gate: FAIL (1s)'); process.exitCode = 1`,
  ],
] as const)
  test(`the delivery fails and the shard ${name}: INCONCLUSIVE`, async t => {
    const r = await gate(t, {
      one: `want(1); setTimeout(() => { ${end} }, 200)`,
      two: IDLE,
      retry: IDLE,
      deliver: failNow,
    })
    assert.deepEqual([r.ok, r.unavailable], [false, true], r.log)
    assert.match(r.log, LOST)
  })

test('the delivery fails only after the shard exited 0: INCONCLUSIVE, siblings cancelled', async t => {
  const r = await gate(t, {
    one: 'want(1); pass()',
    two: IDLE,
    retry: IDLE,
    deliver: async (s, log) => {
      await failAfterVerdict(s, log)
      await delay(300)
      return false
    },
  })
  assert.deepEqual([r.ok, r.unavailable], [false, true], r.log)
  assert.match(r.log, LOST)
})

test('an out-of-order WANT loses the shard at once, whatever it printed', async t => {
  const r = await gate(t, {
    one: `fail('${RED}'); want(7); hang()`,
    two: IDLE,
    retry: IDLE,
    deliver: async () => assert.fail('no batch is delivered'),
  })
  assert.deepEqual([r.ok, r.unavailable], [false, true], r.log)
  assert.match(
    r.log,
    /INCONCLUSIVE \(no_verdict\): shard 1\/2 @ n1: WANT 7 out of order \(next 1\)/,
  )
})

test("a sibling's conclusive failure while the first shard waits ends the gate as FAIL", async t => {
  const r = await gate(t, {
    one: 'want(1); hang()',
    two: `setTimeout(() => fail('${OTHER}'), 400)`,
    retry: `fail('${OTHER}')`,
    deliver: failNow,
  })
  assert.deepEqual([r.ok, r.unavailable], [false, false], r.log)
  assert.match(r.log, /^\[sharded-gate\] FAIL: shard 2\/2 @ n2 exited 1/m)
  assert.match(r.log, /^ {2}FAIL tests\/other\.test\.ts /m)
})

test('cross-host retry: a failed END delivery never cancels it, and it never clears the host', async t => {
  const timeout = `say('TEST_TIMEOUT ${RED}: suite still running at the 60s wall cap (killed)')
say('worker-gate: FAIL (1s)'); process.exitCode = 1`
  const retryOf = (retry: string) => gate(t, { one: timeout, two: IDLE, retry, deliver: failNow })
  const again = await retryOf(`want(1); setTimeout(() => fail('${RED}'), 300)`)
  assert.deepEqual([again.ok, again.unavailable], [false, false], again.log)
  assert.match(
    again.log,
    /exit=1 .*failed_again=1 .*decides=fail_stands lost="delivery of batch 1 to h2 failed"/,
  )
  const passed = await retryOf(
    `want(1); setTimeout(() => { say('GATE_FILE_MS {"${RED}":5}'); pass() }, 300)`,
  )
  assert.deepEqual([passed.ok, passed.unavailable], [false, false], passed.log)
  assert.match(passed.log, /exit=0 .*passed=1 .*decides=fail_stands lost=/)
})

for (const ok of [false, true])
  test(`pre-enqueue: a failed delivery, then the shard's own ${ok ? 'pass is inconclusive' : 'failure stands'}`, async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-delivery-verdict-pe-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    let cancels = 0
    const token = streamToken('gd', 1)
    const stats = { elapsedMs: 1, selected: 1, deferredBuild: 0, selection: 'stream' }
    const out = await runStreamedShards({
      gate: 'gd',
      shards: [
        {
          node: { node: 'n1', host: 'h1' },
          leaseId: null,
          head: [RED],
          token,
          logPath: join(dir, 'shard-1.log'),
          checks: false,
        },
      ],
      batches: [[TAIL]],
      late: null,
      primary: null,
      dir,
      signal: new AbortController().signal,
      deliver: failNow,
      launch: s => ({
        done: (async () => {
          appendFileSync(s.logPath, `[gate-batch] WANT ${token} 1 /w/.kovo/gate-batches/${token}\n`)
          await delay(250)
          return ok ? 0 : 1
        })(),
        cancel: () => void cancels++,
      }),
      refused: () => false,
      secondRun: () => null,
      verdict: (_s, _status, attests) =>
        conclusive(
          ok
            ? { ok, tsc: 'skipped:shard', ran: [...attests], ...stats }
            : {
                ok,
                reason: 'fast-test',
                failedFiles: [RED],
                firstError: 'red',
                detail: 'red',
                ...stats,
              },
        ),
      say: () => {},
    })
    const [{ result, handed }] = out.settled
    assert.deepEqual([...handed], [RED, TAIL])
    if (ok) {
      assert.ok(result.kind === 'inconclusive')
      assert.match(result.detail, /lost: delivery of batch 1 to h1 failed/)
    } else {
      assert.ok(result.kind === 'conclusive' && !result.value.ok)
      assert.deepEqual(result.value.failedFiles, [RED])
    }
    assert.equal(cancels, 0, 'the shard ended on its own')
  })

test('ledger: an undelivered batch is never counted as run, and its shard gets no further batch', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-delivery-ledger-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const shard = { token: 'g-1', logPath: join(dir, 'log'), host: 'h1' }
  const sent: (readonly string[] | null)[] = []
  const deliver: DeliverBatch = async (_s, _inbox, n, files) => {
    sent.push(files)
    return n > 1
  }
  const dispatch = createBatchDispatch([shard], [[RED], [TAIL]], deliver)
  const mark = (l: string) => appendFileSync(shard.logPath, `[gate-batch] ${l}\n`)
  mark('WANT g-1 1 /w/.kovo/gate-batches/g-1')
  assert.deepEqual(await dispatch.poll(), [], 'a failed delivery cancels nothing')
  mark('DONE g-1 1 files=1 rc=0')
  mark('WANT g-1 2 /w/.kovo/gate-batches/g-1')
  assert.deepEqual(await dispatch.poll(), [])
  assert.deepEqual(sent, [[RED], null])
  const [l] = dispatch.ledgers
  assert.deepEqual([l.done, l.claimed], [[], [{ n: 1, files: [RED] }]])
  assert.deepEqual(l.lost, { kind: 'delivery_failed', n: 1, host: 'h1' })
  mark('WANT g-1 9 /w/.kovo/gate-batches/g-1')
  assert.deepEqual(await dispatch.poll(), [0], 'a protocol break still loses it at once')
})

test('ledger: a retired shard takes no batch with it, and an adopted head opens a ledger of its own', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-delivery-retire-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const shard = (k: number) => ({ token: `g-${k}`, logPath: join(dir, `log-${k}`), host: 'h1' })
  const dispatch = createBatchDispatch([shard(1)], [[RED], [OTHER], [TAIL]], async () => true)
  const mark = (k: number, l: string) =>
    appendFileSync(shard(k).logPath, `[gate-batch] ${l} /w/.kovo/gate-batches/g-${k}\n`)
  mark(1, 'WANT g-1 1')
  await dispatch.poll()
  mark(1, 'DONE g-1 1')
  mark(1, 'WANT g-1 2')
  await dispatch.poll()
  mark(1, 'WANT g-1 3') // printed right before it died: read by no poll yet
  assert.deepEqual(dispatch.handed(0), [RED, OTHER], 'every batch it was handed, done or not')
  dispatch.retire(0)
  assert.deepEqual(await dispatch.poll(), [])
  assert.deepEqual(dispatch.pending(), [[TAIL]])
  assert.ok(dispatch.adopt(shard(2)))
  assert.deepEqual(dispatch.pending(), [[TAIL]], 'an adopted head leaves the queue alone')
  mark(2, 'WANT g-2 1')
  mark(2, 'WANT g-2 2')
  await dispatch.poll()
  assert.deepEqual(dispatch.ledgers[1].claimed, [{ n: 1, files: [TAIL] }])
  assert.ok(dispatch.ledgers[1].ended, 'its next WANT was answered END')
  dispatch.stop()
  assert.equal(dispatch.adopt(shard(3)), false)
})

test('the runner announces a batch it gave up on (STARVED) before it fails', async t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-delivery-starved-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const lines: string[] = []
  const source = await openGateBatchSource({
    token: 'g-1',
    head: [],
    headFiles: 0,
    plan: () => [],
    root,
    env: {},
    write: l => void lines.push(l),
    waitMs: 1,
    hostSlots: () => null,
  })
  await assert.rejects(source.next(), /no batch 1 within 1ms/)
  assert.match(lines.at(-1) ?? '', /^\[gate-batch\] STARVED g-1 1 t=\d+$/)
  assert.ok(existsSync(join(root, '.kovo/gate-batches/g-1')))
})
