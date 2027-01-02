/**
 * The sharded gate's cross-host retry of TIMEOUTS that pass on another host (lib/sharded-gate-cross-host-retry.mts
 * `host_cleared`), hermetic, real shard child processes over fake hosts. A loaded host below the overload threshold
 * never hands a timed-out file off (`CONTENDED_RETRY_CROSS_HOST`); it kills it at the wall cap (`<timeout> — TIMEOUT
 * (>Ns)` / `TEST_TIMEOUT tests/<file>:`).
 *   - A shard that failed on such timeouts alone cancels nothing: its siblings run on while the files re-run on another
 *     host. All pass there: the files it never ran and the queued batches still run, and the gate PASSes. A file fails
 *     again, or no host is free: the FAIL stands and the siblings are cancelled then.
 *   - Both hosts only timed out, by the runner's typed cause of every failing file: the files that passed on neither run
 *     once more, one at a time, on the least loaded calm node that runs nothing else of the gate, and that run decides. No
 *     node is calm: it waits for one. Other work overloaded that node meanwhile: its timeouts say nothing and try again on
 *     a calm one. Overloaded: no room beside it for the one task a last try is, which is also what its lease says. A
 *     shard gets one such last try.
 *   - An assertion failure, an open-handle hang or any failure the shard's log leaves unexplained cancels the siblings
 *     at once, and no pass elsewhere turns it into a gate PASS.
 *   - A shard whose node is lost (exit 75) proved nothing: its files run on the other nodes, what the other shards proved
 *     stands, and nothing more starts on that node. No node is left: no verdict, and never one machine for everything.
 *   - A gate the train dropped (`dropped`) ends wherever it is, a cross-host retry included: no process or lease is left,
 *     no other gate runs in its place, and its shards' logs are no evidence against a test or a node.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'

import {
  classifyBatchEvidence,
  createGateHealthRecorder,
  gateLogHostRuns,
} from '../scripts/lib/gate-worker-health-evidence.mts'
import { readHealthRows } from '../scripts/lib/gate-worker-health.mts'
import { LOCAL_SHARD_HOST } from '../scripts/lib/gate-batch-dispatch.mts'
import { failingTestFilesFromGateLog } from '../scripts/lib/merge-batch-main-red.mts'
import { parseFailedPhases } from '../scripts/lib/merge-gate-phases.mts'
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import {
  defaultShardedGateDeps,
  runShardedRemoteGate,
  shardGateCmd,
  SHARD_CANCEL_GRACE_MS,
  type Shard,
  type ShardNode,
  type ShardedGateDeps,
  type ShardedGateRequest,
} from '../scripts/lib/remote-sharded-gate.mts'
import {
  othersLoadCheck,
  type CheckFloorLoad,
  type ForeignLoadCheck,
} from '../scripts/lib/pool-shard-floor-foreign.mts'
import { countedRunProblems, timedOutShard } from '../scripts/lib/sharded-gate-cross-host-retry.mts'

const TIMED = Array.from({ length: 6 }, (_, i) => `tests/slow-${i + 1}.test.ts`)
const A = 'tests/real-break.test.ts'
const LIVE = [
  'tests/cluster-static-runner-and-signal-ledger.test.ts',
  'tests/suite-gate-scoping-and-reachability.test.ts',
  'tests/test-impact-repo-guards.test.ts',
]

/** One fake node's behaviour: files that time out at the wall cap, fail an assertion or hang on open handles, each
 *  only when this node runs them; on the cross-host retry only (never another run on the same node), `lose` emits an
 *  out-of-order batch WANT (the dispatch loses the shard) and `exit` passes but exits non-zero. */
interface NodeCfg {
  readonly timeout?: readonly string[]
  readonly assert?: readonly string[]
  readonly hang?: readonly string[]
  readonly lose?: boolean
  readonly exit?: number
  /** Gate log lines printed verbatim on the first (non-retry) run; every listed file they name fails. */
  readonly lines?: readonly string[]
  /** The queued files a failed pool abandons: `aborted` in the manifest when this node runs them after a failure. */
  readonly abandon?: readonly string[]
  /** Extra lines of a failed first run (a second failure the timeouts do not explain). */
  readonly also?: readonly string[]
  /** A failed run without its per-file verdicts: nothing says what the shard ran. */
  readonly noManifest?: boolean
  /** The phase the 0/K check shard fails on this node. */
  readonly check?: string
  /** Non-retry runs start only once a cross-host retry ran on any node, then stay up (`hang`) or go on (`run`). */
  readonly afterRetry?: 'hang' | 'run'
  /** The timeouts pass on this node once they run alone (the last try). */
  readonly aloneOk?: boolean
  /** Files that time out here in a retry or a last try only. */
  readonly timeoutAgain?: readonly string[]
  /** A re-run on this node ends only once a file of this name is in the gate's directory. */
  readonly hold?: string
  /** Its non-retry runs, or those of these shard specs, print `also` and end as on a node that is lost. */
  readonly unreachable?: true | readonly string[]
  /** So do its re-runs of these kinds. */
  readonly lostAgain?: readonly ('retry' | 'last')[]
  /** Its timed-out files are handed off (`CONTENDED_RETRY_CROSS_HOST`), and its manifest ends in a cut line. */
  readonly corrupt?: boolean
  /** A failed run prints no `GATE_FILE_FAIL_CAUSE` line, or names this cause for its timeouts. */
  readonly cause?: 'none' | 'failure'
  /** Non-retry runs start only once a file of this name is in the gate's directory. */
  readonly waitFor?: string
  /** The retry on this node ends only once a waiting sibling saw it: that sibling was alive during the retry. */
  readonly awaitSibling?: boolean
}

/** One shard process: the runner's verdict lines verbatim in shape (run-fast-tests.sh `[affected-first] FAIL` /
 *  `FAIL [node]` + run-fast-tests.mjs `FLAKE_RETRY_FAIL:`; the last timed-out file as a scoped `TEST_TIMEOUT
 *  tests/<file>:`), its per-file manifest and summary, and the tail pull (`[gate-batch]` markers + inbox): a failing
 *  run stops pulling, as the real pool does. A last try and any other process of the gate on one node at a time print
 *  NOT_ALONE. */
const SHARD_JS = `
const { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } = require('node:fs')
const [node, spec, files, token, cfgJson, kind, dir] = process.argv.slice(1)
const cfg = JSON.parse(cfgJson)[node] ?? {}
const retry = kind === 'retry', last = kind === 'last'
const say = l => console.log(l)
const on = dir + '/on/' + node
mkdirSync(on, { recursive: true })
const here = kind + '-' + process.pid
writeFileSync(on + '/' + here, '')
const alone = () => {
  const others = readdirSync(on).filter(f => f !== here)
  if (last ? others.length : others.some(f => f.startsWith('last-'))) say('NOT_ALONE ' + node + ' ' + here + ' ' + others)
}
alone()
process.on('exit', () => {
  alone()
  rmSync(on + '/' + here)
  writeFileSync(dir + '/' + kind + '-ended-' + node, '')
})
const verdict = (file, v) => say('GATE_FILE_VERDICT ' + JSON.stringify({ file, verdict: v }))
const until = async path => { while (!existsSync(path)) await new Promise(r => setTimeout(r, 10)) }
// A file one of the gate's processes wrote, and time for the coordinator to see its exit.
const settled = async name => { await until(dir + '/' + name); await new Promise(r => setTimeout(r, 200)) }
const passed = [], failed = []
function run(list) {
  const pick = k => list.filter(f => (cfg[k] ?? []).includes(f))
  const timeout = last && cfg.aloneOk ? [] : [...pick('timeout'), ...(kind === 'first' ? [] : pick('timeoutAgain'))]
  const asserted = pick('assert'), hang = pick('hang')
  const lines = kind === 'first' ? (cfg.lines ?? []) : []
  const named = list.filter(f => lines.some(l => l.includes(f)))
  const bad = new Set([...timeout, ...asserted, ...hang, ...named])
  const abandoned = bad.size ? pick('abandon').filter(f => !bad.has(f)) : []
  if (!cfg.noManifest) say('GATE_FILE_PLAN ' + JSON.stringify({ files: list }))
  for (const l of lines) if (named.length) say(l)
  for (const f of list) {
    if (abandoned.includes(f)) { if (!cfg.noManifest) verdict(f, 'aborted') }
    else if (bad.has(f)) {
      failed.push(f)
      if (!cfg.noManifest && !named.includes(f)) verdict(f, timeout.includes(f) ? 'timeout' : 'fail')
    } else {
      passed.push(f)
      if (!cfg.noManifest) verdict(f, 'pass')
    }
  }
  if (cfg.corrupt && bad.size) {
    for (const f of timeout) say('CONTENDED_RETRY_CROSS_HOST file=' + f + ' host=h node=' + node)
    say('GATE_FILE_VERDICT {"file":"tests/a.te')
  }
  // Verbatim lines are from before the runner typed its causes: it says nothing of the files they name.
  for (const f of cfg.cause === 'none' ? [] : [...bad].filter(f => !named.includes(f)))
    say('GATE_FILE_FAIL_CAUSE ' + JSON.stringify({ file: f, cause: timeout.includes(f) ? (cfg.cause ?? 'timeout') : 'failure' }))
  for (const f of timeout) {
    if (f === ${JSON.stringify(TIMED.at(-1))}) {
      say('TEST_TIMEOUT ' + f + ': suite still running at the 60s wall cap (killed)')
      continue
    }
    say('[affected-first] FAIL ' + f + ' at +120.7s — <timeout> — TIMEOUT (>55s) TEST_TIMEOUT ' + f +
      ': suite still running at the 55s wall cap (killed)')
    say('FLAKE_RETRY_FAIL: ' + f + ' — failed again in isolation (hard FAIL)')
    say('  FAIL [' + node + '] ' + f + ' (1 unlisted / 0 cases, 60064ms) — <timeout> — TIMEOUT (>55s)')
  }
  for (const f of asserted) say('  FAIL [' + node + '] ' + f + ' (1 unlisted / 2 cases, 9ms) — case x — AssertionError')
  for (const f of hang)
    say('OPEN_HANDLE_HANG ' + f + ': all 3 test(s) passed but process stayed alive past 60s — unclosed timer')
}
async function main() {
  if (cfg.waitFor && kind === 'first') await settled(cfg.waitFor)
  if (kind === 'first' ? cfg.unreachable === true || cfg.unreachable?.includes(spec) : cfg.lostAgain?.includes(kind)) {
    for (const l of cfg.also ?? []) say(l)
    say('[pool-scheduler] remote-gate: no verdict @' + node + ' reason=ssh_unreachable error=timeout (exit 75)')
    return void (process.exitCode = 75)
  }
  if (cfg.afterRetry && kind === 'first') {
    await until(dir + '/retried')
    say('SIBLING_ALIVE_DURING_RETRY')
    writeFileSync(dir + '/sibling-alive', '')
    if (cfg.afterRetry === 'hang') return void setInterval(() => {}, 1000)
  }
  say('worker-gate shard: ' + spec + ' role=tests')
  if (!token) {
    // The 0/K check shard: no file, no tail pull.
    if (!cfg.check) return say('worker-gate: PASS (1s)')
    say('worker-gate: FAILED_PHASES=' + cfg.check)
    say('worker-gate: FAIL (1s)')
    return void (process.exitCode = 1)
  }
  if (files) run(files.split(','))
  if (cfg.lose && retry) {
    say('[gate-batch] WANT ' + token + ' 7 /w/.kovo/gate-batches/' + token)
    return void setInterval(() => {}, 1000)
  }
  const inbox = dir + '/.kovo/gate-batches/' + token
  mkdirSync(inbox, { recursive: true })
  for (let n = 1; failed.length === 0; n++) {
    say('[gate-batch] WANT ' + token + ' ' + n + ' ' + inbox)
    await until(inbox + '/' + n)
    const batch = readFileSync(inbox + '/' + n, 'utf8').split('\\n').filter(Boolean)
    if (batch[0] === 'END') break
    run(batch)
    if (failed.length === 0) say('[gate-batch] DONE ' + token + ' ' + n + ' files=' + batch.length + ' rc=0')
  }
  say('GATE_FILE_MS ' + JSON.stringify(Object.fromEntries(passed.map(f => [f, 5]))))
  const total = passed.length + failed.length
  say('Fast-test summary (1.0s): ' + passed.length + '/' + total + ' files passed, ' + failed.length + ' failed (' +
    passed.length + '/' + total + ' cases passed, ' + failed.length + ' unlisted fail, 0 quarantined fail, 0 skipped)')
  if (retry) writeFileSync(dir + '/retried', '')
  if (last) writeFileSync(dir + '/last-ran', '')
  if (kind !== 'first' && cfg.hold) await settled(cfg.hold)
  if (retry && cfg.awaitSibling) await until(dir + '/sibling-alive')
  if (failed.length > 0) {
    say('worker-gate: FAILED_PHASES=fast behavioral suites / quarantine / orphan check')
    for (const l of cfg.also ?? []) say(l)
    say('worker-gate: FAIL (1s)')
    process.exitCode = 1
  } else {
    say('worker-gate: PASS (1s)')
    process.exitCode = kind === 'first' ? 0 : (cfg.exit ?? 0)
  }
}
main()
`

const nodeOf = (i: number): ShardNode => ({
  name: `kovo-worker-${i}`,
  host: LOCAL_SHARD_HOST, // batches are delivered in place, no ssh
  leaseId: `L${i}`,
  capacity: 8,
})

/** The gate's plan: static heads per shard, the tail queue, and how many nodes are leased at start. */
interface Plan {
  readonly heads: readonly (readonly string[])[]
  readonly batches: readonly (readonly string[])[]
  readonly nodes: number
  /** Selected files that read build/: >= 1 puts a `0/K` check shard on node 1 and the heads on nodes 2..K+1. */
  readonly buildConsumers: readonly string[]
}
const B = 'tests/b.test.ts'
const HEAD_1 = ['tests/a.test.ts', ...TIMED, A, ...LIVE]
const TWO: Plan = { heads: [HEAD_1, [B]], batches: [], nodes: 2, buildConsumers: [] }

async function gate(
  t: TestContext,
  cfg: Readonly<Record<string, NodeCfg>>,
  { heads, batches, nodes, buildConsumers }: Plan = TWO,
  drop: Drop | null = null,
  /** Load per core by node name once a shard joined it (default 0), now: the last try takes the lowest up to 1, a node
   *  the gate does not hold included. */
  load: Readonly<Record<string, number>> | ((dir: string) => Readonly<Record<string, number>>) = {},
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cross-host-timeout-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const ctl = new AbortController()
  const released: string[] = []
  const said: string[] = []
  const booked: string[] = []
  const runs: Array<{ node: string; spec: string; kind: string; files: readonly string[] }> = []
  const lists = Object.fromEntries(heads.map((h, i) => [`${i + 1}/${heads.length}`, h]))
  const selected = [...heads, ...batches].flat()
  const total = selected.length
  const deps: ShardedGateDeps = {
    ...defaultShardedGateDeps(),
    placeNodes: async () => ({
      nodes: Array.from({ length: nodes }, (_, i) => nodeOf(i + 1)),
      unplaced: [],
      demand: false,
    }),
    attachNode: async () => ({ node: null, demand: false }),
    idleNode: async (busy, idle) => {
      const loads = typeof load === 'function' ? load(dir) : load
      const held = [...busy, ...idle].map(n => n.name)
      const others = Object.keys(loads).filter(name => !held.includes(name))
      const free = [...idle, ...others.map(name => ({ ...nodeOf(0), name, leaseId: `L-${name}` }))]
      const at = free
        .map(node => ({ node, load: checkLoad(node.name, loads[node.name] ?? 0) }))
        .sort((a, b) => a.load.withShardPerCore - b.load.withShardPerCore)
      const [best] = at
      return best?.load.verdict === 'fits'
        ? { kind: 'calm', ...best }
        : { kind: 'none_calm', over: at.map(n => n.load) }
    },
    othersLoad: async node => others(node.name, 'fits'),
    book: (node, alone) => void booked.push(`${node.name}:${alone ? 'task' : 'shard'}`),
    attachPollMs: async () => 20,
    clearDemand: () => {},
    release: n => void released.push(n.name),
    heartbeat: () => () => {},
    selectFiles: async () => ({
      kind: 'selected',
      lane: 'graph',
      reason: 'graph',
      files: selected,
      total,
      buildConsumers,
    }),
    planShards: async () => ({
      kind: 'planned',
      lane: 'graph',
      reason: 'graph',
      files: total,
      total,
      lists,
      batches,
    }),
    shardArgv: (_req: ShardedGateRequest, shard: Shard) => {
      const kind = shard.alone ? 'last' : shard.logPath.endsWith('.retry') ? 'retry' : 'first'
      runs.push({ node: shard.node.name, spec: shard.spec, kind, files: shard.files })
      const args = [shard.node.name, shard.spec, shard.files.join(','), shard.token ?? '']
      return [process.execPath, '-e', SHARD_JS, ...args, JSON.stringify(cfg), kind, dir]
    },
    log: line => void said.push(line),
    ...drop?.over?.(() => ctl.abort()),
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
    dropped: drop && ctl.signal,
    placeFirst: async () => assert.fail('shard 1 is leased at start'),
  }
  /** The shard processes of this gate still running. */
  const alive = () =>
    execFileSync('ps', ['-axww', '-o', 'args='], { encoding: 'utf8', maxBuffer: Infinity })
      .split('\n')
      .filter(args => args.split(' ').includes(dir))
  const running = runShardedRemoteGate(req, deps)
  let droppedAt = 0
  if (drop?.once) {
    while (!drop.once(dir, alive().length)) await delay(5)
    droppedAt = Date.now()
    ctl.abort()
  }
  const r = await running
  const log = existsSync(req.logPath) ? readFileSync(req.logPath, 'utf8') : ''
  assert.doesNotMatch(log, /NOT_ALONE/)
  return { r, runs, log, alive, released, said, booked, tookMs: Date.now() - droppedAt }
}
const checkLoad = (node: string, withShardPerCore: number): CheckFloorLoad => ({
  node,
  checks: 0,
  loadCores: withShardPerCore * 32,
  loadPerUsableCore: withShardPerCore,
  withShardPerCore,
  verdict: withShardPerCore > 1 ? 'over' : 'fits',
})
/** What other work does to the 32-core node of an ended last try. */
const others = (node: string, verdict: ForeignLoadCheck['verdict']): ForeignLoadCheck => {
  const perCore = { over: 1.2, fits: 0.3, unknown: null }[verdict]
  return { node, foreignCores: perCore && perCore * 32 - 1, withShardPerCore: perCore, verdict }
}
const readGateLog = (dir: string) => {
  const path = join(dir, 'gate.log')
  return existsSync(path) ? readFileSync(path, 'utf8') : ''
}
/** When the train drops the gate: `once` its processes got there, or inside a step of `over`. */
interface Drop {
  readonly once?: (dir: string, alive: number) => boolean
  readonly over?: (drop: () => void) => Partial<ShardedGateDeps>
}

test('six wall-cap timeouts that all pass on another host: the gate goes on and PASSes', async t => {
  const { r, runs, log } = await gate(t, {
    'kovo-worker-1': { timeout: TIMED },
    'kovo-worker-2': { afterRetry: 'run', awaitSibling: true },
  })
  assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
  assert.deepEqual(runs.slice(2), [
    { node: 'kovo-worker-2', spec: '1/2', kind: 'retry', files: [...TIMED].sort() },
  ])
  assert.match(
    log,
    /GATE_CROSS_HOST_RETRY shard=1\/2 from=kovo-worker-1 to=kovo-worker-2 exit=0 files=6 passed=6 failed_again=0 overloaded=0 timed_out=6 decides=host_cleared/,
  )
  assert.match(log, /^\[sharded-gate\] PASS$/m)
  assert.ok(
    log.includes(
      `\n[sharded-gate] HOST_TIMEOUT_CLEARED shard=1/2 from=kovo-worker-1 to=kovo-worker-2 files=${[...TIMED].sort().join(',')}\n`,
    ),
  )
  assert.match(log, /^==== shard 2\/2 @ kovo-worker-2 \(exit 0\)$/m, 'the sibling ran to its end')
  assert.match(log, /^SIBLING_ALIVE_DURING_RETRY$/m)
  assert.doesNotMatch(log, /INCONCLUSIVE|cancelled/)
})

test('a cleared shard is no evidence against its slow node, and never a pass there', async t => {
  const { log } = await gate(t, { 'kovo-worker-1': { timeout: TIMED } })
  const hosts = gateLogHostRuns(log, 'kovo-worker-1', 'b'.repeat(40))
  const slow = hosts.filter(h => h.node === 'kovo-worker-1')
  assert.deepEqual(
    slow.map(h => h.failed),
    [[...TIMED].sort()],
  )
  assert.ok(TIMED.every(f => !slow[0].ran?.includes(f)))
  const stateDir = mkdtempSync(join(tmpdir(), 'cleared-timeout-evidence-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const logPath = join(stateDir, 'gate.log')
  writeFileSync(logPath, log)
  const said: string[] = []
  const say = (l: string) => void said.push(l)
  const recorder = createGateHealthRecorder({
    ...{ stateDir, dryRun: false, now: Date.now, say },
    nodes: () => [],
  })
  recorder.gate({
    ...{ host: 'kovo-worker-1', sha: 'b'.repeat(40) },
    ...{ logPath, unavailable: false },
  })
  recorder.flush()
  assert.deepEqual([readHealthRows(stateDir, say), said], [[], []])
  // The gate as a whole has no failing test: the retry decided those files.
  assert.deepEqual(failingTestFilesFromGateLog(log), [])
})

test('files a timed-out shard abandoned, and queued batches with no shard left to pull them, still run', async t => {
  const rest = ['tests/late-1.test.ts', 'tests/late-2.test.ts']
  const tail = [['tests/tail-1.test.ts'], ['tests/tail-2.test.ts']]
  const plan: Plan = {
    heads: [
      [TIMED[0], 'tests/a.test.ts', ...rest],
      [TIMED[1], B],
    ],
    batches: tail,
    nodes: 2,
    buildConsumers: [],
  }
  const { r, runs, log } = await gate(
    t,
    {
      'kovo-worker-1': { timeout: [TIMED[0]], abandon: rest },
      // Shard 2 times out as well, abandoning nothing: both shards are gone and the whole queue is left.
      'kovo-worker-2': { timeout: [TIMED[1]] },
    },
    plan,
  )
  assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
  const retries = runs.filter(x => x.kind === 'retry')
  assert.deepEqual(
    retries.map(x => [x.node, x.spec, x.files]).sort(),
    [
      ['kovo-worker-1', '2/2', [TIMED[1]]],
      ['kovo-worker-2', '1/2', [TIMED[0]]],
    ],
    'each timed-out shard gets its own retry, on another node',
  )
  // The rest of shard 1 runs where its retry passed, under its own spec.
  assert.ok(
    runs.some(
      x =>
        x.kind === 'first' &&
        x.node === 'kovo-worker-2' &&
        x.spec === '1/2' &&
        x.files.join() === rest.join(),
    ),
    JSON.stringify(runs),
  )
  assert.match(log, /SHARD_GATE_CONTINUE shard=1\/2@kovo-worker-2 after=kovo-worker-1 head=2/)
  for (const f of [...rest, ...tail.flat()])
    assert.ok(log.includes(`GATE_FILE_VERDICT {"file":"${f}","verdict":"pass"}`), f)
})

test('two shards time out with nothing left of their own: the queued batches still get a shard', async t => {
  const plan: Plan = {
    heads: [[TIMED[0]], [TIMED[1]]],
    batches: [['tests/tail-1.test.ts'], ['tests/tail-2.test.ts']],
    nodes: 2,
    buildConsumers: [],
  }
  const { r, runs, log } = await gate(
    t,
    { 'kovo-worker-1': { timeout: [TIMED[0]] }, 'kovo-worker-2': { timeout: [TIMED[1]] } },
    plan,
  )
  assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
  // Each shard's retry, then one shard for the queue (its head is the next batch), or one per cleared shard.
  assert.equal(runs.filter(x => x.kind === 'retry').length, 2)
  assert.deepEqual(runs.filter(x => x.kind === 'first')[2].files, ['tests/tail-1.test.ts'])
  assert.match(log, /GATE_FILE_VERDICT {"file":"tests\/tail-2\.test\.ts","verdict":"pass"}/)
})

test('beside a dedicated check shard: the continued shard keeps the spec that prebuilds, and the cover holds', async t => {
  const ui = 'tests/needs-build.test.ts'
  const plan: Plan = {
    heads: [[TIMED[0], ui], [B]],
    batches: [],
    nodes: 3,
    buildConsumers: [ui],
  }
  const { r, runs, log } = await gate(
    t,
    { 'kovo-worker-2': { timeout: [TIMED[0]], abandon: [ui] } },
    plan,
  )
  assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
  assert.match(log, /CHECK_LANE=dedicated/)
  // Only a `1/K` command prebuilds (remote-sharded-gate.mts shardGateCmd).
  assert.deepEqual(runs.at(-1)?.files, [ui])
  assert.equal(runs.at(-1)?.spec, '1/2')
})

test('a batch handed to a shard that then timed out runs again elsewhere, file by file', async t => {
  const batch = [TIMED[2], 'tests/tail-1.test.ts', 'tests/tail-2.test.ts']
  const plan: Plan = {
    heads: [['tests/a.test.ts'], [B]],
    batches: [batch],
    nodes: 2,
    buildConsumers: [],
  }
  const { r, runs, log } = await gate(
    t,
    {
      'kovo-worker-1': { timeout: [TIMED[2]], abandon: ['tests/tail-2.test.ts'] },
      'kovo-worker-2': { afterRetry: 'run' },
    },
    plan,
  )
  assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
  assert.deepEqual(
    runs.slice(2).map(x => [x.node, x.kind, x.files]),
    [
      ['kovo-worker-2', 'retry', [TIMED[2]]],
      ['kovo-worker-2', 'first', ['tests/tail-2.test.ts']],
    ],
  )
})

test('the continued shard times out too: its files get their own retry and the gate still PASSes', async t => {
  const late = 'tests/late-1.test.ts'
  const plan: Plan = { heads: [[TIMED[0], late], [B]], batches: [], nodes: 2, buildConsumers: [] }
  const { r, runs, log } = await gate(
    t,
    {
      'kovo-worker-1': { timeout: [TIMED[0]], abandon: [late] },
      'kovo-worker-2': { timeout: [late] },
    },
    plan,
  )
  assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
  assert.deepEqual(
    runs.slice(2).map(x => [x.node, x.kind, x.files]),
    [
      ['kovo-worker-2', 'retry', [TIMED[0]]],
      ['kovo-worker-2', 'first', [late]],
      ['kovo-worker-1', 'retry', [late]],
    ],
  )
})

test('no host for the retry: the FAIL stands, the siblings are cancelled and nothing re-runs', async t => {
  // One leased shard node, and no other node takes a shard: the retry has no other host.
  const plan: Plan = {
    heads: [[TIMED[0], B], ['tests/tail-1.test.ts']],
    batches: [],
    nodes: 1,
    buildConsumers: [],
  }
  const { r, runs, log } = await gate(t, { 'kovo-worker-1': { timeout: [TIMED[0]] } }, plan)
  assert.deepEqual([r?.ok, r?.unavailable], [false, false], log)
  assert.equal(runs.length, 1)
  assert.match(log, /GATE_CROSS_HOST_RETRY_SKIPPED shard=1\/\d@kovo-worker-1 reason=no_free_host/)
  assert.match(
    log,
    /^\[sharded-gate\] FAIL: shard 1\/\d @ kovo-worker-1 exited 1; siblings cancelled$/m,
  )
  assert.doesNotMatch(log, /HOST_TIMEOUT_CLEARED|INCONCLUSIVE/)
})

test('an assertion failure cancels a running sibling at once, before any retry', async t => {
  const { r, log } = await gate(t, {
    'kovo-worker-1': { assert: [A] },
    'kovo-worker-2': { afterRetry: 'hang' },
  })
  assert.deepEqual([r?.ok, r?.unavailable], [false, false], log)
  assert.match(log, /^==== shard 2\/2 @ kovo-worker-2 \(exit \d+, cancelled\)$/m)
  assert.doesNotMatch(log, /SIBLING_ALIVE_DURING_RETRY|SHARD_GATE_HOLD|HOST_TIMEOUT_CLEARED/)
})

test('a sibling fails an assertion after a cleared timeout: the gate FAILs and blames only that test', async t => {
  const { r, log } = await gate(t, {
    'kovo-worker-1': { timeout: [TIMED[0]] },
    'kovo-worker-2': { afterRetry: 'run', assert: [B] },
  })
  assert.deepEqual([r?.ok, r?.unavailable], [false, false], log)
  assert.match(log, /^\[sharded-gate\] FAIL: shard 2\/2 @ kovo-worker-2 exited 1/m)
  assert.deepEqual(failingTestFilesFromGateLog(log), [B])
})

test('a check fails after a cleared timeout: the gate FAILs on that check, not on the fast suites', async t => {
  const ui = 'tests/needs-build.test.ts'
  const plan: Plan = { heads: [[TIMED[0], ui], [B]], batches: [], nodes: 3, buildConsumers: [ui] }
  const check = 'static: no-script-bloat'
  // Cleared by the first retry, then by the last try: the retry it lost names the fast suites as well.
  for (const [waitFor, retryHost] of [
    ['retried', {}],
    ['last-ran', { timeout: [TIMED[0]], aloneOk: true }],
  ] as const) {
    const { r, log } = await gate(
      t,
      {
        'kovo-worker-1': { ...retryHost, check, waitFor },
        'kovo-worker-2': { timeout: [TIMED[0]], aloneOk: true },
        'kovo-worker-3': retryHost,
      },
      plan,
    )
    assert.deepEqual([r?.ok, r?.unavailable], [false, false], log)
    assert.deepEqual(
      parseFailedPhases(log).map(p => p.label),
      [check],
    )
    assert.deepEqual(failingTestFilesFromGateLog(log), [])
  }
})

test('timeouts the shard log does not account for file by file never PASS: siblings cancelled, INCONCLUSIVE', async t => {
  for (const cfg of [
    { noManifest: true },
    { also: ['worker-gate: INFRA_PHASES=typecheck'] },
  ] satisfies NodeCfg[]) {
    const { r, log } = await gate(t, {
      'kovo-worker-1': { timeout: TIMED, ...cfg },
      'kovo-worker-2': { afterRetry: 'hang' },
    })
    assert.deepEqual([r?.ok, r?.unavailable], [false, true], log)
    assert.match(
      log,
      /^\[sharded-gate\] INCONCLUSIVE \(host_timeout\): shard 1\/2 @ kovo-worker-1 timed out /m,
    )
    assert.match(log, /^==== shard 2\/2 @ kovo-worker-2 \(exit \d+, cancelled\)$/m)
    assert.doesNotMatch(log, /^\[sharded-gate\] PASS/m)
  }
})

test('a failure no test file names beside the timeouts: every file passes elsewhere, yet the FAIL stands', async t => {
  for (const line of [
    '  STALE stale quarantine entry — remove: tests/a.test.ts :: x (passed 2/2)',
    'FAIL: benchmarks/results/ drift detected during fast-test run (1 change(s)):',
  ]) {
    const { r, log } = await gate(t, {
      'kovo-worker-1': { timeout: TIMED, also: [line] },
      'kovo-worker-2': { afterRetry: 'hang' },
    })
    assert.deepEqual([r?.ok, r?.unavailable], [false, false], log)
    assert.match(log, /files=6 passed=6 failed_again=0 .* decides=fail_stands$/m)
    assert.match(log, /^==== shard 2\/2 @ kovo-worker-2 \(exit \d+, cancelled\)$/m)
    assert.doesNotMatch(log, /INCONCLUSIVE|^\[sharded-gate\] PASS/m)
  }
})

test('one assertion failure among the timeouts: every file passes elsewhere, yet the FAIL stands', async t => {
  const { r, log } = await gate(t, { 'kovo-worker-1': { timeout: TIMED, assert: [A] } })
  assert.deepEqual([r?.ok, r?.unavailable], [false, false])
  // The shared classifier fails closed log-wide: an assertion anywhere voids every file's timeout evidence.
  assert.match(log, /files=7 passed=7 failed_again=0 overloaded=0 timed_out=0 decides=fail_stands/)
  assert.doesNotMatch(log, /INCONCLUSIVE/)
})

test('an open-handle hang among the timeouts is no wall-cap timeout: the FAIL stands', async t => {
  const { r, log } = await gate(t, {
    'kovo-worker-1': { timeout: TIMED.slice(1), hang: [TIMED[0]] },
  })
  assert.deepEqual([r?.ok, r?.unavailable], [false, false])
  assert.match(log, /files=6 passed=6 failed_again=0 overloaded=0 timed_out=5 decides=fail_stands/)
})

test('a file that times out on both hosts and in its last try: the FAIL stands and names that run', async t => {
  const cfg = {
    'kovo-worker-1': { timeout: TIMED, abandon: LIVE },
    'kovo-worker-2': { timeout: [TIMED[2]], afterRetry: 'hang' as const, awaitSibling: true },
  }
  const { r, runs, log } = await gate(t, cfg)
  assert.deepEqual([r?.ok, r?.unavailable], [false, false])
  // Its sibling ran on during both retries and was cancelled only once the last try had failed; nothing else started.
  assert.match(log, /^SIBLING_ALIVE_DURING_RETRY$/m)
  assert.match(log, /^==== shard 2\/2 @ kovo-worker-2 \(exit \d+, cancelled\)$/m)
  assert.deepEqual(
    runs.slice(2).map(x => [x.node, x.kind, x.files]),
    [
      ['kovo-worker-2', 'retry', [...TIMED].sort()],
      ['kovo-worker-1', 'last', [TIMED[2]]], // the other five passed on node 2
    ],
  )
  assert.match(log, /files=6 passed=5 failed_again=1 overloaded=0 timed_out=6 decides=last_try/)
  assert.match(
    log,
    /from=kovo-worker-2 to=kovo-worker-1 exit=1 files=1 passed=0 failed_again=1 .* decides=fail_stands try=last/,
  )
  assert.match(
    log.split('\n==== shard ')[0],
    /^\[sharded-gate\] shard 1\/2 @ kovo-worker-1: timed out on a second host too, then failed its last try, alone on kovo-worker-1$/m,
  )
  assert.doesNotMatch(log, /INCONCLUSIVE|HOST_TIMEOUT_CLEARED/)
})

/** `TIMED[0]` times out on both nodes of a two-shard gate. */
const TWICE = {
  'kovo-worker-1': { timeout: [TIMED[0]] },
  'kovo-worker-2': { timeout: [TIMED[0]] },
} satisfies Record<string, NodeCfg>

test('timeouts on both hosts that pass alone on the least loaded calm node: the gate goes on and PASSes', async t => {
  const plan: Plan = { ...TWO, heads: [[TIMED[0], TIMED[1], 'tests/late-1.test.ts'], [B]] }
  for (const [load, to, books] of [
    // Its own node is booked down for the try; a new lease says one task from the start. The shard that goes on there
    // gets a shard's cores again.
    [
      { 'kovo-worker-1': 0.5, 'kovo-worker-9': 1 },
      'kovo-worker-1',
      ['kovo-worker-1:task', 'kovo-worker-1:shard'],
    ],
    [{ 'kovo-worker-1': 1, 'kovo-worker-9': 0.5 }, 'kovo-worker-9', ['kovo-worker-9:shard']],
  ] as const) {
    const cfg = {
      'kovo-worker-1': {
        timeout: [TIMED[0], TIMED[1]],
        abandon: ['tests/late-1.test.ts'],
        aloneOk: true,
      },
      // The second node passes one of the two: that pass counts, and the last try runs the other alone.
      'kovo-worker-2': { timeout: [TIMED[0]], waitFor: 'last-ran' },
    }
    const { r, runs, log, released, booked } = await gate(t, cfg, plan, null, load)
    assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
    assert.deepEqual(booked, books)
    assert.deepEqual(
      runs.slice(2).map(x => [x.node, x.kind, x.spec, x.files]),
      [
        ['kovo-worker-2', 'retry', '1/2', [TIMED[0], TIMED[1]]],
        [to, 'last', '1/2', [TIMED[0]]],
        [to, 'first', '1/2', ['tests/late-1.test.ts']],
      ],
    )
    for (const [on, file] of [
      ['kovo-worker-2', TIMED[1]],
      [to, TIMED[0]],
    ])
      assert.ok(
        log.includes(
          `\n[sharded-gate] HOST_TIMEOUT_CLEARED shard=1/2 from=kovo-worker-1 to=${on} files=${file}\n`,
        ),
      )
    assert.match(log, /passed=1 failed_again=1 .* decides=last_try$/m)
    assert.match(log, /exit=0 files=1 passed=1 failed_again=0 .* decides=host_cleared try=last$/m)
    assert.deepEqual(failingTestFilesFromGateLog(log), [])
    assert.deepEqual([...released].sort(), [...new Set(['kovo-worker-1', 'kovo-worker-2', to])])
  }
})

test('the last try runs one test process at a time, without the retries of the runner, and only tests', () => {
  const at = { node: nodeOf(1), spec: '1/2', logPath: 'x', files: [TIMED[0]], token: 'g-1-last' }
  const cmd = (priorityLane: 'landing' | 'speculative', alone: boolean) =>
    shardGateCmd(
      {
        gateCmd: 'bash scripts/worker-gate.sh',
        priorityLane,
        shardRequest: DEFAULT_SHARD_REQUEST,
      },
      { ...at, role: 'tests', alone },
    )
  for (const lane of ['landing', 'speculative'] as const)
    assert.match(
      cmd(lane, true),
      / ?KOVO_FAST_TEST_JOBS=1 KOVO_WARM_POOL=0 KOVO_NO_FLAKE_RETRY=1 .*--shard-role tests/,
    )
  assert.doesNotMatch(cmd('landing', false), /FAST_TEST_JOBS|WARM_POOL|FLAKE_RETRY/)
})

test('no node is idle: the last try waits for one, and no other shard or retry joins it there', async t => {
  // Shard 2 times out while shard 1's last try holds node 1, the only other node: its retry waits for that node.
  const plan: Plan = { ...TWO, heads: [[TIMED[0]], [TIMED[1]]] }
  const { r, runs, log } = await gate(
    t,
    {
      'kovo-worker-1': {
        timeout: [TIMED[0]],
        aloneOk: true,
        hold: 'first-ended-kovo-worker-2',
      },
      'kovo-worker-2': { timeout: [TIMED[0], TIMED[1]], waitFor: 'last-ran' },
    },
    plan,
  )
  assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
  assert.deepEqual(
    runs.slice(2).map(x => [x.node, x.kind, x.files]),
    [
      ['kovo-worker-2', 'retry', [TIMED[0]]],
      ['kovo-worker-1', 'last', [TIMED[0]]],
      ['kovo-worker-1', 'retry', [TIMED[1]]],
    ],
  )
})

test('one failure that is no timeout, or evidence without its typed cause, gets no last try', async t => {
  const one = { timeout: [TIMED[0]], aloneOk: true }
  for (const [first, second] of [
    [one, { assert: [TIMED[0]] }],
    [one, { ...one, also: ['worker-gate: INFRA_PHASES=typecheck'] }],
    [one, { ...one, noManifest: true }],
    [{ ...one, cause: 'none' }, one],
    [one, { ...one, cause: 'none' }],
    // The wall cap killed it, but one of its runs failed an assertion before.
    [one, { ...one, cause: 'failure' }],
  ] satisfies [NodeCfg, NodeCfg][]) {
    const { r, runs, log } = await gate(t, { 'kovo-worker-1': first, 'kovo-worker-2': second })
    assert.deepEqual([r?.ok, r?.unavailable], [false, false], log)
    assert.deepEqual(
      runs.map(x => x.kind),
      ['first', 'first', 'retry'],
    )
    assert.match(log, /decides=fail_stands$/m)
  }
})

test('a timeout whose isolated re-run failed an assertion is not cleared by a pass on another host', async t => {
  // Its FAIL row shows the first run, the timeout; only the typed cause knows about the re-run.
  const { r, runs, log } = await gate(t, {
    'kovo-worker-1': { timeout: [TIMED[0]], cause: 'failure' },
    'kovo-worker-2': { afterRetry: 'run' },
  })
  assert.deepEqual([r?.ok, r?.unavailable], [false, false], log)
  assert.deepEqual(
    runs.map(x => x.kind),
    ['first', 'first', 'retry'],
  )
  assert.match(log, /exit=0 files=1 passed=1 failed_again=0 .* decides=fail_stands$/m)
  assert.match(log, /^==== shard 2\/2 @ kovo-worker-2 \(exit \d+, cancelled\)$/m)
  assert.doesNotMatch(log, /SIBLING_ALIVE_DURING_RETRY|HOST_TIMEOUT_CLEARED|INCONCLUSIVE/)
  assert.deepEqual(failingTestFilesFromGateLog(log), [TIMED[0]])
})

test('a gate log without typed causes keeps the rule its FAIL rows alone give', async t => {
  const { r, log } = await gate(t, { 'kovo-worker-1': { timeout: TIMED, cause: 'none' } })
  assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
  assert.match(log, /decides=host_cleared$/m)
})

/** What ran on `node`, in order: spec, kind and the files it started with. */
const headsOf = (runs: Awaited<ReturnType<typeof gate>>['runs'], node: string) =>
  runs.filter(x => x.node === node).map(x => [x.spec, x.kind, x.files])
const passesOf = (log: string) =>
  [...log.matchAll(/^GATE_FILE_VERDICT {"file":"(\S+)","verdict":"pass"}$/gm)].map(m => m[1])

test('a node is lost after another shard was cleared: its file runs elsewhere and nothing is blamed', async t => {
  const { r, runs, log } = await gate(t, {
    'kovo-worker-1': { timeout: [TIMED[0], TIMED[1]] },
    'kovo-worker-2': { unreachable: true, waitFor: 'retry-ended-kovo-worker-2' },
  })
  assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
  assert.match(log, /decides=host_cleared/)
  assert.deepEqual(headsOf(runs, 'kovo-worker-1').at(-1), ['2/2', 'first', [B]])
  assert.deepEqual(failingTestFilesFromGateLog(log), [])
})

test('a shard is lost at the start: the running shards pull its files and the gate PASSes', async t => {
  const lost = ['tests/l-1.test.ts', 'tests/l-2.test.ts', 'tests/l-3.test.ts']
  const plan: Plan = {
    ...TWO,
    heads: [['tests/a.test.ts'], [B], lost],
    batches: [['tests/tail-1.test.ts']],
    nodes: 3,
  }
  const up: NodeCfg = { waitFor: 'first-ended-kovo-worker-3' }
  const row = `  FAIL ${lost[0]} (1 unlisted / 2 cases, 9ms) — x — boom`
  const { r, runs, log } = await gate(
    t,
    {
      'kovo-worker-1': up,
      'kovo-worker-2': up,
      'kovo-worker-3': { unreachable: true, also: [row] },
    },
    plan,
  )
  assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
  assert.equal(runs.length, 3, 'no new shard: the running ones take the files')
  assert.deepEqual(passesOf(log).sort(), [...plan.heads, ...plan.batches].flat().sort())
  assert.match(
    log,
    /SHARD_GATE_LOST shard=3\/3@kovo-worker-3 files=3 log=\S+\.shard-3 last=".*reason=ssh_unreachable error=timeout/,
  )
  // Its own log keeps what it printed; the gate log holds no run of it.
  assert.doesNotMatch(log, /^==== shard 3\/3|^ {2}FAIL /m)
  const [, done, planned] = /batches=(\d+)\/(\d+)/.exec(log) ?? []
  assert.equal(done, planned)
})

/** merge-batch-8-agents_systemic-690183d632, 2027-01-02 04:23Z. */
test('the follow-up shard of a cleared one is lost after the others finished: only its files run again', async t => {
  const rest = ['tests/late-1.test.ts', 'tests/late-2.test.ts']
  const plan: Plan = {
    ...TWO,
    heads: [['tests/a.test.ts'], [B], [TIMED[0], 'tests/c.test.ts', ...rest]],
    nodes: 3,
  }
  const { r, runs, log } = await gate(
    t,
    {
      'kovo-worker-1': { unreachable: ['3/3'] },
      'kovo-worker-3': {
        timeout: [TIMED[0]],
        abandon: rest,
        waitFor: 'first-ended-kovo-worker-2',
      },
    },
    plan,
  )
  assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
  assert.deepEqual(
    runs.slice(3).map(x => [x.node, x.spec, x.kind, x.files]),
    [
      ['kovo-worker-1', '3/3', 'retry', [TIMED[0]]],
      ['kovo-worker-1', '3/3', 'first', rest],
      ['kovo-worker-2', '3/3', 'first', rest],
    ],
  )
  assert.match(log, /SHARD_GATE_LOST shard=3\/3@kovo-worker-1 files=2 log=\S+\.shard-3-c1 /)
})

test('the check shard and the shard that prebuilds are lost: the last node does both, under their own specs', async t => {
  const ui = 'tests/needs-build.test.ts'
  const plan: Plan = {
    heads: [[ui, 'tests/a.test.ts'], [B]],
    batches: [['tests/tail-1.test.ts']],
    nodes: 3,
    buildConsumers: [ui],
  }
  const { r, runs, log } = await gate(
    t,
    {
      'kovo-worker-1': { unreachable: true },
      'kovo-worker-2': { unreachable: true, waitFor: 'first-ended-kovo-worker-1' },
      'kovo-worker-3': { waitFor: 'first-ended-kovo-worker-2' },
    },
    plan,
  )
  assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
  assert.match(log, /CHECK_LANE=dedicated/)
  assert.equal(headsOf(runs, 'kovo-worker-1').length, 1, 'nothing more starts on a lost node')
  const last = headsOf(runs, 'kovo-worker-3')
  assert.ok(
    last.some(([spec]) => spec === '0/2'),
    JSON.stringify(runs),
  )
  assert.deepEqual(
    last.find(([spec]) => spec === '1/2'),
    ['1/2', 'first', plan.heads[0]],
  )
  assert.deepEqual(passesOf(log).sort(), [...plan.heads, ...plan.batches].flat().sort())
})

test('the check shard is lost and its checks fail on the next node: the gate FAILs on that check', async t => {
  const plan: Plan = {
    heads: [['tests/needs-build.test.ts'], [B]],
    batches: [],
    nodes: 3,
    buildConsumers: ['tests/needs-build.test.ts'],
  }
  const checks: NodeCfg = { check: 'typecheck' }
  const { r, log } = await gate(
    t,
    {
      'kovo-worker-1': { unreachable: true },
      'kovo-worker-2': checks,
      'kovo-worker-3': checks,
    },
    plan,
  )
  assert.deepEqual([r?.ok, r?.unavailable], [false, false], log)
  assert.deepEqual(
    parseFailedPhases(log).map(p => p.label),
    ['typecheck'],
  )
})

test('every node is lost: no verdict, nobody is blamed and no single machine runs the selection', async t => {
  const { r, runs, log, said } = await gate(t, {
    'kovo-worker-1': { unreachable: true },
    'kovo-worker-2': { unreachable: true, waitFor: 'first-ended-kovo-worker-1' },
  })
  assert.deepEqual([r?.ok, r?.unavailable], [false, true], log)
  assert.equal(headsOf(runs, 'kovo-worker-1').length, 1)
  assert.ok(headsOf(runs, 'kovo-worker-2').length <= 2, JSON.stringify(runs))
  assert.match(log, /INCONCLUSIVE \(no_verdict\): .*no other node can take its work/)
  assert.deepEqual(failingTestFilesFromGateLog(log), [])
  assert.doesNotMatch(said.join('\n'), /single-node gate/)
})

test('a shard is lost beside a real failure: the gate FAILs and names that test alone', async t => {
  const plan: Plan = { ...TWO, heads: [['tests/a.test.ts'], [A], [B]], nodes: 3 }
  const row = '  FAIL tests/a.test.ts (1 unlisted / 2 cases, 9ms) — x — boom'
  const { r, runs, log } = await gate(
    t,
    {
      'kovo-worker-1': { unreachable: true, also: [row] },
      'kovo-worker-2': { assert: [A], waitFor: 'first-ended-kovo-worker-1' },
      'kovo-worker-3': { assert: [A] },
    },
    plan,
  )
  assert.deepEqual([r?.ok, r?.unavailable], [false, false], log)
  assert.deepEqual(failingTestFilesFromGateLog(log), [A])
  const retry = runs.find(x => x.kind === 'retry')
  assert.equal(retry?.node, 'kovo-worker-3', 'the lost node gets no retry either')
})

test('a second timed-out shard re-runs on the idle node, not beside the retry of the first', async t => {
  const plan: Plan = { ...TWO, heads: [[B], [TIMED[1]], [TIMED[0]]], nodes: 3 }
  const { r, runs, log } = await gate(
    t,
    {
      'kovo-worker-1': { hold: 'first-ended-kovo-worker-2' },
      'kovo-worker-2': { timeout: [TIMED[1]], waitFor: 'retried' },
      'kovo-worker-3': { timeout: [TIMED[0]], waitFor: 'first-ended-kovo-worker-1' },
    },
    plan,
  )
  assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
  assert.deepEqual(
    runs.slice(3).map(x => [x.node, x.files]),
    [
      ['kovo-worker-1', [TIMED[0]]],
      ['kovo-worker-3', [TIMED[1]]],
    ],
  )
})

test('a corrupt manifest line beside handed-off timeouts cancels the siblings and never PASSes', async t => {
  const { r, log } = await gate(t, {
    'kovo-worker-1': { timeout: [TIMED[0]], corrupt: true },
    'kovo-worker-2': { afterRetry: 'hang' },
  })
  assert.deepEqual([r?.ok, r?.unavailable], [false, true], log)
  assert.match(log, /^==== shard 2\/2 @ kovo-worker-2 \(exit \d+, cancelled\)$/m)
})

test('a continued shard that times out twice as well gets no second last try', async t => {
  const late = 'tests/late-1.test.ts'
  const plan: Plan = { ...TWO, heads: [[TIMED[0], late], [B]] }
  const { r, runs, log } = await gate(
    t,
    {
      'kovo-worker-1': { timeout: [TIMED[0]], abandon: [late], timeoutAgain: [late] },
      'kovo-worker-2': { timeout: [TIMED[0], late] },
      'kovo-worker-9': { timeout: [late] },
    },
    plan,
    null,
    { 'kovo-worker-1': 1, 'kovo-worker-2': 1, 'kovo-worker-9': 0 },
  )
  assert.deepEqual([r?.ok, r?.unavailable], [false, false], log)
  assert.equal(runs.filter(x => x.kind === 'last').length, 1, JSON.stringify(runs))
  assert.deepEqual(failingTestFilesFromGateLog(log), [late])
})

/** The gate of 2027-01-01 14:52Z: two nodes time out a shard's files between them, and only node 3, which still runs a
 *  shard of this gate, is calm. */
test('the last try waits for the calm node, not the overloaded idle one, and runs only what no node passed', async t => {
  const plan: Plan = { ...TWO, heads: [TIMED.slice(0, 3), [B], ['tests/c.test.ts']], nodes: 3 }
  const { r, runs, log } = await gate(
    t,
    {
      // Node 2 is idle by the last try: its own shard ended before the first timeout.
      'kovo-worker-1': { timeout: TIMED, waitFor: 'first-ended-kovo-worker-2' },
      'kovo-worker-2': { timeout: [TIMED[2]] },
      'kovo-worker-3': { waitFor: 'retry-ended-kovo-worker-2' },
    },
    plan,
    null,
    { 'kovo-worker-1': 3.5, 'kovo-worker-2': 1.62, 'kovo-worker-3': 0.18 },
  )
  assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
  assert.deepEqual(
    runs.slice(3).map(x => [x.node, x.kind, x.files]),
    [
      ['kovo-worker-2', 'retry', TIMED.slice(0, 3)],
      ['kovo-worker-3', 'last', [TIMED[2]]],
    ],
  )
  const waits = log.match(/^.*SHARD_GATE_LAST_TRY_WAIT .*$/gm) ?? []
  assert.equal(waits.length, 1, 'one line, however often it looks')
  assert.match(
    waits[0] ?? '',
    /shard=1\/3 own=kovo-worker-3 with_shard_per_core=kovo-worker-2:1\.62,kovo-worker-1:3\.5$/,
  )
  assert.match(
    log,
    /SHARD_GATE_LAST_TRY_NODE shard=1\/3@kovo-worker-3 load_cores=\S+ with_shard_per_core=0\.18 waited_ms=\d+$/m,
  )
  assert.deepEqual(failingTestFilesFromGateLog(log), [])
  const rows = classifyBatchEvidence(gateLogHostRuns(log, 'kovo-worker-1', 'b'.repeat(40)))
  assert.deepEqual(
    rows.find(x => x.node === 'kovo-worker-1')?.hostSpecific,
    TIMED.slice(0, 2),
    'each pass is evidence on the node it ran on',
  )
})

test('every node is overloaded until one gets calm: the last try waits for that one', async t => {
  let looks = 0
  const { r, runs, log } = await gate(
    t,
    { ...TWICE, 'kovo-worker-1': { ...TWICE['kovo-worker-1'], aloneOk: true } },
    TWO,
    null,
    () => ({ 'kovo-worker-1': ++looks > 3 ? 0.9 : 2, 'kovo-worker-2': 1.1 }),
  )
  assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
  assert.deepEqual([looks, runs.at(-1)?.node, runs.at(-1)?.kind], [4, 'kovo-worker-1', 'last'])
})

test('no node ever gets calm, or none can take a shard: the gate is inconclusive, neither failed nor passed', async t => {
  for (const loads of [{ 'kovo-worker-1': 2, 'kovo-worker-2': 2 }, null]) {
    let looks = 0
    const { r, runs, log } = await gate(t, TWICE, TWO, {
      over: () => ({
        idleNode: async () => {
          looks++
          const over = Object.entries(loads ?? {}).map(([n, l]) => checkLoad(n, l))
          return { kind: 'none_calm', over }
        },
        // The wall ceiling of a remote gate passes after the third look.
        now: () => Date.now() + (looks > 2 ? 3_600_000 : 0),
      }),
    })
    assert.deepEqual([r?.ok, r?.unavailable], [false, true], log)
    assert.deepEqual([runs.length, looks], [3, 3])
    assert.match(
      log,
      /GATE_CROSS_HOST_RETRY_SKIPPED shard=1\/2@kovo-worker-1 reason=no_calm_host try=last/,
    )
    assert.match(
      log,
      /^\[sharded-gate\] INCONCLUSIVE \(no_verdict\): .*no machine was calm enough/m,
    )
    assert.doesNotMatch(log, /^\[sharded-gate\] (?:FAIL|PASS)/m)
  }
})

test('other work overloads the node of the last try: its timeouts say nothing and run again on a calm one', async t => {
  const overloaded: string[] = []
  const late = 'tests/late-1.test.ts'
  const plan: Plan = { ...TWO, heads: [[TIMED[0], TIMED[1], late], [B]] }
  const both = { timeout: [TIMED[0], TIMED[1]] }
  const { r, runs, log } = await gate(
    t,
    {
      'kovo-worker-1': { ...both, abandon: [late] },
      'kovo-worker-2': both,
      'kovo-worker-9': { timeout: [TIMED[1]] },
    },
    plan,
    {
      over: () => ({
        othersLoad: async node => (overloaded.push(node.name), others(node.name, 'over')),
      }),
    },
    () => ({
      'kovo-worker-1': 2,
      'kovo-worker-2': 2,
      'kovo-worker-8': 0.5,
      'kovo-worker-9': overloaded.length > 0 ? 3 : 0.1,
    }),
  )
  assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
  assert.deepEqual(overloaded, ['kovo-worker-9'])
  assert.deepEqual(
    runs.slice(2).map(x => [x.node, x.kind, x.files]),
    [
      ['kovo-worker-2', 'retry', [TIMED[0], TIMED[1]]],
      ['kovo-worker-9', 'last', [TIMED[0], TIMED[1]]],
      ['kovo-worker-8', 'last', [TIMED[1]]],
      ['kovo-worker-8', 'first', [late]],
    ],
  )
  assert.match(
    log,
    /to=kovo-worker-9 exit=1 files=2 passed=1 failed_again=1 .* decides=unsettled try=last other_cores=\S+ with_shard_per_core=1\.2$/m,
  )
  assert.match(log, /HOST_TIMEOUT_CLEARED shard=1\/2 from=\S+ to=kovo-worker-9 files=tests\/slow-1/)
  assert.match(log, /HOST_TIMEOUT_CLEARED shard=1\/2 from=\S+ to=kovo-worker-8 files=tests\/slow-2/)
})

test('a last try that timed out fails the gate while others left its one task a core, and repeats once they did not', async t => {
  for (const [cores, tries] of [
    [30, 1],
    [31.5, 2], // 32.5 with the try itself
  ] as const) {
    let reads = 0
    const { r, runs, log } = await gate(
      t,
      { ...TWICE, 'kovo-worker-9': { timeout: [TIMED[0]] } },
      TWO,
      {
        over: () => ({
          othersLoad: async node => {
            const cpuBusyRatio = (reads++ === 0 ? cores : 0) / 32
            return othersLoadCheck({
              ...{ name: node.name, nproc: 32 },
              pressure: { cpuBusyRatio, poolCpuShare: 0 },
            })
          },
        }),
      },
      { 'kovo-worker-1': 2, 'kovo-worker-2': 2, 'kovo-worker-9': 0.1 },
    )
    assert.deepEqual([r?.ok, r?.unavailable], [false, false], log)
    assert.equal(runs.filter(x => x.kind === 'last').length, tries, log)
    assert.equal(
      log.match(/decides=unsettled try=last other_cores=31\.5 /g)?.length ?? 0,
      tries - 1,
    )
    assert.match(log, /decides=fail_stands try=last/)
  }
})

test('a last try that other work does not explain fails the gate, whatever the reading', async t => {
  const f = TIMED[0]
  for (const [nine, verdict] of [
    [{ timeout: [f] }, 'fits'], // a hang on a calm node, and a node only the try itself overloads
    [{ timeout: [f] }, 'unknown'],
    [{ assert: [f] }, 'over'],
    [{ hang: [f] }, 'over'],
    [{ timeout: [f], cause: 'failure' }, 'over'], // a timeout the test threw itself
    [{ timeout: [f], noManifest: true }, 'over'],
  ] satisfies [NodeCfg, ForeignLoadCheck['verdict']][]) {
    const { r, runs, log } = await gate(
      t,
      { ...TWICE, 'kovo-worker-9': nine },
      TWO,
      { over: () => ({ othersLoad: async node => others(node.name, verdict) }) },
      { 'kovo-worker-1': 1, 'kovo-worker-2': 1, 'kovo-worker-9': 0.1 },
    )
    assert.deepEqual([r?.ok, r?.unavailable], [false, false], log)
    assert.deepEqual(
      runs.slice(2).map(x => [x.node, x.kind]),
      [
        ['kovo-worker-2', 'retry'],
        ['kovo-worker-9', 'last'],
      ],
    )
    assert.match(log, /decides=fail_stands try=last/)
    assert.deepEqual(failingTestFilesFromGateLog(log), [f])
  }
})

test('two shards wait at once: the calm node takes one last try after the other', async t => {
  const plan: Plan = { ...TWO, heads: [[TIMED[0]], [TIMED[1]]] }
  const both = { timeout: [TIMED[0], TIMED[1]] }
  const { r, runs, log, released } = await gate(
    t,
    { 'kovo-worker-1': both, 'kovo-worker-2': both },
    plan,
    null,
    dir => ({
      'kovo-worker-1': 2,
      'kovo-worker-2': 2,
      'kovo-worker-9':
        (readGateLog(dir).match(/SHARD_GATE_LAST_TRY_WAIT/g)?.length ?? 0) > 1 ? 0.2 : 2,
    }),
  )
  assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
  assert.deepEqual(
    runs
      .slice(4)
      .map(x => [x.node, x.kind, x.files.join()])
      .sort(),
    [
      ['kovo-worker-9', 'last', TIMED[0]],
      ['kovo-worker-9', 'last', TIMED[1]],
    ],
  )
  // Each look may lease the node anew: every lease is given back, the one the gate kept at its end.
  assert.ok(released.includes('kovo-worker-9'), String(released))
})

test('countedRunProblems: a run that also timed out counts only for the passes its own log proves', () => {
  const log = shardLog({ passed: 1, failed: 1, tail: [] })
  const handed = [PASSED, TIMED[0], QUEUED]
  const run = { node: nodeOf(3), handed, output: log }
  const aggregate = () => assert.fail('no clean gate')
  assert.deepEqual(countedRunProblems('1/2', [{ ...run, passed: [PASSED] }], aggregate), [])
  assert.match(
    countedRunProblems('1/2', [{ ...run, passed: [PASSED, QUEUED] }], aggregate).join(),
    /shard 1\/2@kovo-worker-3: no proven pass of tests\/queued\.test\.ts$/,
  )
})

test('the node of a retry is lost: its timeouts get the last try, and no branch is blamed for the node', async t => {
  const cfg = {
    'kovo-worker-1': { timeout: [TIMED[0], TIMED[1]], aloneOk: true },
    'kovo-worker-2': { lostAgain: ['retry'] },
  } satisfies Record<string, NodeCfg>
  const { r, runs, log } = await gate(t, cfg, TWO, null, { 'kovo-worker-2': 2 })
  assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
  assert.match(log, /to=kovo-worker-2 exit=75 files=2 passed=0 .* decides=last_try$/m)
  assert.deepEqual(
    runs.filter(x => x.kind === 'last').map(x => [x.node, x.files]),
    [['kovo-worker-1', [TIMED[0], TIMED[1]]]],
  )
  assert.deepEqual(failingTestFilesFromGateLog(log), [])
})

test('the node of the last try is lost too: no verdict. A lost node that named a failure: the FAIL stands', async t => {
  const lost = await gate(
    t,
    {
      'kovo-worker-1': { timeout: [TIMED[0]], lostAgain: ['last'] },
      'kovo-worker-2': { lostAgain: ['retry'] },
    },
    TWO,
    null,
    { 'kovo-worker-2': 2 },
  )
  assert.deepEqual([lost.r?.ok, lost.r?.unavailable], [false, true], lost.log)
  assert.match(
    lost.log,
    /INCONCLUSIVE \(no_verdict\): .*last try of shard 1\/2: kovo-worker-1 was lost/,
  )
  const also = [`  FAIL ${TIMED[0]} (1 unlisted / 2 cases, 9ms) — x — boom`]
  const named = await gate(t, {
    'kovo-worker-1': { timeout: [TIMED[0]], aloneOk: true },
    'kovo-worker-2': { lostAgain: ['retry'], also },
  })
  assert.deepEqual([named.r?.ok, named.r?.unavailable], [false, false], named.log)
  assert.match(named.log, /exit=75 .* decides=fail_stands/)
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

/** Live gate log (12-19, agents/fix-p0-pmr-12df20b2aa06): the FAIL rows and GATE_FILE_VERDICT lines are verbatim;
 *  the `- [unlisted]` case rows of the 4-unlisted file are a synthetic fill in run-fast-tests.sh's case-row shape. */
const SUITE = LIVE[1]
const liveLog = (suiteCases: readonly string[]) => [
  `FAIL ${LIVE[0]} (1 unlisted / 17 cases, 27788ms) — static-check runner, parse cache, and fast-test batching > test-shape: probe ratchet fail… — test timed out after 25000ms`,
  `FAIL ${SUITE} (4 unlisted / 23 cases, 43532ms) — Gate fast lanes and seeded incremental tsc > Worker gate scoping and typecheck cache > Te… — test did not finish before its parent and was can…`,
  ...suiteCases,
  `FAIL ${LIVE[2]} (1 unlisted / 5 cases, 55295ms) — <timeout> — TIMEOUT (>55s)`,
  `GATE_FILE_VERDICT {"file":"${LIVE[0]}","verdict":"fail"}`,
  `GATE_FILE_VERDICT {"file":"${SUITE}","verdict":"fail"}`,
  `GATE_FILE_VERDICT {"file":"${LIVE[2]}","verdict":"timeout"}`,
]
const caseRow = (name: string, error: string) => [
  `    - [unlisted] ${name} (${SUITE}:40)`,
  `      ${error}`,
]
const CANCELLED = "error: 'test did not finish before its parent and was cancelled'"
const cascade = (n: number) => caseRow(`Te cached case ${n}`, CANCELLED)
const TIMED_OUT_CASE = caseRow(
  'Worker gate scoping and typecheck cache',
  "error: 'test timed out after 25000ms'",
)

test('live case: node:test case timeouts + cancelled cascades + a wall-cap kill, all pass elsewhere: the gate PASSes', async t => {
  const lines = liveLog([...cascade(1), ...TIMED_OUT_CASE, ...cascade(2), ...cascade(3)])
  const { r, log } = await gate(t, { 'kovo-worker-1': { lines } })
  assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
  assert.match(
    log,
    /GATE_CROSS_HOST_RETRY shard=1\/2 from=kovo-worker-1 to=kovo-worker-2 exit=0 files=3 passed=3 failed_again=0 overloaded=0 timed_out=3 decides=host_cleared/,
  )
})

test('live case with one assertion failure among the cases: fail_stands', async t => {
  const assertion = caseRow(
    'Te asserts',
    'AssertionError [ERR_ASSERTION]: Expected values to be strictly equal',
  )
  const lines = liveLog([...cascade(1), ...TIMED_OUT_CASE, ...cascade(2), ...assertion])
  const { r, log } = await gate(t, { 'kovo-worker-1': { lines } })
  assert.deepEqual([r?.ok, r?.unavailable], [false, false])
  assert.match(log, /files=3 passed=3 failed_again=0 overloaded=0 timed_out=0 decides=fail_stands/)
  assert.doesNotMatch(log, /INCONCLUSIVE/)
})

test('a file whose failing cases are only cancelled-by-parent cascades (no timeout case): fail_stands', async t => {
  const lines = liveLog([...cascade(1), ...cascade(2), ...cascade(3), ...cascade(4)])
  const { r, log } = await gate(t, { 'kovo-worker-1': { lines } })
  assert.deepEqual([r?.ok, r?.unavailable], [false, false])
  assert.match(log, /files=3 passed=3 failed_again=0 overloaded=0 timed_out=2 decides=fail_stands/)
  assert.doesNotMatch(log, /INCONCLUSIVE/)
})

/** One failed shard's gate output, built from the 12-29 gate log (agents/obp-copy-gate) with fewer files. */
const PASSED = 'tests/ran.test.ts'
const QUEUED = 'tests/queued.test.ts'
const shardLog = (o: { passed: number; failed: number; tail: readonly string[] }) =>
  [
    'Scoped fast-test run: 3/3 file(s) selected + streamed batches (concurrency=24)',
    `GATE_FILE_PLAN ${JSON.stringify({ files: [PASSED, TIMED[0], QUEUED] })}`,
    `GATE_FILE_VERDICT {"file":"${PASSED}","verdict":"pass"}`,
    `GATE_FILE_VERDICT {"file":"${TIMED[0]}","verdict":"timeout"}`,
    `Fast-test summary (276.7s): ${o.passed}/${o.passed + o.failed} files passed, ${o.failed} failed (821/821 cases passed, 1 unlisted fail, 0 quarantined fail, 0 skipped)`,
    `FLAKE_RETRY_FAIL: ${TIMED[0]} — failed again in isolation (hard FAIL)`,
    `  FAIL ${TIMED[0]} (1 unlisted / 0 cases, 60018ms) — <timeout> — TIMEOUT (>55s)`,
    `GATE_FILE_VERDICT {"file":"${QUEUED}","verdict":"aborted"}`,
    'worker-gate: FAILED_PHASES=fast behavioral suites / quarantine / orphan check',
    '-- FAIL fast behavioral suites / quarantine / orphan check (last 12 log lines)',
    ...o.tail,
    'worker-gate: FAIL (280s)',
  ].join('\n')

test('timedOutShard: every handed file is failing, passed or left to run, or the shard is not held', () => {
  const handed = [PASSED, TIMED[0], QUEUED, 'tests/never-planned.test.ts']
  const log = shardLog({ passed: 1, failed: 1, tail: [] })
  const settled = {
    failing: [TIMED[0]],
    passed: [PASSED],
    rest: [QUEUED, 'tests/never-planned.test.ts'],
  }
  assert.deepEqual(timedOutShard(log, handed), settled)
  // The phase tail repeats the summary: the same run is not counted twice.
  const tail = [
    '   | Fast-test summary (276.7s): 1/2 files passed, 1 failed (821/821 cases passed, 1 unlisted fail, 0 quarantined fail)',
  ]
  assert.deepEqual(timedOutShard(shardLog({ passed: 1, failed: 1, tail }), handed), settled)
  // A summary the per-file verdicts do not add up to, a file it was never handed, a run without its summary.
  assert.equal(timedOutShard(shardLog({ passed: 2, failed: 1, tail: [] }), handed), null)
  assert.equal(timedOutShard(shardLog({ passed: 1, failed: 2, tail: [] }), handed), null)
  assert.equal(timedOutShard(log, handed.slice(1)), null)
  assert.equal(timedOutShard(log.replace(/^Fast-test summary.*$/m, ''), handed), null)
  // Another failing file, whatever it failed on, is no timeout.
  assert.equal(
    timedOutShard(`${log}\n  FAIL ${PASSED} (1 unlisted / 2 cases, 9ms) — x — boom`, handed),
    null,
  )
})

for (const [where, cfg, once, ran, load] of [
  [
    'its shards run',
    { 'kovo-worker-1': { afterRetry: 'hang' }, 'kovo-worker-2': { afterRetry: 'hang' } },
    (_dir: string, alive: number) => alive === 2,
    2,
  ],
  [
    'a cross-host retry runs',
    { 'kovo-worker-1': { timeout: TIMED }, 'kovo-worker-2': { awaitSibling: true } },
    (dir: string) => existsSync(join(dir, 'retried')),
    3,
  ],
  [
    'a last try runs',
    {
      'kovo-worker-1': { timeout: [TIMED[0]], aloneOk: true, hold: 'never' },
      'kovo-worker-2': { timeout: [TIMED[0]] },
    },
    (dir: string) => existsSync(join(dir, 'last-ran')),
    4,
  ],
  [
    'a last try waits for a calm node',
    TWICE,
    (dir: string) => readGateLog(dir).includes('SHARD_GATE_LAST_TRY_WAIT'),
    3,
    { 'kovo-worker-1': 2, 'kovo-worker-2': 2 },
  ],
] as const satisfies readonly (readonly [
  string,
  Record<string, NodeCfg>,
  Drop['once'],
  number,
  Record<string, number>?,
])[])
  test(`a gate dropped while ${where} ends at once: no process, lease or evidence is left`, async t => {
    const { r, runs, log, alive, released, said, tookMs } = await gate(t, cfg, TWO, { once }, load)
    assert.deepEqual([r?.ok, r?.unavailable, r?.host], [false, true, 'dropped'], log)
    assert.equal(runs.length, ran, JSON.stringify(runs))
    assert.deepEqual(alive(), [])
    assert.deepEqual(released, ['kovo-worker-1', 'kovo-worker-2'])
    assert.ok(
      tookMs < SHARD_CANCEL_GRACE_MS,
      `ended by SIGTERM, not the SIGKILL after it: ${tookMs} ms`,
    )
    assert.doesNotMatch(log, /^==== shard /m, 'no shard section: nothing against a node')
    assert.deepEqual(failingTestFilesFromGateLog(log), [])
    assert.doesNotMatch(said.join('\n'), /SHARD_FLAKE_ROWS|GATE_TIMING|single-node gate/)
  })

test('a gate dropped while it is planned or placed starts no shard and keeps no lease', async t => {
  const nodes = [nodeOf(1), nodeOf(2)]
  const planning = await gate(t, {}, TWO, {
    over: drop => ({
      selectFiles: async () => (drop(), { kind: 'fallback', reason: 'the plan was cancelled' }),
      placeNodes: async () => assert.fail('nothing is placed'),
    }),
  })
  const placing = await gate(t, {}, TWO, {
    over: drop => ({ placeNodes: async () => (drop(), { nodes, unplaced: [], demand: false }) }),
  })
  for (const { r, runs } of [planning, placing])
    assert.deepEqual([r?.unavailable, r?.host, runs], [true, 'dropped', []])
  assert.deepEqual(placing.released, ['kovo-worker-1', 'kovo-worker-2'])
})

test('a dropped gate does not sit out its placement wait', async () => {
  const lib = new URL('../scripts/lib/merge-gate-placement.mjs', import.meta.url)
  const { pickWithBoundedWait } = (await import(lib.href)) as {
    pickWithBoundedWait: (pick: () => object, o: object) => Promise<{ action: string }>
  }
  const ctl = new AbortController()
  let picks = 0
  const pick = () => {
    picks += 1
    setTimeout(() => ctl.abort(), 10)
    return { action: 'wait', reason: 'pool_saturated' }
  }
  // A wait that ran to its poll would pick again.
  const d = await pickWithBoundedWait(pick, { dropped: ctl.signal, pollSec: 60, log: () => {} })
  assert.deepEqual([d.action, picks], ['wait', 1])
})
