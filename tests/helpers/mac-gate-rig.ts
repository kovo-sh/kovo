/**
 * A real sharded merge gate (mac-gate-driver.mts) over the scripted pool of tests-only-fanout-rig.ts: two pool nodes run
 * a stand-in for `worker-gate.sh`, the tests-only machine the stand-in of the pre-queue check's tree CLI. Placement, lease
 * ledger, `pool-scheduler.mjs remote-gate` and batch delivery are the real ones over a PATH-style `ssh` / `scp`. The gate
 * runs in the test process, and so does each `remote-gate` but those of an `ownProcess` node.
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import type { ShardedGateResult } from '../../scripts/lib/remote-sharded-gate.mts'
import { type DriverRequest, runMacGate } from './mac-gate-driver.mts'
import { runCliBeside } from './run-cli-in-process.ts'
import {
  FILES,
  fanoutRig,
  MAC,
  type NodeScript,
  type RigRun,
  shardsHere,
} from './tests-only-fanout-rig.ts'

const DRIVER = join(import.meta.dirname, 'mac-gate-driver.mts')

/** What a pool node does; the tests-only machine's answers are a `NodeScript`. */
export interface GateNodeScript {
  readonly fail?: readonly string[]
  /**
   * It asks for its first batch only once: the machine's run started; its run is over and its lease is gone; that was so
   * for longer than two polls for machines (`mac-away`); or its second run started.
   */
  readonly pullAfter?: 'mac-started' | 'mac-gone' | 'mac-away' | 'mac-back'
  /** The same for its second batch. */
  readonly thenAfter?: 'mac-away' | 'mac-back'
  /** A shard of files a machine left open ends here at once with this status and no verdict. */
  readonly loseOpen?: number
  /** The queue told it END; it runs on until the machine's run is over and its lease is gone. */
  readonly outlastsMac?: boolean
  /** Told to wait for a batch, it loses its inbox: no delivery reaches it, and it waits on. */
  readonly loseInbox?: boolean
  /** Its head waits for the machine's run to start. */
  readonly headAfterMac?: boolean
  /** As of a `NodeScript`: a shard the gate cancels must be one. */
  readonly ownProcess?: true
}

const GATE_STUB = `
import { appendFileSync, existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs'
const dir = process.env.HOME
const argv = process.argv.slice(2)
const flag = name => (argv.includes(name) ? argv[argv.indexOf(name) + 1] : '')
const node = process.env.KOVO_POOL_NODE
const me = JSON.parse(readFileSync(dir + '/script.json', 'utf8'))[node] ?? {}
const say = l => console.log(l)
const nap = ms => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
const until = (what, ready) => {
  for (const t0 = Date.now(); !ready(); nap(20))
    if (Date.now() - t0 > 60000) { say('gave up waiting for ' + what); process.exit(75) }
}
const rows = () => readFileSync(dir + '/runs.jsonl', 'utf8').split('\\n').filter(Boolean).map(l => JSON.parse(l))
const macStarted = () => rows().some(r => r.node === ${JSON.stringify(MAC)})
const macGone = () => macStarted() && !JSON.parse(readFileSync(dir + '/leases.json', 'utf8')).leases
  .some(l => l.node === ${JSON.stringify(MAC)})
const macBack = () => rows().filter(r => r.node === ${JSON.stringify(MAC)} && r.phase === 'start').length > 1
const spec = flag('--shard')
const files = flag('--shard-files').split(',').filter(Boolean)
const row = phase => appendFileSync(dir + '/runs.jsonl', JSON.stringify({ kind: 'gate', node, files, phase }) + '\\n')
row('start')
const open = Number(spec.split('/')[1]) > 2
if (open && me.loseOpen) process.exit(me.loseOpen)
if (me.headAfterMac) until('the machine', macStarted)
say('worker-gate shard: ' + spec + ' role=' + (flag('--shard-role') || 'shared'))
const failed = []
const run = list => {
  say('GATE_FILE_PLAN ' + JSON.stringify({ files: list }))
  for (const file of list) {
    const bad = (me.fail ?? []).includes(file)
    if (bad) failed.push(file)
    say('GATE_FILE_VERDICT ' + JSON.stringify({ file, verdict: bad ? 'fail' : 'pass' }))
    if (bad) say('  FAIL [' + node + '] ' + file + ' (1 unlisted / 2 cases, 9ms) — case x — AssertionError on ' + node)
  }
}
run([...files])
if (!open && me.pullAfter === 'mac-started') until('the machine', macStarted)
if (!open && me.pullAfter === 'mac-gone') { until('the machine to end', macGone); nap(200) }
const later = when => {
  if (when === 'mac-away') { until('the machine to end', macGone); nap(2500) }
  if (when === 'mac-back') until('the machine to come back', macBack)
}
if (!open) later(me.pullAfter)
const token = flag('--shard-batches')
const inbox = process.cwd() + '/.kovo/gate-batches/' + token
mkdirSync(inbox, { recursive: true })
for (let n = 1; failed.length === 0; n++) {
  if (n === 2) later(me.thenAfter)
  say('[gate-batch] WANT ' + token + ' ' + n + ' ' + inbox)
  if (me.loseInbox) {
    until('a hold', () => existsSync(inbox + '/' + n + '.hold'))
    rmSync(inbox, { recursive: true })
  }
  until('batch ' + n, () => existsSync(inbox + '/' + n))
  const batch = readFileSync(inbox + '/' + n, 'utf8').split('\\n').filter(Boolean)
  if (batch[0] === 'END') {
    appendFileSync(dir + '/runs.jsonl', JSON.stringify({ kind: 'queue', node, files: [], phase: 'end' }) + '\\n')
    if (!open && me.outlastsMac) until('the machine to end', macGone)
    break
  }
  appendFileSync(dir + '/runs.jsonl', JSON.stringify({ kind: 'batch', node, files: batch, phase: 'start' }) + '\\n')
  files.push(...batch)
  run(batch)
  if (failed.length === 0) say('[gate-batch] DONE ' + token + ' ' + n)
}
const ok = files.length - failed.length
say('GATE_FILE_MS ' + JSON.stringify(Object.fromEntries(files.map(f => [f, 5]))))
say('Fast-test summary (1.0s): ' + ok + '/' + files.length + ' files passed, ' + failed.length + ' failed (' + ok + '/' +
  files.length + ' cases passed, ' + failed.length + ' unlisted fail, 0 quarantined fail, 0 skipped)')
row('end')
if (failed.length) say('worker-gate: FAILED_PHASES=fast behavioral suites / quarantine / orphan check')
say('worker-gate: ' + (failed.length ? 'FAIL' : 'PASS') + ' (1s)')
process.exitCode = failed.length ? 1 : 0
`

/**
 * Recorded seconds of each file: `f2` keeps a pool shard busy for longer than any other file could run twice, and is too
 * long for a tests-only machine itself; the longest files such a machine may get are the last two.
 */
export const SECONDS: Readonly<Record<string, number>> = Object.fromEntries(
  FILES.map((f, i) => [f, i === 2 ? 1000 : Math.min(8, Math.max(1, i))]),
)
/** Heads of the two pool shards, then the tail queue: the machine's first batch is the last one here. */
export const HEADS = [[FILES[0]!], [FILES[1]!]]
export const BATCHES = [[FILES[2]!, FILES[3]!], ...FILES.slice(4, 8).map(f => [f]), FILES.slice(8)]
/** The first list the machine gets of that plan. */
export const MAC_HEAD = FILES.slice(8)

/** What a gate's checkout has beside the plan's files, and the batch on top of it. */
const GATE_COMMITS: readonly Readonly<Record<string, string>>[] = [
  {
    'scripts/worker-gate.sh': 'exec node scripts/gate-stub.mjs "$@"\n',
    'scripts/gate-stub.mjs': GATE_STUB,
  },
  { 'README.md': 'the batch\n' },
]

const NO_RESULT: ShardedGateResult = {
  ok: false,
  host: 'none',
  rc: -1,
  logPath: '',
  unavailable: false,
}

export function macGateRig(t: TestContext, o: Parameters<typeof fanoutRig>[1] = {}) {
  const rig = fanoutRig(t, { ...o, quickCleanUp: true, more: GATE_COMMITS })
  let base = rig.tips.at(-2)!
  let gates = 0
  const gate = async (
    script: Readonly<Record<string, NodeScript | GateNodeScript>>,
    {
      seconds = SECONDS,
      ...own
    }: Partial<Pick<DriverRequest, 'heads' | 'batches' | 'local' | 'ownPlan'>> & {
      readonly seconds?: Readonly<Record<string, number>>
    } = {},
  ) => {
    writeFileSync(join(rig.dir, 'script.json'), JSON.stringify(script))
    writeFileSync(join(rig.dir, 'runs.jsonl'), '')
    const logPath = join(rig.dir, `gate-${++gates}.log`)
    const ms = Object.fromEntries(Object.entries(seconds).map(([f, s]) => [f, s * 1000]))
    writeFileSync(`${logPath}.timings.json`, JSON.stringify({ version: 1, files: ms }))
    const plan = {
      heads: HEADS,
      batches: BATCHES,
      local: null,
      ownPlan: false,
      ...own,
    }
    const req: DriverRequest = { repo: rig.local, base, tip: rig.tip(), logPath, ...plan }
    const spawnShard = await shardsHere(script)
    /** Null: the single-node gate runs instead. */
    let result = null as ShardedGateResult | null
    const train = async () => ((result = await runMacGate(req, spawnShard)), 0)
    const at = { env: rig.env, cwd: rig.local, script: DRIVER }
    const { stderr } = await runCliBeside(train, [], at)
    const runs = readFileSync(join(rig.dir, 'runs.jsonl'), 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l) as RigRun)
    const log = existsSync(logPath) ? readFileSync(logPath, 'utf8') : ''
    const ledger = join(rig.dir, 'leases.json')
    // No ledger: nothing was ever placed.
    const placed = existsSync(ledger) ? readFileSync(ledger, 'utf8') : '{"leases":[]}'
    const { leases } = JSON.parse(placed) as { leases: unknown[] }
    assert.deepEqual(leases, [], 'every lease is released')
    const planPath = `${logPath}.plan.json`
    const planned = existsSync(planPath)
      ? (JSON.parse(readFileSync(planPath, 'utf8')) as {
          readonly lists: Readonly<Record<string, readonly string[]>>
          readonly batches: readonly (readonly string[])[]
          readonly leased: readonly string[]
        })
      : null
    return { result, r: result ?? NO_RESULT, runs, log, stderr, planned }
  }
  return {
    ...rig,
    gate,
    /** Commit `files` as the batch's own change. */
    batch: (files: Readonly<Record<string, string>>) => {
      base = rig.tip()
      rig.change(files)
    },
  }
}
