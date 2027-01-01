/**
 * The real pre-queue check (`runPlacedPreEnqueueCheck`) in a process of its own: real placement wait, scheduler, lease
 * ledger, fan-out CLI, `remote-gate` and batch delivery over the scripted pool of tests-only-fanout-rig.ts.
 *
 * "No worker is free" is a lease in the ledger; the test drops it once the machines did what the case needs. The check's
 * own wait for a machine is counted on `performance.now()`, which `advance` moves, and the wait for a worker on `Date.now()`,
 * which `advanceDate` moves (shifted-clock.mts).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { PRE_ENQUEUE_SHARD_THRESHOLD } from '../../scripts/lib/gate-batch-dispatch.mts'
import {
  readLeaseSnapshot,
  releasePlacementLease,
  transactPlacement,
} from '../../scripts/lib/pool-leases.mjs'
import type { PreEnqueueResult } from '../../scripts/lib/pre-enqueue-check.mts'
import { spawnAsync } from './spawn-async.ts'
import {
  fanoutRig,
  LINUX,
  MAC,
  PRIMARY,
  ranOn,
  type RigRun,
  type RigScript,
} from './tests-only-fanout-rig.ts'

const REPO = fileURLToPath(new URL('../..', import.meta.url))
const CLOCK = new URL('./shifted-clock.mts', import.meta.url).href
export const MAC2 = 'rig-mac-2'
export const TESTS = Array.from(
  { length: PRE_ENQUEUE_SHARD_THRESHOLD },
  (_, i) => `tests/f${i}.test.ts`,
)
export const BRANCH = 'agents/work'

/** A checkout the pool serves, its branch, and a worker that is taken until `freeWorker()`. */
export function rigFor(
  t: TestContext,
  o: {
    readonly taken: boolean
    readonly macs?: 0
    /** Machine -> its probe line (null: offline); the others are idle. */
    readonly probes?: Readonly<Record<string, string | null>>
    /** One more tests-only machine, which is offline. */
    readonly offline?: string
    /** What the branch changes besides its tests. */
    readonly change?: Readonly<Record<string, string>>
    /** Files that main has and the branch does not touch. */
    readonly onMain?: Readonly<Record<string, string>>
    /** The entries of the merge train's queue. */
    readonly train?: readonly object[]
    /** `advanceDate` will be called. */
    readonly movesDate?: true
    /** As of `fanoutRig`, for its machines: the check itself blocks its process, so it has its own. */
    readonly here?: true
  },
) {
  // The second worker is offline; without tests-only machines it is there, and taken for the whole check.
  const probes = {
    ...(o.macs === 0 ? {} : { [LINUX]: null }),
    ...(o.offline ? { [o.offline]: null } : {}),
    ...o.probes,
  }
  const rig = fanoutRig(t, {
    probes,
    files: TESTS,
    moreMacs: [MAC2, ...(o.offline ? [o.offline] : [])],
    served: true,
    ...(o.here ? { here: o.here } : {}),
  })
  if (o.change) rig.change(o.change)
  let { main } = rig
  if (o.onMain) {
    rig.git('checkout', '-q', '--detach', main)
    mkdirSync(join(rig.local, 'tests'), { recursive: true })
    for (const [rel, text] of Object.entries(o.onMain)) writeFileSync(join(rig.local, rel), text)
    rig.git('add', '-A')
    rig.git('commit', '-qm', 'main moves on')
    main = rig.git('rev-parse', 'HEAD')
    rig.git('checkout', '-q', 'main')
  }
  if (o.train) {
    mkdirSync(join(rig.dir, 'state'), { recursive: true })
    const queue = join(rig.dir, 'state/merge-train-queue.json')
    writeFileSync(queue, JSON.stringify({ entries: o.train }))
  }
  // The branch of the check, main at its base, and a checkout that is on neither.
  writeFileSync(join(rig.local, '.git/HEAD'), `${rig.tip()}\n`)
  const refs = spawnSync('git', ['-C', rig.local, 'update-ref', '--stdin'], {
    input: [
      `create refs/heads/${BRANCH} ${rig.tip()}`,
      `update refs/heads/main ${main} ${rig.tip()}`,
      '',
    ].join('\n'),
    encoding: 'utf8',
  })
  assert.equal(refs.status, 0, refs.stderr)
  if (o.macs === 0) {
    const pool = JSON.parse(rig.env.KOVO_COMPUTE_POOL ?? '') as { nodes: { testsOnly?: true }[] }
    rig.env.KOVO_COMPUTE_POOL = JSON.stringify({ nodes: pool.nodes.filter(n => !n.testsOnly) })
  }
  const take = (node: string) =>
    transactPlacement({
      env: rig.env,
      jobKind: 'generic',
      select: () => ({ action: 'place', node }),
      lease: () => ({
        ...{ jobKind: 'generic', caller: 'test', pid: process.pid, ttlMs: 600_000 },
        ...{ cores: 64, ramGb: 250, containers: 0 },
      }),
    }).lease
  const drop = (lease: ReturnType<typeof take>) =>
    assert.ok(lease && releasePlacementLease(lease.id, { env: rig.env }))
  const clock = join(rig.dir, 'clock')
  let ahead = 0
  const advance = (ms: number) => writeFileSync(clock, String((ahead += ms)))
  advance(0)
  rig.env.KOVO_TEST_CLOCK_FILE = clock
  const date = join(rig.dir, 'date')
  const advanceDate = (ms: number) => {
    assert.ok(o.movesDate, 'the date of this rig is the real one')
    writeFileSync(date, String(ms))
  }
  if (o.movesDate) {
    advanceDate(0)
    rig.env.KOVO_TEST_DATE_FILE = date
  }
  rig.env.NODE_OPTIONS = `${rig.env.NODE_OPTIONS ?? ''} --import ${CLOCK}`
  const lease = o.taken ? take(PRIMARY) : null
  if (o.macs === 0) take(LINUX)
  assert.equal(lease !== null, o.taken)
  const runs = () =>
    readFileSync(rig.runsLog, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l) as RigRun)
  const out = join(rig.dir, 'result.json')
  const program = `
    const { runPlacedPreEnqueueCheck, formatPreEnqueueLine } = await import(${JSON.stringify(join(REPO, 'scripts/lib/pre-enqueue-check.mts'))})
    const { writeFileSync } = await import('node:fs')
    const say = line => process.stderr.write(line + '\\n')
    const r = runPlacedPreEnqueueCheck(
      { repoRoot: process.cwd(), branch: ${JSON.stringify(BRANCH)}, skip: false },
      { stream: 'work', postJobPool: null, say })
    say(formatPreEnqueueLine('job=work', r))
    writeFileSync(${JSON.stringify(out)}, JSON.stringify(r))`
  /** Run the check; `free` says when a worker becomes free (never: it does not). It is asked until it says so. */
  const check = async (script: RigScript, free?: (runs: readonly RigRun[]) => boolean) => {
    writeFileSync(rig.scriptPath, JSON.stringify(script))
    writeFileSync(rig.runsLog, '')
    const child = spawnAsync(t, process.execPath, ['--input-type=module', '-e', program], {
      cwd: rig.local,
      env: rig.env,
      signal: t.signal,
    })
    let over = false
    void child.finally(() => void (over = true)).catch(() => undefined)
    let before: RigRun[] = []
    while (free && !over) {
      before = runs()
      if (free(before)) {
        if (lease) drop(lease)
        break
      }
      await delay(50)
    }
    const { status, stderr } = await child
    assert.equal(status, 0, stderr)
    const result = JSON.parse(readFileSync(out, 'utf8')) as PreEnqueueResult
    assert.deepEqual(
      readLeaseSnapshot({ env: rig.env }).leases.filter(l => l.jobKind !== 'generic'),
      [],
      'every lease of the check is released',
    )
    const left = readdirSync(join(rig.dir, 'tmp')).filter(f => f.includes('mac-first'))
    assert.deepEqual(left, [], 'nothing is left behind')
    return { result, stderr, before, runs: runs() }
  }
  return { ...rig, check, program, runs, take, drop, advance, advanceDate }
}

export const onMacs = (runs: readonly RigRun[]) => [...ranOn(runs, MAC), ...ranOn(runs, MAC2)]
export const allRan = (runs: readonly RigRun[]) => onMacs(runs).length === TESTS.length
export const kinds = (runs: readonly RigRun[], kind: RigRun['kind']) =>
  runs.filter(r => r.kind === kind && r.phase === 'start').map(r => r.node)
