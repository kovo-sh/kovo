/**
 * How long a job really waited for a machine, over real processes and one temporary pool state: the `wait` / `place`
 * events of a job whose picks are processes of their own, and its file on the admission board while it waits.
 * "The pool is full" is a lease of this process in the ledger; `free()` drops it. Probes are a fixture: no ssh.
 */
import assert from 'node:assert/strict'
import { type ChildProcess, execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import {
  endJobWait,
  type JobWait,
  newJobWait,
  noteWaitAnswer,
  waitArgs,
} from '../scripts/lib/pool-critical-waiter.mts'
import { type PoolEvent, readPoolEvents } from '../scripts/lib/pool-events.mjs'
import { releasePlacementLease, transactPlacement } from '../scripts/lib/pool-leases.mjs'
import { type BoardWaiter, fileBoard } from '../scripts/lib/pool-scheduler-priority.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'

const ROOT = resolve(import.meta.dirname, '..')
const NODE = 'kovo-test-node-a'
const CHECK = 'pre-enqueue-check'
const url = (path: string) => JSON.stringify(pathToFileURL(join(ROOT, path)).href)

function poolRig(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'full-pool-wait-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  mkdirSync(state)
  const env: Record<string, string | undefined> = {
    ...process.env,
    ...{ HOME: dir, KOVO_STATE_DIR: state, KOVO_TMPDIR: dir, KOVO_POOL_OFF: '' },
    KOVO_POOL_LEASES_PATH: join(state, 'pool-leases.json'),
    KOVO_POOL_EVENTS_PATH: join(state, 'pool-events.jsonl'),
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [{ name: 'local', disabled: true }, NODE] }),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ [NODE]: IDLE_PROBE }),
    KOVO_SSH_BIN: '/bin/false',
    KOVO_MERGE_GATE_PLACE_POLL_SEC: '1',
  }
  for (const key of ['NODE_TEST_CONTEXT', 'KOVO_JOB_PRIORITY']) delete env[key]
  const fill = () =>
    transactPlacement({
      env,
      jobKind: 'generic',
      select: () => ({ action: 'place', node: NODE }),
      lease: () => ({
        ...{ jobKind: 'generic', caller: 'test', pid: process.pid, ttlMs: 600_000 },
        ...{ cores: 64, ramGb: 250, containers: 0 },
      }),
    }).lease!
  let lease: { readonly id: string } | null = null
  const boardDir = join(state, 'pool-admission-waiters')
  const events = () => readPoolEvents({ env }).events.filter(e => e.jobKind !== 'generic')
  return {
    dir,
    env,
    full: () => void (lease = fill()),
    free: () => void assert.ok(lease && releasePlacementLease(lease.id, { env })),
    events,
    waits: () => events().filter(e => e.type === 'wait'),
    places: () => events().filter(e => e.type === 'place'),
    /** The files as another program finds them, and those of live waiters. */
    files: () => {
      try {
        return readdirSync(boardDir).filter(f => f.endsWith('.json'))
      } catch {
        return [] // nobody ever waited
      }
    },
    raw: (file: string) => JSON.parse(readFileSync(join(boardDir, file), 'utf8')) as BoardWaiter,
    live: () => fileBoard(boardDir).list(),
    put: (key: string, w: BoardWaiter) => fileBoard(boardDir).put(key, w),
    /** One pick in a process of its own, as a retrying caller makes it. */
    pick: (job: string, wait: JobWait | null, ...more: string[]) => {
      const args = ['pick', '--job', job, '--lease-pid', String(process.pid), '--json', ...more]
      const r = spawnSync(
        process.execPath,
        [join(ROOT, 'scripts/pool-scheduler.mjs'), ...args, ...(wait ? waitArgs(wait) : [])],
        { cwd: ROOT, env, encoding: 'utf8' },
      )
      const line = r.stdout.trim().split('\n').pop() ?? ''
      assert.ok(line.startsWith('{'), r.stderr)
      const d = JSON.parse(line) as Record<string, unknown> & { action: string }
      if (wait) noteWaitAnswer(wait, d)
      return d
    },
    /** `program` in a process of its own; `done` is its exit code and output. */
    start: (program: string) => {
      const { child } = spawnDisposable(
        t,
        process.execPath,
        ['--input-type=module', '-e', program],
        { cwd: ROOT, env: env as NodeJS.ProcessEnv, stdio: ['ignore', 'pipe', 'pipe'] },
      )
      return { child, done: ended(child) }
    },
  }
}

function ended(
  child: ChildProcess,
): Promise<{ readonly code: number | null; readonly out: string }> {
  let out = ''
  child.stdout?.on('data', c => (out += c))
  child.stderr?.on('data', c => (out += c))
  return new Promise(done => child.on('close', code => done({ code, out })))
}

type Run = { readonly child: ChildProcess; readonly done: ReturnType<typeof ended> }
/** Until `holds`; a process that ended first fails with what it printed. */
async function until(what: string, t: TestContext, run: Run, holds: () => boolean): Promise<void> {
  while (!holds()) {
    if (run.child.exitCode !== null) assert.fail(`ended before ${what}: ${(await run.done).out}`)
    await delay(20, undefined, { signal: t.signal })
  }
}

const waited = (place: PoolEvent | undefined, first: PoolEvent | undefined) => {
  assert.ok(place && first)
  assert.equal(place.waitId, first.waitId, 'the events name the same job')
  assert.equal(place.queueWaitMs, place.ts - first.ts)
}

test('three refused picks in three processes, then a placement: one wait from the first refusal', t => {
  const rig = poolRig(t)
  rig.full()
  const wait = newJobWait(CHECK, true)
  for (let i = 0; i < 3; i++) {
    assert.equal(rig.pick(CHECK, wait).action, 'wait')
    assert.equal(rig.files().length, 1, 'its file stands between the picks')
  }
  rig.free()
  assert.equal(rig.pick(CHECK, wait).action, 'place')
  const waits = rig.waits()
  assert.equal(waits.length, 3)
  assert.deepEqual(new Set(waits.map(e => e.waitId)), new Set([wait.id]))
  assert.equal(rig.places().length, 1)
  waited(rig.places()[0], waits[0])
  assert.ok(rig.places()[0]!.queueWaitMs! >= waits[2]!.ts - waits[0]!.ts)
  assert.deepEqual(rig.files(), [])
})

test('two jobs of one kind wait at once: each has a time of its own', t => {
  const rig = poolRig(t)
  rig.full()
  const [a, b] = [newJobWait(CHECK, true), newJobWait(CHECK, true)]
  rig.pick(CHECK, a)
  rig.pick(CHECK, b)
  assert.equal(rig.files().length, 2)
  rig.free()
  assert.equal(rig.pick(CHECK, b).action, 'place')
  assert.equal(rig.files().length, 1, "the other one's file stays")
  assert.equal(rig.pick(CHECK, a).action, 'place')
  const [ofA, ofB] = [a, b].map(w => rig.events().filter(e => e.waitId === w.id))
  waited(ofA![1], ofA![0])
  waited(ofB![1], ofB![0])
  assert.ok(ofA![1]!.queueWaitMs! > ofB![1]!.queueWaitMs!)
  assert.deepEqual(rig.files(), [])
})

test('placed at once: 0, with a wait or without one', t => {
  const rig = poolRig(t)
  assert.equal(rig.pick('coding-worker', newJobWait('coding-worker', true)).action, 'place')
  assert.equal(rig.pick('coding-worker', null).action, 'place')
  assert.deepEqual(
    rig.places().map(e => e.queueWaitMs),
    [0, 0],
  )
  assert.deepEqual(rig.files(), [])
})

test('a job gave up: the next one has its own start', t => {
  const rig = poolRig(t)
  rig.full()
  const gone = newJobWait(CHECK, true)
  rig.pick(CHECK, gone)
  endJobWait(gone, { env: rig.env })
  assert.deepEqual(rig.files(), [])
  const next = newJobWait(CHECK, true)
  rig.pick(CHECK, next)
  rig.free()
  assert.equal(rig.pick(CHECK, next).action, 'place')
  const [first, second] = rig.waits()
  assert.equal(first!.waitId, gone.id, 'a wait without a placement can be seen')
  waited(rig.places()[0], second)
})

test('run-batch: each job of a batch has its own wait, and a lightweight one none', async t => {
  const rig = poolRig(t)
  const run = rig.start(`
    const { admitPending, createAdmissionBoard } = await import(${url('scripts/lib/run-batch-admission.mjs')})
    const { createInflightLedger } = await import(${url('scripts/lib/run-batch-leases.mjs')})
    const { parseRemoteProbe } = await import(${url('scripts/lib/pool-node-probe.mts')})
    const { setTimeout: delay } = await import('node:timers/promises')
    const node = { ...parseRemoteProbe('${IDLE_PROBE}'), name: '${NODE}', host: '${NODE}', online: true }
    const [ledger, board] = [createInflightLedger(), createAdmissionBoard()]
    const ask = job => admitPending(ledger, job, [node], board).decision.action
    const job = name => ({ name, kind: 'coding-worker', pendingSince: Date.now() })
    const { transactPlacement, releasePlacementLease } = await import(${url('scripts/lib/pool-leases.mjs')})
    const { lease } = transactPlacement({ jobKind: 'generic',
      select: () => ({ action: 'place', node: '${NODE}' }),
      lease: () => ({ jobKind: 'generic', pid: process.pid, ttlMs: 600000, cores: 64, ramGb: 250 }) })
    const [a, b] = [job('a'), job('b')]
    const seen = [ask(a)]
    await delay(30)
    seen.push(ask(b), ask(a), ask({ ...job('light'), lightweight: true }))
    releasePlacementLease(lease.id)
    seen.push(ask(a), ask(b), ask(job('late')))
    console.log(seen.join())
    process.exit(0)`)
  const { code, out } = await run.done
  assert.equal(code, 0, out)
  assert.match(out, /^wait,wait,wait,place,place,place,place$/m)
  const [firstA, firstB] = rig.waits()
  const [light, a, b, late] = rig.places()
  waited(a, firstA)
  waited(b, firstB)
  assert.notEqual(a!.waitId, b!.waitId)
  assert.deepEqual([light!.queueWaitMs, late!.queueWaitMs], [0, 0])
})

test('a malformed wait is a usage error', t => {
  const rig = poolRig(t)
  for (const bad of [
    ['--wait-id', '../x'],
    ['--wait-id', 'w-1', '--wait-since', 'soon'],
    ['--wait-since', '5'],
  ]) {
    const args = [join(ROOT, 'scripts/pool-scheduler.mjs'), 'pick', '--job', CHECK, ...bad]
    const r = spawnSync(process.execPath, args, { cwd: ROOT, env: rig.env, encoding: 'utf8' })
    assert.equal(r.status, 2, r.stderr)
  }
})

/** merge-batch's own gate (`makeDefaultGate`), its remote run stubbed. */
const gateProgram = (dir: string) => `
  const { makeDefaultGate } = await import(${url('scripts/lib/merge-batch-default-gate.mts')})
  const gate = makeDefaultGate(
    { repo: ${JSON.stringify(ROOT)}, base: 'main', stateDir: ${JSON.stringify(dir)}, remoteGate: 'force' },
    { runLogged: async () => 0 })
  const r = await gate({ baseSha: 'a'.repeat(40), tipSha: 'b'.repeat(40), label: 'g',
    shardRequest: { kind: 'default' }, priorityLane: 'landing' })
  console.log(JSON.stringify(r))
  process.exit(0)`
/** A pre-queue check's own placement (post-job-placement): its picks are processes. */
const checkProgram = `
  const { withPostJobPlacement } = await import(${url('scripts/lib/post-job-placement.mts')})
  const job = { stream: 'work', branch: 'agents/work', localWorktree: ${JSON.stringify(ROOT)} }
  const say = line => console.error(line)
  const where = withPostJobPlacement(job, '${CHECK}', { repoRoot: ${JSON.stringify(ROOT)}, say }, p => p.where)
  console.log(where)`

for (const [what, job, program] of [
  ['merge gate', 'merge-gate', gateProgram],
  ['normal pre-queue check', CHECK, () => checkProgram],
] as const)
  test(`a waiting ${what} has a file while it waits, and none after`, async t => {
    const rig = poolRig(t)
    rig.full()
    const run = rig.start(program(rig.dir))
    await until('its file', t, run, () => rig.files().length > 0)
    const files = rig.files()
    assert.equal(files.length, 1)
    const { since, boot, ...entry } = rig.raw(files[0]!) as BoardWaiter & { boot: unknown }
    const owner = files[0]!.replace(/\.json$/, '')
    assert.deepEqual(entry, { owner, pid: run.child.pid, job, priority: 'normal', nodes: [] })
    assert.equal(since, rig.waits()[0]!.ts, 'since its first refusal')
    assert.ok(boot)
    assert.equal(rig.live().length, 1)
    rig.free()
    const { code, out } = await run.done
    assert.equal(code, 0, out)
    waited(rig.places()[0], rig.waits()[0])
    assert.deepEqual(rig.files(), [])
  })

test('a check whose wait is spent leaves no file while its process lives on', async t => {
  const rig = poolRig(t)
  rig.full()
  rig.env.KOVO_POST_JOB_REMOTE_WAIT_MAX_MS = '0'
  const run = rig.start(`${checkProgram}\n  setInterval(() => {}, 1000)`)
  let out = ''
  run.child.stdout?.on('data', c => (out += c))
  await until('the placement gave up', t, run, () => out.includes('unplaced'))
  assert.equal(rig.waits().length, 1)
  assert.equal(run.child.exitCode, null)
  assert.deepEqual(rig.files(), [])
})

test('killed while it waits: its file is no live waiter', async t => {
  const rig = poolRig(t)
  rig.full()
  const run = rig.start(gateProgram(rig.dir))
  await until('its file', t, run, () => rig.files().length === 1)
  run.child.kill('SIGKILL')
  await run.done
  assert.deepEqual(rig.live(), [])
  assert.deepEqual(rig.files(), [], 'a reader removes it')
})

test('merge-stream: the shell gate carries one wait across its picks, and ends one it gives up', async t => {
  const rig = poolRig(t)
  rig.full()
  const source = readFileSync(join(ROOT, 'scripts/merge-stream.sh'), 'utf8')
  const fn = /^resolve_remote_gate_host\(\) \{\n[\s\S]*?^\}$/m.exec(source)
  assert.ok(fn)
  const script = join(rig.dir, 'gate.sh')
  writeFileSync(
    script,
    `set -euo pipefail
SCRIPT_DIR='${ROOT}/scripts'; POOL_SCHEDULER="$SCRIPT_DIR/pool-scheduler.mjs"
REMOTE_GATE_MODE=auto; LOCAL_GATE_DISABLED=1; MERGE_GATE_LEASE_FILE='${rig.dir}/lease'
release_merge_gate_lease() { :; }
${fn[0]}
echo "host=$(resolve_remote_gate_host)"
if [[ "\${1:-}" == stay ]]; then read -r _ || true; fi
`,
  )
  const gate = (maxSec: string, ...args: string[]) => {
    const env = { ...rig.env, KOVO_MERGE_GATE_PLACE_WAIT_SEC: maxSec } as NodeJS.ProcessEnv
    const { child } = spawnDisposable(t, 'bash', [script, ...args], {
      ...{ cwd: ROOT, env },
      stdio: ['pipe', 'pipe', 'pipe'],
    })
    return { child, done: ended(child) }
  }
  // Gives up at once, and lives on.
  const spent = gate('0', 'stay')
  let out = ''
  spent.child.stdout?.on('data', c => (out += c))
  await until('it gave up', t, spent, () => out.includes('host=local'))
  assert.equal(rig.waits().length, 1)
  assert.deepEqual(rig.files(), [])
  spent.child.stdin?.end()
  await spent.done
  // Waits, and is placed.
  const placed = gate('60')
  await until('two more refusals', t, placed, () => rig.waits().length >= 3)
  assert.deepEqual(
    rig.live().map(w => [w.job, w.pid]),
    [['merge-gate', placed.child.pid]],
  )
  rig.free()
  assert.match((await placed.done).out, new RegExp(`host=${NODE}`))
  waited(rig.places()[0], rig.waits()[1])
  assert.notEqual(rig.waits()[0]!.waitId, rig.waits()[1]!.waitId)
  assert.deepEqual(rig.files(), [])
})

test('a coding job beside a waiting normal gate is placed exactly as without it', t => {
  const rig = poolRig(t)
  const { put, env } = rig
  // Ten hours old: a waiter that held its node would have aged past every lane of run-batch.
  const gate = { ...newJobWait('merge-gate', true), since: Date.now() - 36_000_000 }
  const batch = `
    const { createAdmissionBoard } = await import(${url('scripts/lib/run-batch-admission.mjs')})
    const board = createAdmissionBoard()
    const job = { name: 'j', kind: 'coding-worker', priority: 'low' }
    console.log(board.contested(job, [{ name: '${NODE}' }]).kind)`
  const seen = () => {
    const { rejected, ...d } = rig.pick('coding-worker', null, '--dry-run', '--priority', 'low')
    const args = ['--input-type=module', '-e', batch]
    const opts = { cwd: ROOT, env: env as NodeJS.ProcessEnv, encoding: 'utf8' } as const
    return { d, rejected, batch: execFileSync(process.execPath, args, opts).trim() }
  }
  const without = seen()
  assert.equal(without.d.action, 'place')
  assert.equal(without.batch, 'clear')
  rig.full()
  rig.pick('merge-gate', gate) // the real file, at its real age
  rig.free()
  // A refused gate also pauses other jobs through the ledger's gate demand, file or not: that is not compared here.
  const ledger = JSON.parse(readFileSync(env.KOVO_POOL_LEASES_PATH!, 'utf8')) as object
  writeFileSync(env.KOVO_POOL_LEASES_PATH!, JSON.stringify({ ...ledger, gateDemand: null }))
  const [file] = rig.live()
  assert.equal(file?.since, gate.since)
  assert.deepEqual(seen(), without)
  // The same waiter naming its node would hold it: what keeps the order is its empty `nodes`.
  put(file!.owner, { ...file!, nodes: [NODE] })
  assert.equal(seen().batch, 'yield')
})
