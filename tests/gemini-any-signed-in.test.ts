/**
 * A new Gemini session takes the first signed-in machine with room (scripts/lib/agy-session-start.mts): it waits for
 * every machine whose account can take it, and its session pin is written when one takes the job, before the worker
 * starts.
 *
 *  - in process: the real placement, session start, pin files, run-batch, planner, scheduler and lease ledger over
 *    fake accounts and a scripted pool (only the machine probes are fake). Each worker copies the pin it finds.
 *  - real process: scripts/kovo-dispatch.mjs over fixed probes and an `ssh` shim.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  openAgyNodeStore,
  placeAgyJob,
  type AgyPlacement,
  type AgySessionPin,
} from '../scripts/lib/agy-node-registry.mts'
import { AGY_NODES_OFFLINE, startAgyBatch } from '../scripts/lib/agy-session-start.mts'
import { POOL_NODES_OFFLINE_DEADLINE_ENV } from '../scripts/lib/pool-offline-deadline.mts'
import { runBatch } from '../scripts/run-batch.mjs'
import { makeFixtureRepo } from './helpers/git-fixture-template.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const lib = (f: string) => import(new URL(`../scripts/lib/${f}`, import.meta.url).href)
const { createInflightLedger } = (await lib('run-batch-leases.mjs')) as {
  createInflightLedger(deps: object): object
}
const { createMemoryLeaseStore } = (await lib('pool-leases.mjs')) as {
  createMemoryLeaseStore(): object
}
const { createAdmissionBoard } = (await lib('run-batch-admission.mjs')) as {
  createAdmissionBoard(deps: object): object
}

const GB = 1024 * 1024
type Machine = 'free' | 'full' | 'offline'
type Pool = Record<string, Machine>
type Entry = { name: string; host: string; placementTier?: number; interactive?: boolean }

/** `full`: out of memory and of disk, so the progress floor (one job on an idle, saturated pool) stays off it too. */
const probed = (n: Entry, m: Machine) => ({
  ...{ local: false, interactive: false, ...n, online: m !== 'offline', load1: 0, load5: 0 },
  ...{ nproc: 32, memTotalKb: 128 * GB, memAvailKb: (m === 'full' ? 2 : 120) * GB },
  ...{ hasClaude: true, hasDocker: true, hasKvm: true, heavyProcs: { total: 0 } },
  ...{ diskAvailGb: m === 'full' ? 1 : 500, activeContainers: 0, activeEphemeralContainers: 0 },
})

/** A host whose machines are signed in with `pct` % Gemini quota left; `pool` is what a probe sees right now. */
function host(
  t: TestContext,
  pct: Record<string, number>,
  pool: Pool,
  extra: Record<string, Partial<Entry>> = {},
) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-gemini-any-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const names = Object.keys(pct)
  const entries: Entry[] = names.map(name => ({ name, host: name, ...extra[name] }))
  const ssh = join(dir, 'ssh')
  writeFileSync(ssh, '#!/bin/sh\nexit 255\n') // the offline-triggered registry refresh
  chmodSync(ssh, 0o755)
  const updatedAt = new Date().toISOString()
  const nodes = names.map(node => ({
    ...{ node, online: true, agyVersion: '1.0.0', signedIn: true, account: `label-${node}` },
    ...{ accountMasked: null, geminiRemainingPct: pct[node], updatedAt },
  }))
  writeFileSync(join(dir, 'agy-nodes.json'), JSON.stringify({ updatedAt, nodes }))
  const env: Record<string, string | undefined> = {
    ...process.env,
    KOVO_STATE_DIR: dir,
    KOVO_SSH_BIN: ssh,
    KOVO_COMPUTE_POOL: JSON.stringify(entries),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    KOVO_POOL_OFF: '',
    [POOL_NODES_OFFLINE_DEADLINE_ENV]: '100',
  }
  const store = openAgyNodeStore({ env })
  const lines: string[] = []
  const inflightLedger = createInflightLedger({
    ...{ env, store: createMemoryLeaseStore() },
    stderr: { write: () => true },
  })
  const place = (stream: string, moveSession = false): AgyPlacement =>
    placeAgyJob({
      ...{ key: stream, pool: 'auto', localPin: null, store, moveSession },
      ErrorClass: Error,
    })
  const probePool = async (ns: readonly { name: string }[]) => ({
    nodes: ns.map(n =>
      probed(
        entries.find(e => e.name === n.name)!,
        pool[n.name]!,
      ),
    ),
  })
  /** One dispatched session, from placement to the end of its worker. `onWait` runs once, when the job must wait. */
  const run = async (
    stream: string,
    o: {
      onWait?: (stop: () => void) => void
      exit?: number
      move?: boolean
      plan?: AgyPlacement
    } = {},
  ) => {
    const job = { stream, placement: { agy: o.plan ?? place(stream, o.move) } }
    const batch = await startAgyBatch([job], {
      ...{ env, say: (l: string) => lines.push(l), poolNodes: undefined, registry: () => entries },
      probePool,
      computeHeadroom: () => ({ freeCpuRatio: 0.5, freeRamRatio: 0.5 }),
    })
    if (!batch.ok) return { batch, node: null, exit: null, seen: null, err: '' }
    const seen = join(dir, `${stream}.seen`)
    const pinPath = join(dir, 'agy-session-pins', `${stream}.json`)
    let err = ''
    let waited = false
    const signalTarget = new EventEmitter()
    const stderr = {
      write(c: string) {
        err += c
        if (!waited && /POOL_WAIT/.test(c)) {
          waited = true
          o.onWait?.(() => signalTarget.emit('SIGTERM'))
        }
        return true
      },
    }
    const remoteCmd = `cp '${pinPath}' '${seen}'; exit ${o.exit ?? 0}`
    const { jobs } = await runBatch(
      {
        jobs: [{ name: stream, cmd: 'false', kind: 'codex-worker', ...{ remoteCmd } }],
        ...{ maxParallel: 1, failFast: false, keepRunning: false, logDir: join(dir, 'logs') },
        ...{ onJobDone: undefined, jobTimeoutSec: undefined, pool: 'remote' },
        jobKind: 'codex-worker',
      },
      {
        ...{ env, stderr, stdout: { write: () => true }, signalTarget, poolPollMs: 10, probePool },
        ...{ poolNodes: batch.poolNodes, onNodeTaken: batch.onNodeTaken, inflightLedger },
        admissionBoard: createAdmissionBoard({ env, stderr, dir: null }),
      },
    )
    const pin = existsSync(seen) ? (JSON.parse(readFileSync(seen, 'utf8')) as AgySessionPin) : null
    return { batch, node: jobs[0]!.node ?? null, exit: jobs[0]!.exit, seen: pin, err }
  }
  return { run, place, store, lines, pool }
}

const candidates = (p: AgyPlacement) => (p.kind === 'remote' ? p.candidates.map(c => c.node) : [])
const QUOTA = { a: 76.69, b: 76.09, c: 72.94 }

test('the machine with the most quota is full: the next one takes the job at once and the pin names it', async t => {
  const h = host(t, QUOTA, { a: 'full', b: 'free', c: 'free' })
  assert.deepEqual(candidates(h.place('s')), ['a', 'b', 'c'])
  const r = await h.run('s')
  assert.deepEqual([r.node, r.exit], ['b', 0], r.err)
  assert.doesNotMatch(r.err, /POOL_WAIT/)
  assert.deepEqual(
    [r.seen?.node, r.seen?.account],
    ['b', 'label-b'],
    'pinned before the worker ran',
  )
  const log = h.lines.join('\n')
  assert.match(log, /AGY_SESSION_CANDIDATES job=s a=0\.5 b=0\.5 c=0\.5/)
  assert.match(log, /AGY_SESSION_PIN job=s node=b account=label-b reason="no room on a"/)
})

test('every machine is full: the first that gets free takes the job', async t => {
  const h = host(t, QUOTA, { a: 'full', b: 'full', c: 'full' })
  const r = await h.run('s', {
    onWait: () => {
      assert.equal(h.store.pin('s'), null, 'a waiting job has no pin')
      h.pool.b = 'free'
    },
  })
  assert.deepEqual([r.node, r.exit, r.seen?.node], ['b', 0, 'b'], r.err)
  assert.match(r.err, /POOL_WAIT/)
})

test('all have room: the machine order decides, then the spend order; a desktop comes last', async t => {
  const free: Pool = { a: 'free', b: 'free', c: 'free' }
  const spend = await host(t, QUOTA, free).run('s')
  assert.deepEqual([spend.node, spend.seen?.node], ['a', 'a'], spend.err)
  const tiers = { a: { placementTier: 2 }, b: { placementTier: 2 }, c: { placementTier: 1 } }
  assert.equal((await host(t, QUOTA, free, tiers).run('s')).node, 'c')
  assert.equal((await host(t, QUOTA, free, { a: { interactive: true } }).run('s')).node, 'b')
})

test('a machine below the buffer is never a candidate, however full the others are', async t => {
  const h = host(t, { a: 60, b: 3 }, { a: 'full', b: 'free' })
  assert.deepEqual(candidates(h.place('s')), ['a'])
  const r = await h.run('s', { onWait: () => (h.pool.a = 'free') })
  assert.equal(r.node, 'a', r.err)
  // No account keeps its buffer: the best of them, as before.
  assert.deepEqual(candidates(host(t, { a: 2, b: 3 }, { a: 'free', b: 'free' }).place('s')), ['b'])
})

test('a pinned session waits for its own machine only', async t => {
  const h = host(t, QUOTA, { a: 'free', b: 'free', c: 'full' })
  const pin = { key: 's', node: 'c', account: 'label-c', pinnedAt: '2026-12-30T00:00:00.000Z' }
  h.store.writePin(pin, { replace: false })
  const r = await h.run('s', { onWait: () => (h.pool.c = 'free') })
  assert.deepEqual([r.node, r.exit], ['c', 0], r.err)
  assert.match(r.err, /POOL_WAIT/)
  assert.deepEqual(h.store.pin('s'), pin, 'the pin is unchanged')
})

test('a candidate that goes offline during the wait leaves the others in', async t => {
  const h = host(t, QUOTA, { a: 'full', b: 'full', c: 'full' })
  const r = await h.run('s', {
    onWait: () => {
      h.pool.a = 'offline'
      setTimeout(() => (h.pool.c = 'free'), 150) // past the all-offline deadline
    },
  })
  assert.deepEqual([r.node, r.exit, r.seen?.node], ['c', 0, 'c'], r.err)
})

test('all offline: an infra end at job start, the offline deadline during the wait, no pin either way', async t => {
  const h = host(t, QUOTA, { a: 'offline', b: 'offline', c: 'offline' })
  const plan = h.place('s')
  const { batch } = await h.run('s', { plan })
  assert.ok(
    !batch.ok && batch.kind === 'nodes-offline' && batch.error.startsWith(AGY_NODES_OFFLINE),
  )
  const w = host(t, QUOTA, { a: 'full', b: 'full', c: 'full' })
  const r = await w.run('s', {
    onWait: () => Object.assign(w.pool, { a: 'offline', b: 'offline', c: 'offline' }),
  })
  assert.equal(r.exit, 69, r.err)
  assert.deepEqual([h.store.pins(), w.store.pins()], [[], []])
})

test('a run stopped while it waits leaves no pin', async t => {
  const h = host(t, QUOTA, { a: 'full', b: 'full', c: 'full' })
  const r = await h.run('s', { onWait: stop => stop() })
  assert.deepEqual([r.node, r.exit], [null, null], r.err)
  assert.deepEqual(h.store.pins(), [])
})

test('two jobs at once on two machines: each pin names the machine its job runs on', async t => {
  const h = host(t, QUOTA, { a: 'full', b: 'full', c: 'full' })
  const [x, y] = await Promise.all([
    h.run('x', { onWait: () => (h.pool.b = 'free') }),
    h.run('y', { plan: onlyOn(h.place('y'), 'c'), onWait: () => (h.pool.c = 'free') }),
  ])
  assert.deepEqual([y.node, y.seen?.node, y.seen?.key], ['c', 'c', 'y'], y.err)
  assert.ok(x.node === 'b' || x.node === 'c', x.err)
  assert.deepEqual([x.seen?.node, x.seen?.key, x.seen?.account], [x.node, 'x', `label-${x.node}`])
})

const onlyOn = (p: AgyPlacement, node: string): AgyPlacement => {
  assert.ok(p.kind === 'remote')
  return { ...p, candidates: p.candidates.filter(c => c.node === node) }
}

test('a stream pinned elsewhere meanwhile: the job ends before its worker starts, the first pin stays', async t => {
  const h = host(t, QUOTA, { a: 'free', b: 'free', c: 'free' })
  const plan = h.place('s')
  h.store.writePin(
    { key: 's', node: 'b', account: 'label-b', pinnedAt: '2026-12-30T00:00:00.000Z' },
    { replace: false },
  )
  const r = await h.run('s', { plan })
  assert.deepEqual([r.exit, r.seen], [1, null], r.err)
  assert.equal(h.store.pin('s')?.node, 'b')
})

test('a machine lost under its worker ends the batch (exit 75): the session never moves to a sibling by itself', async t => {
  const h = host(t, QUOTA, { a: 'free', b: 'free', c: 'free' })
  const lost = await h.run('s', { exit: 75 })
  assert.deepEqual([lost.node, lost.exit, lost.seen?.node], ['a', 75, 'a'], lost.err)
  assert.doesNotMatch(lost.err, /REMOTE_RETRY_SIBLING/)
  // The explicit move (agy-node-lost-retry) rewrites the pin when the next machine takes the job.
  h.pool.a = 'full'
  const moved = await h.run('s', { move: true })
  assert.deepEqual(
    [moved.node, moved.seen?.node, h.store.pin('s')?.node],
    ['b', 'b', 'b'],
    moved.err,
  )
})

// ── the real dispatcher ──

const DISPATCH = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'scripts',
  'kovo-dispatch.mjs',
)
/** Out of memory: no room for a job. */
const NO_MEMORY_PROBE = '0.00 0.00 64 268435456 1048576 1 1 1 0'

test('kovo-dispatch.mjs: a full first machine is passed over and the pin names the one that takes the job', async t => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kd-gemini-any-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  makeFixtureRepo('empty-main', { repo })
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args])
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  writeFileSync(join(root, 'brief.md'), 'Map the module graph and report the seams.\n')
  const ssh = join(root, 'ssh')
  writeFileSync(ssh, '#!/bin/sh\nexit 1\n') // reachable, but the worker's set-up fails: no infra retry
  chmodSync(ssh, 0o755)
  const env = hermeticHostEnv(join(root, 'host'), {
    KOVO_SSH_BIN: ssh,
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ w0: NO_MEMORY_PROBE, w1: IDLE_PROBE }),
  })
  const state = env.KOVO_STATE_DIR!
  const updatedAt = new Date().toISOString()
  const pool = ['w0', 'w1'].map(name => ({ name, host: name }))
  writeFileSync(join(state, 'compute-pool.json'), JSON.stringify(pool))
  writeFileSync(join(state, 'housekeeping.last-run'), `${updatedAt}\n`)
  const nodes = pool.map(({ name: node }, i) => ({
    ...{ node, online: true, agyVersion: '1.0.0', signedIn: true, account: `label-${node}` },
    ...{ accountMasked: null, geminiRemainingPct: 80 - i, updatedAt },
  }))
  writeFileSync(join(state, 'agy-nodes.json'), JSON.stringify({ updatedAt, nodes }))
  const args = ['--stream', 'feat-any', '--prompt-file', join(root, 'brief.md')]
  const r = await spawnAsync(
    t,
    process.execPath,
    [DISPATCH, ...args, '--model', 'neon', '--mode', 'review'],
    { cwd: repo, env, signal: t.signal },
  )
  assert.match(r.stderr, /AGY_REMOTE job=feat-any .*nodes=w0\(label-w0\),w1\(label-w1\)/)
  assert.match(
    r.stderr,
    /AGY_SESSION_PIN job=feat-any node=w1 account=label-w1 reason="no room on w0"/,
  )
  const pin = JSON.parse(readFileSync(join(state, 'agy-session-pins', 'feat-any.json'), 'utf8'))
  assert.deepEqual([pin.node, pin.account], ['w1', 'label-w1'])
})
