/**
 * AGY-LOCAL-LEASE (scripts/lib/agy-local-lease.mts wired into dispatch-agy.mts runAgyWorker): a local agy process runs
 * only under a `local` pool-leases lease of the shared local-CLI kind (`codex-worker`), waits with jittered backoff
 * while `local` is saturated (never spawning on top of Codex), releases in `finally` (even on a spawn error / abort),
 * and an agy job on `--pool auto` is placed on a qualified remote agy node ahead of `local`.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import type { ChildProcessByStdio } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync } from 'node:fs'
import { rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { PassThrough } from 'node:stream'
import type { Readable } from 'node:stream'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import * as lease from '../scripts/lib/agy-local-lease.mts'
import type { AgyLocalLeasePort, AgyLocalPick } from '../scripts/lib/agy-local-lease.mts'
import * as agy from '../scripts/lib/dispatch-agy.mts'
import type { AgyNodeRecord, AgyNodeStore } from '../scripts/lib/agy-node-registry.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DISPATCH_AGY = join(REPO_ROOT, 'scripts', 'lib', 'dispatch-agy.mts')
const OK_DOC = JSON.stringify({ status: 'SUCCESS', response: 'REVIEW OK', denied_actions: [] })

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const scratch = () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-agy-lease-')))
  roots.push(root)
  mkdirSync(join(root, 'wt'))
  return root
}

/** In-memory `local` capacity of `slots` leases; `events` records the order of pick / place / release / spawn. */
function mockPort(slots: number, events: string[]) {
  const live = new Set<string>()
  let n = 0
  const sleeps: number[] = []
  const port: AgyLocalLeasePort = {
    pickLocal: async (): Promise<AgyLocalPick> => {
      if (live.size >= slots) {
        events.push('wait')
        return {
          decision: {
            action: 'wait',
            reason: 'pool_saturated',
            bestNode: 'local',
            bestHeadroom: 0,
          },
          lease: null,
        }
      }
      const id = `pl-${++n}`
      live.add(id)
      events.push(`place:${id}`)
      return { decision: { action: 'place', node: 'local' }, lease: { id, ttlMs: 900_000 } }
    },
    renew: id => live.has(id),
    release: id => {
      events.push(`release:${id}`)
      return live.delete(id)
    },
    sleep: async ms => {
      sleeps.push(ms)
      await new Promise(r => setImmediate(r))
    },
    random: () => 0.5,
    now: () => 0,
  }
  return { port, live, sleeps }
}

type Child = ChildProcessByStdio<null, Readable, Readable>
/** Fake agy child answering OK after `gate` resolves; counts concurrently running children. */
function fakeSpawn(events: string[], gate: () => Promise<void> = async () => {}) {
  const running = { now: 0, max: 0 }
  const impl = () => {
    const c = Object.assign(new EventEmitter(), {
      stdout: new PassThrough(),
      stderr: new PassThrough(),
      kill: () => true,
    })
    running.now++
    running.max = Math.max(running.max, running.now)
    events.push('spawn')
    void gate().then(() => {
      c.stdout.end(OK_DOC)
      setImmediate(() => {
        running.now--
        c.emit('close', 0)
      })
    })
    return c as unknown as Child
  }
  return { impl, running }
}

const workerOpts = (root: string, extra: Partial<agy.AgyWorkerOpts>): agy.AgyWorkerOpts => ({
  mode: 'review',
  model: 'neon',
  worktree: join(root, 'wt'),
  prompt: 'review it',
  stream: 'lease-test',
  env: { ...process.env, KOVO_POOL_NODE: '', KOVO_DISPATCH_LOG_DIR: join(root, 'logs') },
  ...extra,
})

describe('AGY-LOCAL-LEASE admission', () => {
  it('a worker-env copy under the node --test runner (no KOVO_POOL_LEASES_PATH) never probes the host ledger', async () => {
    // --test-isolation=none batches set no NODE_TEST_CONTEXT: only this process's own --test execArgv tells.
    const env = { PATH: process.env.PATH, KOVO_STATE_DIR: scratch() }
    assert.equal(await lease.defaultAgyLocalLeasePort(env), null)
    assert.notEqual(
      await lease.defaultAgyLocalLeasePort({
        ...env,
        KOVO_POOL_LEASES_PATH: join(env.KOVO_STATE_DIR, 'l.json'),
      }),
      null,
    )
  })
  it('acquires a local lease before spawning agy and releases it after a clean run', async () => {
    const root = scratch()
    const events: string[] = []
    const { port, live } = mockPort(1, events)
    const { impl } = fakeSpawn(events)
    const res = await agy.runAgyWorker(workerOpts(root, { localLease: port, spawnImpl: impl }))
    assert.equal(res.exitCode, 0)
    assert.deepEqual(events, ['place:pl-1', 'spawn', 'release:pl-1'])
    assert.equal(live.size, 0)
  })

  it('releases the lease even when the agy spawn throws', async () => {
    const root = scratch()
    const events: string[] = []
    const { port, live } = mockPort(1, events)
    const boom = () => {
      events.push('spawn')
      throw Object.assign(new Error('nope'), { code: 'ENOENT' })
    }
    const res = await agy.runAgyWorker(workerOpts(root, { localLease: port, spawnImpl: boom }))
    assert.equal(res.reason, 'agy-spawn-error:ENOENT')
    assert.deepEqual(events, ['place:pl-1', 'spawn', 'release:pl-1'])
    assert.equal(live.size, 0)
  })

  it('a saturated local waits with jittered backoff: parallel agy jobs never exceed the local slots', async () => {
    const root = scratch()
    const events: string[] = []
    const { port, sleeps } = mockPort(1, events)
    let open!: () => void
    const firstDone = new Promise<void>(r => (open = r))
    let calls = 0
    const { impl, running } = fakeSpawn(events, () =>
      ++calls === 1 ? firstDone : Promise.resolve(),
    )
    const a = agy.runAgyWorker(workerOpts(root, { localLease: port, spawnImpl: impl }))
    const b = agy.runAgyWorker(workerOpts(root, { localLease: port, spawnImpl: impl, stream: 'b' }))
    while (events.filter(e => e === 'wait').length < 3) await new Promise(r => setImmediate(r))
    assert.equal(
      events.filter(e => e === 'spawn').length,
      1,
      'second agy must not spawn while saturated',
    )
    open()
    const [ra, rb] = await Promise.all([a, b])
    assert.equal(ra.exitCode, 0)
    assert.equal(rb.exitCode, 0)
    assert.equal(running.max, 1)
    assert.ok(events.indexOf('release:pl-1') < events.indexOf('place:pl-2'))
    assert.deepEqual(sleeps.slice(0, 3), [1500, 3000, 6000]) // base 2s doubling, random 0.5 -> 75%
  })

  it('backoff stays within [50%, 100%] of the doubling ceiling', () => {
    assert.equal(
      lease.agyLocalLeaseBackoffMs(1, () => 0),
      1000,
    )
    assert.equal(
      lease.agyLocalLeaseBackoffMs(1, () => 1),
      2000,
    )
    assert.equal(
      lease.agyLocalLeaseBackoffMs(50, () => 1),
      lease.AGY_LOCAL_LEASE_BACKOFF_CEILING_MS,
    )
  })

  it('emits WAIT / ADMIT telemetry and stops waiting on abort without spawning', async () => {
    const events: string[] = []
    const lines: string[] = []
    const ac = new AbortController()
    const sleep = async () => {
      if (events.length >= 2) ac.abort()
    }
    const port = { ...mockPort(0, events).port, sleep }
    const base = { stream: 's', mode: 'research', env: {}, port, say: (l: string) => lines.push(l) }
    const got = await lease.admitAgyLocal({ ...base, signal: ac.signal })
    assert.equal(got.admitted, false)
    assert.match(
      lines[0],
      /AGY_LOCAL_LEASE_WAIT job=s mode=research node=local reason=pool_saturated best=local:0 attempt=1/,
    )
    assert.match(lines.at(-1)!, /AGY_LOCAL_LEASE_ABORTED .*attempts=2/)
    const placed = await lease.admitAgyLocal({
      ...base,
      port: mockPort(1, []).port,
      signal: undefined,
    })
    assert.match(
      lines.at(-1)!,
      /AGY_LOCAL_LEASE_ADMIT job=s mode=research node=local lease=pl-1 attempts=1/,
    )
    placed.release()
    placed.release()
    assert.match(lines.at(-1)!, /AGY_LOCAL_LEASE_RELEASE .*lease=pl-1 dropped=1/)
    assert.equal(lines.filter(l => l.includes('RELEASE')).length, 1, 'release is idempotent')
  })

  it('ledger lock contention in the heartbeat or the release never escapes the agy run', async () => {
    const busy = () =>
      Object.assign(new Error('pool-leases ledger lock busy'), { code: 'ELEASELOCKBUSY' })
    const lines: string[] = []
    let renews = 0
    const port: AgyLocalLeasePort = {
      ...mockPort(1, []).port,
      pickLocal: async () => ({
        decision: { action: 'place', node: 'local' },
        lease: { id: 'pl-busy', ttlMs: 30 },
      }),
      renew: () => {
        renews++
        throw busy()
      },
      release: () => {
        throw busy()
      },
    }
    const base = { stream: 's', mode: 'review', env: {}, port, signal: undefined }
    const admitted = await lease.admitAgyLocal({ ...base, say: l => lines.push(l) })
    for (let i = 0; i < 200 && renews < 2; i++) await new Promise(r => setTimeout(r, 10))
    assert.ok(
      renews >= 2,
      'a lock-busy renew is retried on the next tick, not thrown from the timer',
    )
    assert.ok(lines.some(l => /AGY_LOCAL_LEASE_HEARTBEAT .*renew failed lease=pl-busy/.test(l)))
    assert.doesNotThrow(() => admitted.release())
    assert.match(
      lines.at(-1)!,
      /AGY_LOCAL_LEASE_RELEASE_FAILED .*lease=pl-busy \(pool-leases ledger lock busy\)/,
    )
    const settled = renews
    await new Promise(r => setTimeout(r, 40))
    assert.equal(renews, settled, 'release stops the heartbeat')
    assert.equal(await lease.withAgyLocalLease(base, async () => 'agy-done'), 'agy-done')
  })

  it('a run-batch job (KOVO_POOL_NODE set) is already leased: never leased twice', async () => {
    const events: string[] = []
    const lines: string[] = []
    const { port } = mockPort(0, events)
    const env = { KOVO_POOL_NODE: 'local' }
    const got = await lease.admitAgyLocal({
      stream: 's',
      mode: 'implement',
      env,
      port,
      signal: undefined,
      say: l => lines.push(l),
    })
    assert.equal(got.admitted, true)
    assert.deepEqual(events, [])
    assert.match(lines[0], /AGY_LOCAL_LEASE_COVERED .*pool_node=local/)
  })
})

describe('AGY-LOCAL-LEASE remote preference', () => {
  const rec = (node: string, online: boolean): AgyNodeRecord => ({
    node,
    online,
    agyVersion: '1.5.30',
    signedIn: true,
    account: 'acct-a',
    accountMasked: null,
    geminiRemainingPct: 80,
    updatedAt: '2026-12-01T00:00:00.000Z',
  })
  const store = (records: AgyNodeRecord[]): AgyNodeStore => ({
    nodes: () => records,
    remotePoolNodes: () => ['kovo-worker-1'],
    localDisabled: () => false,
    pin: () => null,
    pins: () => [],
    writePin: p => p,
    removePin: () => false,
  })
  const place = (pool: string, records: AgyNodeRecord[]) =>
    agy.localCliPlacement(
      { stream: 'council-1', model: 'neon' },
      { pool, moveSession: false, localPin: () => null, store: store(records), ErrorClass: Error },
    )

  it('pool auto places an agy job on the qualified remote agy node ahead of local', () => {
    const p = place('auto', [rec('kovo-worker-1', true)])
    assert.equal(p?.pool, 'remote')
    assert.deepEqual(p?.agy?.kind === 'remote' && p.agy.candidates, [
      { node: 'kovo-worker-1', account: 'acct-a' },
    ])
  })

  it('an offline remote falls back to local (where the lease guard bounds it); --pool local stays local', () => {
    assert.equal(place('auto', [rec('kovo-worker-1', false)])?.pool, 'local')
    assert.equal(place('local', [rec('kovo-worker-1', true)])?.pool, 'local')
  })
})

describe('AGY-LOCAL-LEASE real process (dispatch-agy.mts review CLI)', () => {
  function cliEnv(root: string, extra: Record<string, string>) {
    const bin = join(root, 'agy')
    writeFileSync(
      bin,
      `#!/usr/bin/env node\nrequire('node:fs').appendFileSync(process.env.FAKE_AGY_LOG, 'ran\\n')\nprocess.stdout.write(${JSON.stringify(OK_DOC)})\n`,
    )
    chmodSync(bin, 0o755)
    writeFileSync(join(root, 'prompt.md'), 'review it\n')
    const env: Record<string, string | undefined> = {
      ...process.env,
      KOVO_DISPATCH_AGY_BIN: bin,
      FAKE_AGY_LOG: join(root, 'agy.log'),
      KOVO_DISPATCH_LOG_DIR: join(root, 'logs'),
      KOVO_STATE_DIR: join(root, 'state'),
      KOVO_COMPUTE_POOL: 'local',
      ...extra,
    }
    delete env.KOVO_POOL_LEASES_OFF
    if (!extra.KOVO_POOL_NODE) delete env.KOVO_POOL_NODE
    const id = agy.agyReviewerModelId('neon')!
    const args = [DISPATCH_AGY, 'review', '--model', 'neon', '--expected-model', id]
    return {
      env,
      argv: [...args, '--worktree', join(root, 'wt'), '--prompt-file', join(root, 'prompt.md')],
    }
  }

  it('a saturated local ledger holds the review CLI in AGY_LOCAL_LEASE_WAIT; SIGTERM exits without spawning agy', async t => {
    const root = scratch()
    const ledger = join(root, 'pool-leases.json')
    const now = Date.now()
    const hog = {
      id: 'pl-hog',
      pid: process.pid,
      pidStart: null,
      pgid: null,
      caller: 'test',
      node: 'local',
    }
    const cost = {
      jobKind: 'codex-worker',
      cores: 100_000,
      ramGb: 100_000,
      containers: 0,
      ttlMs: 600_000,
    }
    const times = { startedAt: now, renewedAt: now, expiresAt: now + 600_000 }
    const doc = {
      version: 2,
      lastPlacedAt: {},
      gateDemand: null,
      leases: [{ ...hog, ...cost, ...times }],
    }
    writeFileSync(ledger, JSON.stringify(doc))
    const { env, argv } = cliEnv(root, { KOVO_POOL_LEASES_PATH: ledger })
    const { child } = spawnDisposable(t, process.execPath, argv, {
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stderr = ''
    child.stderr!.setEncoding('utf8')
    const waited = new Promise<void>(res => {
      child.stderr!.on('data', (c: string) => {
        stderr += c
        if (stderr.includes('AGY_LOCAL_LEASE_WAIT')) res()
      })
    })
    const exited = new Promise<number | null>(res => child.on('exit', code => res(code)))
    await Promise.race([waited, exited])
    assert.match(
      stderr,
      /AGY_LOCAL_LEASE_WAIT job=wt mode=review node=local reason=\S+ .*attempt=1/,
    )
    child.kill('SIGTERM')
    await exited
    assert.match(stderr, /AGY_LOCAL_LEASE_ABORTED/)
    assert.match(stderr, /status=aborted/)
    assert.equal(
      existsSync(join(root, 'agy.log')),
      false,
      'agy must never spawn while local is saturated',
    )
    const ledgerAfter = JSON.parse(readFileSync(ledger, 'utf8')) as { leases: { id: string }[] }
    assert.deepEqual(
      ledgerAfter.leases.map(l => l.id),
      ['pl-hog'],
    )
  })

  it('under a run-batch lease (KOVO_POOL_NODE) the review CLI runs agy directly', async t => {
    const root = scratch()
    const { env, argv } = cliEnv(root, { KOVO_POOL_NODE: 'local' })
    const res = await spawnAsync(t, process.execPath, argv, { cwd: root, env, timeout: 15_000 })
    const [out, err] = [res.stdout, res.stderr]
    assert.equal(res.status, 0, err)
    assert.match(out, /REVIEW OK/)
    assert.match(err, /AGY_LOCAL_LEASE_COVERED job=wt mode=review node=local pool_node=local/)
    assert.equal(readFileSync(join(root, 'agy.log'), 'utf8'), 'ran\n')
  })
})
