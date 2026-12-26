/**
 * P34 Fix 1B (`<5s`, `$0`, zero LLM): a swarm worker's read-only explore rounds share one warm fork, and the time a
 * relayed `kovo-run` spends host-side is not billed to its sandbox shell's timeout.
 *
 * Real seams: `createCodingProveHost` over a loopback target per universe, each holding its own SQLite database that the
 * fork's real snapshot port (`bindLabDbSnapshotPort`) reads (the fork pool and the in-container `sqlite3` CLI are the
 * fakes: the container boundary), and the builtin relay + its `bash` shim under the worker's own `shell_exec` runner.
 * Council 2 M3: a fork is kept warm only when its OWN database reads back unchanged across the round, so a `GET` that
 * writes spends it; a non-`GET` / `HEAD` round still spends it (no sensor attests the app's mounts yet).
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { MAX_SHELL_HOST_WAIT_MS } from '../src/server/core/budgets/run-safety-budgets-shell.ts'
import type { RuntimeRoundCaller } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { openBuiltinSandboxRelay } from '../src/server/engine/coding-swarm/builtin-sandbox-relay.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import {
  shellHostWaitMsOf,
  shellTimeoutMsOf,
} from '../src/server/engine/coding-swarm/tool-surface.ts'
import {
  shellExecRequestSchema,
  type ShellExecRequest,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createShellExecRunner } from '../worker/shell-exec.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

const ORIGIN = 'http://127.0.0.1:4021'
const PERSONAS = attestedPersonas([
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
])

const dir = mkdtempSync(join(tmpdir(), 'kovo-p34-db-'))
after(() => rmSync(dir, { recursive: true, force: true }))
let universes = 0

/**
 * One forked copy of the target over its own SQLite file: `POST` (and a `GET /notes/touch`) appends a note row; `/search`
 * answers a `POST` without writing; `/hang` never answers, `/drop` cuts the connection.
 */
async function serveUniverse(
  t: TestContext,
): Promise<{ readonly origin: string; readonly file: string }> {
  const file = join(dir, `universe-${++universes}.sqlite`)
  const seed = new DatabaseSync(file)
  seed.exec('CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL)')
  seed.close()
  const server = createServer((req, res) => {
    if (req.url === '/hang') return
    if (req.url === '/drop') return void req.socket.destroy()
    const db = new DatabaseSync(file)
    try {
      const writes = req.url === '/notes/touch' || (req.method === 'POST' && req.url !== '/search')
      if (writes) db.prepare('INSERT INTO notes (body) VALUES (?)').run('written')
      const notes = db.prepare('SELECT body FROM notes').all()
      res.setHeader('content-type', 'application/json')
      res.end(req.method === 'HEAD' ? undefined : JSON.stringify({ notes }))
    } finally {
      db.close()
    }
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, file }
}

/** The snapshot port over one fork's OWN database file (never the live lab's). */
const forkDbPortOf = (file: string) =>
  bindLabDbSnapshotPort({
    exec: {
      run: async argv =>
        runFakeSqlite3Cli(argv, dir, (db, sql) => {
          return printedRows(db, sql)
        }),
      readSession: HERMETIC_READS,
    },
    connections: async () => ({
      conns: [{ engine: 'sqlite', container: 'fork-db', file }],
      gaps: [],
    }),
  })

function lab(t: TestContext) {
  const forks = { checkedOut: [] as string[], disposed: [] as string[] }
  /** The pool's standing offers of idle forks, by fork id. */
  const offers = new Map<string, () => boolean>()
  const sent: { readonly universe: string; readonly custody: string | undefined }[] = []
  const counters: string[] = []
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const forkId = `kovo_fork_${String(forks.checkedOut.length + 1).padStart(16, '0')}`
        forks.checkedOut.push(forkId)
        const { origin, file } = await serveUniverse(t)
        const dispose = async () => void forks.disposed.push(forkId)
        const dbSnapshots = forkDbPortOf(file)
        return {
          kind: 'forked',
          fork: {
            forkId,
            origin,
            fsSentinel: { kind: 'not_mounted' },
            ...FRESH_FORK_POD,
            ...FORK_IDLE,
            markReclaimable: evict => {
              offers.set(forkId, evict)
              return () => void offers.delete(forkId)
            },
            dbSnapshots,
            dispose,
          },
        }
      },
    },
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    forkUniverse,
    runId: 'p34-warm-fork',
    targetOrigin: ORIGIN,
    allowedOrigins: [ORIGIN],
    personas: PERSONAS,
    onCounter: name => void counters.push(name),
    send: async (_persona, req, signal) => {
      const url = new URL(req.url)
      sent.push({ universe: req.forkDial?.forkId ?? 'live', custody: req.hopCustody })
      const dial = `${req.forkDial?.loopbackOrigin ?? url.origin}${url.pathname}`
      const res = await fetch(dial, { method: req.method, signal })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers),
        body: await res.text(),
      }
    },
  })
  const explore = (caller: RuntimeRoundCaller, script: string, timeoutMs = 4_000) =>
    host.runExploreScript(
      { script, timeoutMs, caller },
      caller.kind === 'swarm_worker' ? caller.signal : null,
    )
  return { host, forks, offers, sent, counters, explore }
}

function worker(workerId = 'w1') {
  const stop = new AbortController()
  const end = new AbortController()
  const caller: RuntimeRoundCaller = {
    kind: 'swarm_worker',
    workerId,
    signal: stop.signal,
    sessionEnd: end.signal,
    refusedWrites: { refusedWrite: () => {} },
  }
  return { caller, stop, end }
}

const READ = `
  await kovo.http('alice', { method: 'HEAD', url: '/notes' })
  const res = await kovo.http('alice', '/notes')
  return (await res.json()).notes.length`

describe('P34: one warm explore fork per worker across read-only rounds', () => {
  it('three GET / HEAD rounds check out one fork and stay on fork custody', async t => {
    const l = lab(t)
    const w = worker()
    for (let i = 0; i < 3; i++) {
      const out = await l.explore(w.caller, READ)
      assert.equal(out.ok, true, JSON.stringify(out.error))
      assert.equal(out.returnValue, 0)
    }
    assert.equal(l.forks.checkedOut.length, 1)
    assert.deepEqual(l.forks.disposed, [])
    assert.equal(l.sent.length, 6)
    for (const hop of l.sent)
      assert.deepEqual(hop, { universe: l.forks.checkedOut[0], custody: 'isolated_fork_explore' })
    assert.equal(l.counters.filter(c => c === 'coding_prove.fork.explore_reused').length, 2)
    assert.equal(
      l.counters.filter(c => c === 'coding_prove.fork.explore_db_attested_unchanged').length,
      3,
    )
  })

  it('a GET that writes its fork DB spends the warm fork (never trusted by its verb)', async t => {
    const l = lab(t)
    const w = worker()
    await l.explore(w.caller, READ)
    const touch = await l.explore(
      w.caller,
      `return (await kovo.http('alice', '/notes/touch')).status`,
    )
    assert.equal(touch.ok, true, JSON.stringify(touch.error))
    assert.ok(
      l.counters.includes('coding_prove.fork.explore_spent.db_rows_changed'),
      String(l.counters),
    )
    assert.deepEqual(l.forks.disposed, l.forks.checkedOut, 'disposed when the round drained')
    assert.equal((await l.explore(w.caller, READ)).returnValue, 0, 'no write crosses rounds')
    assert.equal(l.forks.checkedOut.length, 2)
  })

  it('a POST that leaves its fork DB unchanged keeps the fork: it can persist nothing else', async t => {
    const l = lab(t)
    const w = worker()
    const search = await l.explore(
      w.caller,
      `return (await kovo.http('alice', { method: 'POST', url: '/search' })).status`,
    )
    assert.equal(search.ok, true, JSON.stringify(search.error))
    assert.ok(l.counters.includes('coding_prove.fork.explore_mounts_clean'), String(l.counters))
    assert.deepEqual(l.forks.disposed, [])
  })

  it('a writing POST round spends the warm fork: the next round starts on a fresh one', async t => {
    const l = lab(t)
    const w = worker()
    await l.explore(w.caller, READ)
    const write = `return (await kovo.http('alice', { method: 'POST', url: '/notes' })).status`
    const wrote = await l.explore(w.caller, write)
    assert.equal(wrote.ok, true, JSON.stringify(wrote.error))
    assert.equal(l.forks.checkedOut.length, 1, 'the write rode the warm fork')
    assert.deepEqual(l.forks.disposed, l.forks.checkedOut, 'disposed when the round drained')
    assert.equal((await l.explore(w.caller, READ)).returnValue, 0, 'no write crosses rounds')
    assert.equal(l.forks.checkedOut.length, 2)
  })

  it('an idle fork is on offer between rounds alone; one the pool takes back is never handed out again', async t => {
    const l = lab(t)
    const w = worker()
    await l.explore(w.caller, READ)
    const [first = ''] = l.forks.checkedOut
    const evict = l.offers.get(first)
    assert.ok(evict, 'on offer while it idles')
    const round = l.explore(w.caller, READ)
    while (l.offers.has(first)) await new Promise(resolve => setImmediate(resolve))
    assert.equal(evict(), false, 'a round took it: the late offer lets go of nothing')
    await round
    assert.equal(l.forks.checkedOut.length, 1)
    assert.equal(l.offers.get(first)?.(), true, 'idle again: its worker lets go in that call')
    assert.equal(l.offers.size, 0)
    assert.ok(l.counters.includes('coding_prove.fork.explore_idle_reclaimed'))
    await l.explore(w.caller, READ)
    assert.equal(l.forks.checkedOut.length, 2, 'the next round starts on a fresh fork')
    assert.deepEqual(l.forks.disposed, [], 'the pool reaps what it took back')
  })

  it('concurrent rounds, of one worker or of two, never share a fork', async t => {
    const l = lab(t)
    const [a, b] = [worker('w1'), worker('w2')]
    await Promise.all([
      l.explore(a.caller, READ),
      l.explore(a.caller, READ),
      l.explore(b.caller, READ),
    ])
    assert.equal(l.forks.checkedOut.length, 3)
    assert.equal(
      l.forks.disposed.length,
      1,
      'one idle fork per worker, the surplus one is disposed',
    )
    await l.host.closeExploreForks()
    assert.deepEqual([...l.forks.disposed].sort(), l.forks.checkedOut)
  })

  it('a caller without a worker session keeps no fork', async t => {
    const l = lab(t)
    await l.explore({ kind: 'run_session' }, READ)
    assert.deepEqual(l.forks.disposed, l.forks.checkedOut)
  })
})

describe('P34: an errored round, a worker stop and a close leak no fork', () => {
  for (const [name, script, timeoutMs] of [
    ['a thrown script', `await kovo.http('alice', '/notes'); throw new Error('boom')`, 4_000],
    ['a round timeout', `await kovo.http('alice', '/notes'); await new Promise(() => {})`, 200],
    [
      'an FS sentinel',
      `kovo.mint('fsSentinel', { webRoot: '/srv/app' }); await kovo.http('alice', '/notes')`,
      4_000,
    ],
    ['an OOB canary', `await kovo.http('alice', '/notes?cb=' + kovo.mint('oobCanary'))`, 4_000],
  ] as const)
    it(`${name} disposes the round's fork`, async t => {
      const l = lab(t)
      await l.explore(worker().caller, script, timeoutMs)
      assert.equal(l.forks.checkedOut.length, 1)
      assert.deepEqual(l.forks.disposed, l.forks.checkedOut)
    })

  it('a failed hop the script caught disposes the fork of an otherwise clean round', async t => {
    const l = lab(t)
    const script = `
      try { await kovo.http('alice', '/drop') } catch {}
      return (await kovo.http('alice', '/notes')).status`
    const out = await l.explore(worker().caller, script)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.ok(l.counters.includes('coding_prove.fork.explore_spent.unanswered_hop'))
    assert.deepEqual(l.forks.disposed, l.forks.checkedOut)
  })

  for (const how of ['stop', 'end'] as const)
    it(`the worker's ${how} disposes its idle fork, and a round settling later keeps none`, async t => {
      const l = lab(t)
      const w = worker()
      await l.explore(w.caller, READ)
      assert.deepEqual(l.forks.disposed, [])
      w[how].abort()
      await l.host.closeExploreForks()
      assert.deepEqual(l.forks.disposed, l.forks.checkedOut)
      await l.explore(w.caller, READ)
      assert.deepEqual(l.forks.disposed, l.forks.checkedOut)
    })

  it('a stop in the middle of a round disposes its fork', async t => {
    const l = lab(t)
    const w = worker()
    const round = l.explore(w.caller, `await kovo.http('alice', '/hang')`)
    while (l.sent.length === 0) await new Promise(resolve => setTimeout(resolve, 5))
    w.stop.abort()
    assert.equal((await round).ok, false)
    assert.deepEqual(l.forks.disposed, l.forks.checkedOut)
  })

  it('run close disposes the idle forks of every worker and of the Root', async t => {
    const l = lab(t)
    await l.explore(worker('w1').caller, READ)
    const refusedWrites = { refusedWrite: () => {} }
    await l.explore({ kind: 'root_agent', workerId: 'root', refusedWrites }, READ)
    assert.deepEqual(l.forks.disposed, [])
    await l.host.closeExploreForks()
    assert.deepEqual([...l.forks.disposed].sort(), l.forks.checkedOut)
  })
})

/** The relay + the worker's real `shell_exec` runner on one scratch; every `kovo-run` takes `servedMs` host-side. */
async function relayedShell(t: TestContext, servedMs: number) {
  const scratchDir = mkdtempSync(join(tmpdir(), 'kovo-p34-'))
  t.after(() => rmSync(scratchDir, { recursive: true, force: true }))
  const relay = await openBuiltinSandboxRelay({
    scratchDir,
    mountedAt: scratchDir,
    dispatch: async () => {
      await new Promise(resolve => setTimeout(resolve, servedMs))
      return { outcome: 'relay_builtin', exitCode: 0, text: 'served' }
    },
    bump: () => {},
  })
  t.after(() => relay.close())
  relay.rotateToken()
  const run = createShellExecRunner({ scratchDir })
  const env = { PATH: `${relay.shellPath}:${dirname(process.execPath)}` }
  const exec = (command: string, maxMs: number) =>
    run({ command, env, timeoutMs: 1_000, hostWait: { markerPath: relay.waitMarkerPath, maxMs } })
  return { relay, exec }
}

describe('P34: host-served time is not billed to the shell timeout', () => {
  it('a relayed kovo-run outlasting the shell timeout completes, and its marker is gone', async t => {
    const { relay, exec } = await relayedShell(t, 1_300)
    const res = await exec(`kovo-run -e 'x' | cat`, 60_000)
    assert.equal(res.exitCode, 0, JSON.stringify(res))
    assert.equal(res.stdout, 'served\n')
    assert.equal(existsSync(relay.waitMarkerPath), false)
  })

  it("the shell's own time stays bounded, and so does the unbilled wait", async t => {
    const { exec } = await relayedShell(t, 2_000)
    const own = await exec('sleep 3', 60_000)
    assert.equal(own.exitCode, 124)
    const waited = await exec(`kovo-run -e 'x' | cat`, 200)
    assert.equal(waited.exitCode, 124)
  })

  it('the wait is capped by the run deadline; only a relayed kovo-run gets one', () => {
    const now = 1_000_000
    const waitOf = (deadlineMs: number | undefined) => {
      const timeoutMs = shellTimeoutMsOf('relayed_kovo_run', deadlineMs, now)
      return shellHostWaitMsOf('relayed_kovo_run', timeoutMs, deadlineMs, now)
    }
    assert.equal(waitOf(now + 600_000), 480_000)
    assert.equal(waitOf(now + 70_000), 0)
    assert.equal(waitOf(undefined), MAX_SHELL_HOST_WAIT_MS)
    assert.equal(shellHostWaitMsOf('default', 60_000, undefined, now), 0)
  })

  it('the workspace shell carries the wait to the worker, and a run abort still cancels it at once', async t => {
    const requests: ShellExecRequest[] = []
    const run = new AbortController()
    const session = {
      shellExec: (req: ShellExecRequest, signal: AbortSignal) => {
        requests.push(shellExecRequestSchema.parse(req))
        return new Promise<never>((_, reject) => {
          signal.addEventListener('abort', () => reject(signal.reason as Error), { once: true })
          setTimeout(() => run.abort(new Error('run aborted')), 20)
        })
      },
    }
    const sandbox = createSeamSandbox({
      timeline: UNRECORDED_TURN0,
      leaseMode: 'sticky_workspace',
      pool: { acquire: async () => ({ session, release: async () => undefined }) as never },
      runSignal: run.signal,
      bump: () => {},
      seedSharedPlane: () => undefined,
    })
    t.after(() => sandbox.dispose())
    const ws = await sandbox.openWorkspace('w1', new AbortController().signal)
    const call = ws.sandbox.execBash({ command: 'kovo-run', timeoutMs: 1_000, hostWaitMs: 60_000 })
    await assert.rejects(call, /run aborted/)
    assert.deepEqual(requests[0]?.hostWait, {
      markerPath: '/kovo-scratch/.kovo-relay/waiting',
      maxMs: 60_000,
    })
  })
})
