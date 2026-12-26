/**
 * The run-wide pool of idle explore forks (`<5s`, `$0`, zero LLM): a fork one worker's round left clean, or reset to its
 * pre-round rows, serves the next round of ANY worker of the run.
 *   1. Another worker reuses it instead of launching a fork; a worker with an idle fork of its own gets that one.
 *   2. A taken fork changes owner: only the end of the worker that last drained it disposes it.
 *   3. A dead idle fork is disposed and the next idle one serves the round.
 *   4. Run close disposes every idle fork, whoever left it; another run's host never sees one.
 * Real seams: `createCodingProveHost` over loopback universes with their own SQLite files; the fork launcher and the
 * in-container `sqlite3` CLI are the scripted edges.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import type { RuntimeRoundCaller } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import type { WarmPodResetPort } from '../src/server/runtime/lab/lab-fork-warm-pod.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4021'
const PERSONAS = attestedPersonas([
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
])
const dir = mkdtempSync(join(tmpdir(), 'kovo-runwide-'))
after(() => rmSync(dir, { recursive: true, force: true }))
let files = 0

function execSql(file: string, sql: string): void {
  const db = new DatabaseSync(file)
  try {
    db.exec(sql)
  } finally {
    db.close()
  }
}

/** One forked copy of the target: `GET /me` touches its session row, anything else only answers. */
async function serveUniverse(t: TestContext) {
  const file = join(dir, `universe-${++files}.sqlite`)
  execSql(file, 'CREATE TABLE sessions (touched INTEGER); INSERT INTO sessions VALUES (0)')
  const server = createServer((req, res) => {
    if (req.url === '/me') execSql(file, 'UPDATE sessions SET touched = touched + 1')
    res.end('{"ok":true}')
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return { file, origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}` }
}

/** The clone's `general_log` read: one whole journaled statement. */
const JOURNAL = `2026-12-24 10:00:00.000001\t1\tQuery\t${Buffer.from('SELECT 1').toString('hex')}\n`

/** Puts the fork's one row back, as its server's `S_0` replay does. */
const resetOf = (file: string): WarmPodResetPort => ({
  kind: 'bound',
  run: async () => JOURNAL,
  sidecars: [
    {
      kind: 'cloned_db',
      engine: 'mariadb',
      restore: {
        kind: 'frozen_s0',
        resetToTemplate: async () => execSql(file, 'UPDATE sessions SET touched = 0'),
      },
      journal: {
        kind: 'journal_attested',
        journal: { engine: 'mariadb', container: 'fork-db', client: ['mariadb'] },
      },
    },
  ],
})

function worker(workerId: string) {
  const end = new AbortController()
  const caller = {
    ...{ kind: 'swarm_worker', workerId, refusedWrites: { refusedWrite: () => {} } },
    ...{ signal: new AbortController().signal, sessionEnd: end.signal },
  } satisfies RuntimeRoundCaller
  return { caller, end }
}

function lab(t: TestContext) {
  const forks = { launched: [] as string[], disposed: [] as string[], dead: new Set<string>() }
  const counters: string[] = []
  /** The fork each path was last dialed on. */
  const dialed = new Map<string, string>()
  /** `/pair/*` hops answer once two of them arrived, so their two rounds hold a fork each. */
  const paired = Promise.withResolvers<void>()
  let pairs = 0
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const forkId = `kovo_fork_${String(forks.launched.length + 1).padStart(16, '0')}`
        forks.launched.push(forkId)
        const { origin, file } = await serveUniverse(t)
        const exec = {
          run: async (argv: readonly string[]) => runFakeSqlite3Cli(argv, dir, printedRows),
          readSession: HERMETIC_READS,
        }
        const connections = async () => ({
          conns: [{ engine: 'sqlite' as const, container: 'fork-db', file }],
          gaps: [],
        })
        return {
          kind: 'forked',
          fork: {
            ...{ forkId, origin, fsSentinel: { kind: 'not_armed' } },
            dbSnapshots: bindLabDbSnapshotPort({ exec, connections }),
            ...{ ...FRESH_FORK_POD, warmReset: resetOf(file), ...FORK_IDLE },
            isAlive: async () =>
              forks.dead.has(forkId)
                ? { kind: 'dead', container: 'fork-app', detail: 'container is exited' }
                : { kind: 'alive' },
            dispose: async () => void forks.disposed.push(forkId),
          },
        }
      },
    },
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    forkUniverse,
    runId: 'runwide-pool',
    targetOrigin: ORIGIN,
    allowedOrigins: [ORIGIN],
    personas: PERSONAS,
    onCounter: name => void counters.push(name),
    send: async (_persona, req, signal) => {
      const { pathname } = new URL(req.url)
      dialed.set(pathname, req.forkDial?.forkId ?? 'live')
      if (pathname.startsWith('/pair/')) {
        if (++pairs === 2) paired.resolve()
        await paired.promise
      }
      const res = await fetch(`${req.forkDial?.loopbackOrigin ?? ORIGIN}${pathname}`, { signal })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers),
        body: await res.text(),
      }
    },
  })
  /** One round of `w` over `path`: the fork it ran on. */
  const explore = async (w: ReturnType<typeof worker>, path: string): Promise<string> => {
    const script = `return (await kovo.http('alice', '${path}')).status`
    const round = { script, timeoutMs: 4_000, caller: w.caller }
    const out = await host.runExploreScript(round, w.caller.signal)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    return dialed.get(path) ?? assert.fail(`${path} never dialed`)
  }
  /** Two concurrent rounds: each worker leaves its own fork idle. */
  const bothIdle = async (a: ReturnType<typeof worker>, b: ReturnType<typeof worker>) => {
    const pair = await Promise.all([explore(a, '/pair/a'), explore(b, '/pair/b')])
    assert.equal(new Set(pair).size, 2, 'concurrent rounds never share a fork')
    assert.deepEqual(forks.disposed, [])
    return pair
  }
  const count = (name: string) => counters.filter(c => c === `coding_prove.fork.${name}`).length
  return { host, forks, explore, bothIdle, count }
}

describe('an idle explore fork serves every worker of its run', () => {
  it("worker B reuses worker A's reset fork: no second launch", async t => {
    const l = lab(t)
    const first = await l.explore(worker('a'), '/me')
    assert.equal(l.count('explore_pod_reset'), 1)
    assert.equal(l.count('explore_reused'), 0)
    assert.equal(await l.explore(worker('b'), '/health'), first)
    assert.equal(l.count('explore_reused'), 1)
    assert.deepEqual(l.forks.launched, [first])
    await l.host.closeExploreForks()
    assert.deepEqual(l.forks.disposed, [first])
  })

  it('a worker with an idle fork of its own gets that one, whichever idled first', async t => {
    const l = lab(t)
    const [a, b] = [worker('a'), worker('b')]
    const [ofA, ofB] = await l.bothIdle(a, b)
    // Each round puts its fork back last, so both orders are asked.
    assert.equal(await l.explore(b, '/b1'), ofB)
    assert.equal(await l.explore(b, '/b2'), ofB)
    assert.equal(await l.explore(a, '/a1'), ofA)
    assert.equal(await l.explore(a, '/a2'), ofA)
    assert.equal(l.forks.launched.length, 2)
  })

  it('a dead idle fork is disposed and the next idle one serves the round', async t => {
    const l = lab(t)
    const [a, b] = [worker('a'), worker('b')]
    const [ofA, ofB] = await l.bothIdle(a, b)
    l.forks.dead.add(ofA)
    assert.equal(await l.explore(a, '/a1'), ofB)
    assert.deepEqual(l.forks.disposed, [ofA])
    assert.equal(l.count('explore_idle_dead'), 1)
    assert.equal(l.forks.launched.length, 2)
  })
})

describe('a taken fork changes owner and leaks nowhere', () => {
  it("its last owner's end leaves it alone; its new owner's end disposes it", async t => {
    const l = lab(t)
    const [a, b] = [worker('a'), worker('b')]
    const fork = await l.explore(a, '/health')
    assert.equal(await l.explore(b, '/health'), fork)
    a.end.abort()
    assert.deepEqual(l.forks.disposed, [])
    b.end.abort()
    await l.host.closeExploreForks()
    assert.deepEqual(l.forks.disposed, [fork])
  })

  it('run close disposes every idle fork, whichever worker left it', async t => {
    const l = lab(t)
    await l.bothIdle(worker('a'), worker('b'))
    await l.host.closeExploreForks()
    assert.deepEqual([...l.forks.disposed].sort(), l.forks.launched)
  })

  it("another run's host never gets one", async t => {
    const [one, two] = [lab(t), lab(t)]
    await one.explore(worker('a'), '/health')
    await two.explore(worker('a'), '/health')
    assert.equal(two.count('explore_reused'), 0)
    assert.equal(two.forks.launched.length, 1)
  })
})
