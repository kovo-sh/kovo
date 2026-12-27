/**
 * Fast fork recovery cutover (`<5s`, `$0`, no Docker): one launch pipeline over one frozen SQLite `S_0`.
 *
 * Real attach adapter, coordinator, launch queue, supervisor ledger and prove host over REAL SQLite files (the
 * `sqlite3` / `base64` / `rm` execs run on host temp paths) and a real loopback app; every other container verb is a
 * scripted CLI edge.
 *
 * - `S_0`: frozen once whatever the burst, WAL rows included; every fork is an inode of its own, and nothing stays
 *   beside the live file.
 * - Launch: a burst is served whole and in the order it asked, with no refusal; independent stages overlap.
 * - PROVE: a checkout only ever answers with a heap no round dialed (`heapEpoch === 0`), each round with a fork of its
 *   own, and the verdict never waits for that fork's removal.
 * - Leaks: `disposeRun` leaves 0 containers, 0 volumes, 0 networks and no staged file, whichever stage it cuts off.
 */
import assert from 'node:assert/strict'
import { channel } from 'node:diagnostics_channel'
import { readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it, type TestContext } from 'node:test'
import type { LabForkOutcome } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import type { ForkPhase, ForkPhaseMs } from '../src/server/runtime/lab/lab-fork-launch-pipeline.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attachedSqliteLab, NOTHING, openSqlite } from './helpers/attached-sqlite-lab.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB, FRESH_STATE } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:18080'
const SEED = ['tenant-a:a1', 'tenant-b:b1']
const signal = (): AbortSignal => AbortSignal.timeout(10_000)

/** Every message published on `name` while the test runs. */
function published<T>(t: TestContext, name: string): T[] {
  const seen: T[] = []
  const onMessage = (message: unknown): void => void seen.push(message as T)
  channel(name).subscribe(onMessage)
  t.after(() => void channel(name).unsubscribe(onMessage))
  return seen
}

const rowsOf = (db: DatabaseSync): string[] =>
  db
    .prepare('SELECT owner, body FROM notes ORDER BY id')
    .all()
    .map(row => `${row.owner}:${row.body}`)

const forkOf = (outcome: LabForkOutcome) => {
  assert.ok(outcome.kind === 'forked', JSON.stringify(outcome))
  return outcome.fork
}

describe('one frozen SQLite S_0', () => {
  it('16 checkouts at once: one freeze, 16 forks with an inode each, and nothing left behind', async t => {
    const runId = 'run-ffr-burst'
    const cloned = published<{ runId: string; from: string }>(t, 'lab.fork.sqlite_s0_cloned')
    const h = await attachedSqliteLab(t, runId)
    const served: number[] = []
    const checkouts = Array.from({ length: 16 }, async (_, at) => {
      const outcome = await h.port.fork(signal(), FRESH_STATE)
      served.push(at)
      return outcome
    })
    const forks = (await Promise.all(checkouts)).map(forkOf)
    assert.equal(served.length, 16)
    for (const { heap, entropy } of forks) {
      assert.ok(heap.heapEpoch === 0 && heap.origin.kind === 'independent_boot')
      assert.equal(heap.origin.boot, entropy, 'the heap is clean by this very boot')
    }
    assert.equal(new Set(forks.map(fork => JSON.stringify(fork.entropy))).size, 16)
    assert.deepEqual(h.execs, { vacuum: 1, base64: 1 }, 'the live primary is read once')
    assert.ok(cloned.filter(c => c.runId === runId && c.from === 'host_file').length >= 16)

    h.live.exec("INSERT INTO notes (owner, body) VALUES ('tenant-a', 'live-later')")
    const [s0Name = ''] = readdirSync(h.staging).filter(name => name.endsWith('.sqlite'))
    const files = forks.map(fork => join(h.staging, fork.forkId, s0Name))
    const inodes = [join(h.staging, s0Name), ...files].map(file => statSync(file).ino)
    assert.equal(new Set(inodes).size, 17, 'no fork shares an inode with S_0 or another fork')
    const [first, ...others] = files.map(file => openSqlite(t, file))
    assert.ok(first)
    first.exec('PRAGMA journal_mode=WAL; DELETE FROM notes')
    for (const db of others) assert.deepEqual(rowsOf(db), SEED, 'S_0 with its WAL rows, no more')
    assert.deepEqual(rowsOf(h.live), [...SEED, 'tenant-a:live-later'])
    assert.deepEqual(h.leaks().besideLive, [], 'the snapshot left the live dir')

    const late = forkOf(await h.port.fork(signal(), FRESH_STATE))
    assert.deepEqual(rowsOf(openSqlite(t, join(h.staging, late.forkId, s0Name))), SEED)
    assert.equal(h.execs.vacuum, 1)
    await h.router.disposeRun(runId)
    assert.deepEqual(h.leaks(), NOTHING)
  })
})

describe('one launch pipeline', () => {
  const PHASES: readonly ForkPhase[] = [
    ...(['admit', 'ingress', 'isolation', 'db_copy', 'mounts'] as const),
    ...(['readmit', 'app_boot', 'expose', 'health', 'attest'] as const),
  ]

  it('publishes every stage once per fork; the independent ones start together, the app only after them', async t => {
    const runId = 'run-ffr-phases'
    const seen = published<ForkPhaseMs>(t, 'lab.fork.phase_ms')
    const h = await attachedSqliteLab(t, runId)
    const fork = forkOf(await h.port.fork(signal(), FRESH_STATE))
    const own = seen.filter(p => p.runId === runId && p.forkId === fork.forkId)
    assert.deepEqual(own.map(p => p.phase).sort(), [...PHASES].sort())
    const at = (phase: ForkPhase) => own.find(p => p.phase === phase)!
    const side = (['ingress', 'isolation', 'db_copy', 'mounts'] as const).map(at)
    const ends = side.map(p => p.startMs + p.ms)
    for (const stage of side) {
      assert.ok(stage.startMs >= at('admit').startMs + at('admit').ms, 'nothing before admission')
      assert.ok(stage.startMs <= Math.min(...ends), `${stage.phase} waited for a sibling`)
    }
    assert.ok(at('readmit').startMs >= Math.max(...ends), 'admitted again once all are done')
    assert.ok(at('app_boot').startMs >= at('readmit').startMs + at('readmit').ms)
  })

  for (const phase of PHASES)
    it(`a run disposed at ${phase} leaves nothing`, async t => {
      const runId = `run-ffr-cut-${phase}`
      const h = await attachedSqliteLab(t, runId)
      const cut = Promise.withResolvers<Promise<void>>()
      const onPhase = (message: unknown): void => {
        const at = message as ForkPhaseMs
        if (at.runId === runId && at.phase === phase) cut.resolve(h.router.disposeRun(runId))
      }
      channel('lab.fork.phase_ms').subscribe(onPhase)
      t.after(() => void channel('lab.fork.phase_ms').unsubscribe(onPhase))
      const [forked] = await Promise.allSettled([
        h.port.fork(signal(), FRESH_STATE),
        cut.promise.then(p => p),
      ])
      assert.ok(forked.status === 'rejected' || forked.value.kind === 'unavailable')
      assert.deepEqual(h.leaks(), NOTHING)
    })
})

describe('proof forks', () => {
  /** A prove host whose every fork is a loopback copy; `removal` holds back each teardown. */
  async function proveLab(t: TestContext) {
    const app = await listenDisposable(t, (_req, res) => res.end('{}'))
    const removal = Promise.withResolvers<void>()
    const forks: { id: string; ended: boolean; removed: boolean }[] = []
    const counters: string[] = []
    const dialed = new Set<string | undefined>()
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'run-ffr-prove',
      targetOrigin: ORIGIN,
      allowedOrigins: [ORIGIN],
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      onCounter: name => void counters.push(name),
      forkUniverse: {
        kind: 'bound',
        port: {
          forkability: forkableAtS0,
          fork: async () => {
            const id = `kovo-fork-${String(forks.length + 1).padStart(16, '0')}`
            const state = { id, ended: false, removed: false }
            forks.push(state)
            return {
              kind: 'forked',
              fork: {
                ...{ forkId: id, origin: `http://127.0.0.1:${app.port}`, dbSnapshots: NO_FORK_DB },
                ...{ ...FRESH_FORK_POD, ...FORK_IDLE, fsSentinel: { kind: 'not_armed' } },
                dispose: async () => {
                  state.ended = true
                  await removal.promise
                  state.removed = true
                },
              },
            }
          },
        },
      },
      send: async (_persona, req) => {
        dialed.add(req.forkDial?.forkId)
        return { status: 200, headers: {}, body: '{}' }
      },
    })
    return { host, forks, counters, dialed, removal }
  }

  it('a proof answers while its fork is still being removed, and each round had a fork of its own', async t => {
    const l = await proveLab(t)
    const script = `await kovo.user('alice').fetch('/notes/1')`
    const prove = () => l.host.runProofScript({ oracle: 'tenancy_canary', script } as never)
    assert.equal((await prove()).confirmed, false)
    assert.equal((await prove()).confirmed, false)
    assert.ok(l.forks.length >= 2)
    assert.ok(
      l.forks.every(f => f.ended && !f.removed),
      'every teardown began, none was awaited',
    )
    assert.deepEqual(l.dialed, new Set(l.forks.map(f => f.id)), 'no round reused a fork')
    const retired = l.counters.filter(c => c === 'coding_prove.fork.retired_async')
    assert.equal(retired.length, l.forks.length)
    l.removal.resolve()
  })
})
