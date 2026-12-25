/**
 * P40 S1 (`<5s`, `$0`, zero LLM): the warm explore fork's DB read-back is a host-only digest of EVERY verified lab
 * database (`DbSnapshotPort.digestScope`), never the sealed one-database capture, so neither a database past the
 * 512-row capsule ceiling nor a multi-database stack sends a read-only round's fork cold (`db_unattested`), and a
 * database the host cannot read whole names its typed reason (`explore_spent.db_unattested.<reason>`).
 *
 * Real seams: `createCodingProveHost` over a loopback target per universe, each holding its own SQLite databases that
 * the fork's real snapshot port (`bindLabDbSnapshotPort`) reads (the fork pool and the in-container `sqlite3` CLI are
 * the fakes: the container boundary).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import type { RuntimeRoundCaller } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { DbSnapshotPort } from '../src/server/runtime/lab/db-row-snapshot.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { FORK_ALIVE, NO_WARM_RESET } from './helpers/fork-db-ports.ts'

const ORIGIN = 'http://127.0.0.1:4021'
const PERSONAS = attestedPersonas([
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
])
const WIDE_ROWS = 600

const dir = mkdtempSync(join(tmpdir(), 'kovo-p40-s1-db-'))
after(() => rmSync(dir, { recursive: true, force: true }))
let files = 0

/**
 * A universe's databases: `wide` is one database past the capsule row ceiling; `multi` is an app database plus a
 * sibling audit database (two tabled verified plants); `unverified` adds a candidate that is no database at all.
 */
type Stack = 'wide' | 'multi' | 'unverified'

function seedStack(stack: Stack): { readonly app: string; readonly all: readonly string[] } {
  const app = join(dir, `app-${++files}.sqlite`)
  const db = new DatabaseSync(app)
  db.exec('CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL)')
  if (stack === 'wide') {
    const insert = db.prepare('INSERT INTO notes (body) VALUES (?)')
    db.exec('BEGIN')
    for (let i = 0; i < WIDE_ROWS; i++) insert.run(`seed-${i}`)
    db.exec('COMMIT')
  }
  db.close()
  if (stack === 'wide') return { app, all: [app] }
  const audit = join(dir, `audit-${files}.sqlite`)
  const aux = new DatabaseSync(audit)
  aux.exec('CREATE TABLE audit_log (id INTEGER PRIMARY KEY, what TEXT NOT NULL)')
  aux.exec("INSERT INTO audit_log (what) VALUES ('boot')")
  aux.close()
  if (stack === 'multi') return { app, all: [app, audit] }
  const junk = join(dir, `junk-${files}.sqlite`)
  writeFileSync(junk, 'not a database file at all, just text bytes\n'.repeat(8))
  return { app, all: [app, audit, junk] }
}

/** One forked copy of the target: `GET /notes/touch` writes the app DB, `GET /audit/touch` the sibling one. */
async function serveUniverse(t: TestContext, stack: Stack) {
  const dbs = seedStack(stack)
  const server = createServer((req, res) => {
    const write = (file: string, sql: string) => {
      const db = new DatabaseSync(file)
      try {
        db.exec(sql)
      } finally {
        db.close()
      }
    }
    if (req.url === '/notes/touch') write(dbs.app, "INSERT INTO notes (body) VALUES ('written')")
    if (req.url === '/audit/touch')
      write(dbs.all[1]!, "INSERT INTO audit_log (what) VALUES ('read')")
    res.setHeader('content-type', 'application/json')
    res.end(JSON.stringify({ ok: true }))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, files: dbs.all }
}

/** The snapshot port over one fork's OWN database files (never the live lab's). */
const forkDbPortOf = (files: readonly string[]) =>
  bindLabDbSnapshotPort({
    exec: {
      run: async argv =>
        runFakeSqlite3Cli(argv, dir, (db, sql) => {
          const row = db.prepare(sql).get() as Record<string, unknown> | undefined
          return row === undefined ? '' : String(Object.values(row)[0] ?? '')
        }),
    },
    connections: async () => ({
      conns: files.map((file, i) => ({
        engine: 'sqlite' as const,
        container: `fork-db-${i}`,
        file,
      })),
      gaps: [],
    }),
  })

/** The fork's bound snapshot port (the binding always binds one). */
function boundPort(port: DbSnapshotPort | undefined): Extract<DbSnapshotPort, { kind: 'bound' }> {
  assert.equal(port?.kind, 'bound')
  return port as Extract<DbSnapshotPort, { kind: 'bound' }>
}

function lab(t: TestContext, stack: Stack) {
  const forks = { checkedOut: [] as string[], disposed: [] as string[] }
  const counters: string[] = []
  const ports: ReturnType<typeof forkDbPortOf>[] = []
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const forkId = `kovo_fork_${String(forks.checkedOut.length + 1).padStart(16, '0')}`
        forks.checkedOut.push(forkId)
        const { origin, files } = await serveUniverse(t, stack)
        const dispose = async () => void forks.disposed.push(forkId)
        const dbSnapshots = forkDbPortOf(files)
        ports.push(dbSnapshots)
        return {
          kind: 'forked',
          fork: {
            forkId,
            origin,
            fsSentinel: { kind: 'not_mounted' },
            warmReset: NO_WARM_RESET,
            isAlive: FORK_ALIVE,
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
    runId: `p40-s1-${stack}`,
    targetOrigin: ORIGIN,
    allowedOrigins: [ORIGIN],
    personas: PERSONAS,
    onCounter: name => void counters.push(name),
    send: async (_persona, req, signal) => {
      const url = new URL(req.url)
      const dial = `${req.forkDial?.loopbackOrigin ?? url.origin}${url.pathname}`
      const res = await fetch(dial, { method: req.method, signal })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers),
        body: await res.text(),
      }
    },
  })
  const stop = new AbortController()
  const caller: RuntimeRoundCaller = {
    kind: 'swarm_worker',
    workerId: 'w1',
    signal: stop.signal,
    sessionEnd: new AbortController().signal,
    refusedWrites: { refusedWrite: () => {} },
  }
  const explore = async (script: string) => {
    const out = await host.runExploreScript({ script, timeoutMs: 4_000, caller }, caller.signal)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    return out
  }
  const count = (name: string) => counters.filter(c => c === `coding_prove.fork.${name}`).length
  return { host, forks, counters, ports, explore, count }
}

const READ = `return (await kovo.http('alice', '/notes')).status`
const touch = (path: string) => `return (await kovo.http('alice', '${path}')).status`

describe('P40 S1: a read-only round keeps its warm fork past the sealed-capture bounds', () => {
  for (const stack of ['wide', 'multi'] as const)
    it(`${stack}: GET-only rounds attest the fork DB unchanged and reuse one fork`, async t => {
      const l = lab(t, stack)
      for (let i = 0; i < 3; i++) await l.explore(READ)
      assert.equal(l.count('explore_db_attested_unchanged'), 3, String(l.counters))
      assert.equal(l.count('explore_reused'), 2)
      assert.equal(l.forks.checkedOut.length, 1)
      assert.deepEqual(l.forks.disposed, [])
      assert.ok(!l.counters.some(c => c.includes('db_unattested')), String(l.counters))
      // The sealed capture reads the wide lab whole and still refuses to choose between two databases.
      const sealed = await boundPort(l.ports[0]).captureScope(new AbortController().signal)
      if (stack === 'wide') {
        assert.equal(sealed.capture.kind, 'complete')
        assert.ok(sealed.capture.kind === 'complete' && sealed.capture.rows.length >= WIDE_ROWS)
      } else assert.deepEqual(sealed.capture, { kind: 'refused', reason: 'lab_db_ambiguous' })
      await l.host.closeExploreForks()
      assert.deepEqual(l.forks.disposed, l.forks.checkedOut)
    })
})

describe('P40 S1: a round that writes any verified database still spends its fork', () => {
  for (const [stack, path] of [
    ['wide', '/notes/touch'],
    ['multi', '/notes/touch'],
    ['multi', '/audit/touch'],
  ] as const)
    it(`${stack}: a GET ${path} that writes marks db_rows_changed and goes cold`, async t => {
      const l = lab(t, stack)
      await l.explore(READ)
      await l.explore(touch(path))
      assert.equal(l.count('explore_spent.db_rows_changed'), 1, String(l.counters))
      assert.deepEqual(l.forks.disposed, l.forks.checkedOut, 'disposed when the round drained')
      await l.explore(READ)
      assert.equal(l.forks.checkedOut.length, 2, 'the dirty fork serves no later round')
    })
})

describe('P40 S1: a database the host cannot read whole names its typed reason', () => {
  it('an unverified candidate attests nothing: db_unattested.database_unverified', async t => {
    const l = lab(t, 'unverified')
    await l.explore(READ)
    assert.equal(l.count('explore_spent.db_unattested'), 1, String(l.counters))
    assert.equal(l.count('explore_spent.db_unattested.database_unverified'), 1)
    assert.equal(l.count('explore_db_attested_unchanged'), 0)
    assert.deepEqual(l.forks.disposed, l.forks.checkedOut)
    const digest = await boundPort(l.ports[0]).digestScope(new AbortController().signal)
    assert.equal(digest.kind === 'unattested' && digest.reason, 'database_unverified')
  })

  it('an aborted read is read_aborted, never an attested digest', async t => {
    const l = lab(t, 'wide')
    await l.explore(READ)
    const aborted = AbortSignal.abort(new Error('round over'))
    const digest = await boundPort(l.ports[0]).digestScope(aborted)
    assert.equal(digest.kind === 'unattested' && digest.reason, 'read_aborted')
  })
})
