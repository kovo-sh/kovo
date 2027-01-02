/**
 * Type-safety wave A, lab sensors and DB frontier (Rung 1, `$0`, < 5s, no internal mocks): a read that failed is never
 * a clean "nothing there". Real SQLite files through the production `createDbPlant`, a real directory tree, and a
 * loopback AF_UNIX `kovo-sensor-bpf` daemon. Each failure has its clean twin beside it.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import { createDbPlant, type DbPlant } from '../src/server/runtime/lab/db-plant.ts'
import { locateOwnedRowKeys } from '../src/server/runtime/lab/db-row-locate.ts'
import type { LabPlantPersona } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { classifyLocated } from '../src/server/runtime/lab/lab-db-row-frontier-batch.ts'
import { classifyRowWithFrontier } from '../src/server/runtime/lab/lab-db-row-frontier.ts'
import { resolveLiveRowOwnership } from '../src/server/runtime/lab/lab-db-row-ownership.ts'
import { attachLabEbpfSensors } from '../src/server/runtime/lab/lab-ebpf-sensor-collector.ts'
import { LabSentinelInodeIndex } from '../src/server/runtime/lab/lab-ebpf-sentinel-inodes.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { openRunSensorJournal } from '../src/server/runtime/lab/lab-runner-sensors.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { loopbackSensorDaemon, sensorFrame } from './helpers/kovo-sensor-bpf-loopback.ts'
import { testRunSensorJournal } from './helpers/lab-run-sensor-journal.ts'

const signal = new AbortController().signal
const dir = mkdtempSync(join(tmpdir(), 'kovo-wa3-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const BUDGET = 64 * 1024
const linux = process.platform === 'linux'
/** A directory mode refuses nothing to root, so the unreadable-directory cases need an ordinary user. */
const modesBind = linux && process.getuid?.() !== 0
const thisProcess: DockerRunner = async () => `${process.pid}\n`

async function until(cond: () => boolean): Promise<void> {
  while (!cond()) await new Promise(resolve => setTimeout(resolve, 2))
}

/** A sentinel root holding `sub/read`; `lock` / `unlock` take away and give back the host's access to `sub`. */
function sentinelTree(t: TestContext) {
  const root = mkdtempSync(join(dir, 'root-'))
  const sub = join(root, 'sub')
  mkdirSync(sub)
  const path = join(sub, 'read')
  writeFileSync(path, 'x')
  const { dev, ino } = statSync(path, { bigint: true })
  t.after(() => chmodSync(sub, 0o700))
  return {
    ...{ root, path, dev, ino },
    lock: () => chmodSync(sub, 0o000),
    unlock: () => chmodSync(sub, 0o700),
  }
}

describe('fs sentinel index', () => {
  it('an unreadable sentinel directory is unreadable, and recovers', { skip: !modesBind }, t => {
    const tree = sentinelTree(t)
    const index = new LabSentinelInodeIndex([tree.root])
    tree.lock()
    const blocked = index.lookup(tree.dev, tree.ino)
    assert.equal(blocked.kind, 'unreadable')
    assert.match(blocked.kind === 'unreadable' ? blocked.detail : '', /EACCES/)
    assert.deepEqual(index.lookup(tree.dev + 1n, 1n), { kind: 'not_sentinel' }, 'another device')
    tree.unlock()
    assert.deepEqual(index.lookup(tree.dev, tree.ino), { kind: 'sentinel', path: tree.path })
    tree.lock()
    assert.equal(index.lookup(tree.dev, tree.ino).kind, 'unreadable', 'lost after a good scan')
  })

  it('clean twin: a foreign inode, a deleted sentinel and a removed root are no sentinels', t => {
    const tree = sentinelTree(t)
    const index = new LabSentinelInodeIndex([tree.root])
    assert.deepEqual(index.lookup(tree.dev, tree.ino), { kind: 'sentinel', path: tree.path })
    const own = statSync(import.meta.filename, { bigint: true })
    assert.deepEqual(index.lookup(own.dev, own.ino), { kind: 'not_sentinel' })
    rmSync(tree.path)
    assert.deepEqual(index.lookup(tree.dev, tree.ino), { kind: 'not_sentinel' })
    const gone = new LabSentinelInodeIndex([join(dir, 'never-made')])
    assert.deepEqual(gone.lookup(tree.dev, tree.ino), { kind: 'not_sentinel' })
  })

  for (const locked of [true, false])
    it(
      locked
        ? 'an open the host could not judge truncates vfs_access alone'
        : 'clean twin: a readable root judges the same open and leaves no gap',
      { skip: !modesBind },
      async t => {
        const tree = sentinelTree(t)
        const journal = new LabPhysicalSensorJournal(BUDGET, () => 1, processHostOrderClock())
        const daemon = await loopbackSensorDaemon(t)
        const attachment = await attachLabEbpfSensors(journal, {
          containers: ['app'],
          docker: thisProcess,
          socketPath: daemon.socketPath,
          fsSentinelRoots: [tree.root],
          frameBudgetBytes: BUDGET,
          signal: t.signal,
        })
        if (attachment.kind !== 'attached') return assert.fail(JSON.stringify(attachment))
        const { collector } = attachment
        t.after(() => collector.close())
        const { socket, watchAdd } = await daemon.client
        if (locked) tree.lock()
        socket.write(
          sensorFrame({
            ...{ type: 'file_open', cgroupId: watchAdd.cgroupIds[0], flags: 0 },
            ...{ dev: tree.dev.toString(), ino: tree.ino.toString() },
          }),
        )
        assert.deepEqual(await collector.fence(t.signal), { kind: 'drained' })
        const status = collector.status()
        if (status.kind !== 'streaming') return assert.fail(status.kind)
        const { recorded, sentinelUnreadable, unwatchedInodeDropped, lastSentinelFailure } =
          status.telemetry
        assert.deepEqual(
          [recorded, sentinelUnreadable, unwatchedInodeDropped],
          locked ? [0, 1, 0] : [1, 0, 0],
        )
        assert.equal(lastSentinelFailure !== null, locked)
        assert.equal(journal.status('vfs_access'), locked ? 'truncated' : 'complete')
        assert.equal(journal.status('host_exec_observer'), 'complete')
      },
    )
})

describe('fork cgroup watch', () => {
  it(
    'a launch aborted mid-watch still counts the late watch and its release',
    { skip: !linux },
    async t => {
      const launch = new AbortController()
      let adds = 0
      const daemon = await loopbackSensorDaemon(t, {
        before: r => {
          if (r.op === 'watch_add' && ++adds === 2) launch.abort(new Error('launch aborted'))
        },
      })
      const journal = new LabPhysicalSensorJournal(BUDGET, () => 1, processHostOrderClock())
      const sensors = await openRunSensorJournal(
        { ...testRunSensorJournal(journal, daemon.socketPath), signal: t.signal },
        {
          ...{ containers: ['app'], docker: thisProcess, fsSentinelRoots: [] },
          attachDbWireJournal: () => () => {},
        },
      )
      await assert.rejects(sensors.watchFork(['fork-app'], launch.signal), /launch aborted/)
      await until(() => daemon.requests.some(r => r.op === 'watch_remove'))
      // The fence answers after the `watch_remove` ack, so the release has settled.
      assert.deepEqual(await sensors.fence(t.signal), { kind: 'drained' })
      const { forkCgroups } = await sensors.close()
      assert.deepEqual(forkCgroups, { watched: 1, unwatched: 1, refused: 0, lastRefusal: null })
    },
  )
})

const SCHEMA = `
  CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
  CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER REFERENCES users(id), title TEXT);
  CREATE TABLE shares (id TEXT PRIMARY KEY, note_id INTEGER REFERENCES notes(id),
    grantee_id INTEGER REFERENCES users(id));
  CREATE TABLE docs (id INTEGER PRIMARY KEY, title TEXT);
  CREATE TABLE doc_holders (id TEXT PRIMARY KEY, doc_id INTEGER REFERENCES docs(id),
    user_id INTEGER REFERENCES users(id));
  INSERT INTO users VALUES (101, 'alice'), (102, 'bob');
  INSERT INTO notes VALUES (1, 102, 'b1');
  INSERT INTO docs VALUES (1, 'd1');
  INSERT INTO doc_holders VALUES ('h1', 1, 102);
`
const ALICE: LabPlantPersona = { handle: 'alice', tenant: 'tenant_a', identities: ['alice'] }
const BOB: LabPlantPersona = { handle: 'bob', tenant: 'tenant_b', identities: ['bob'] }
/** A persona the lab database holds no identity row for. */
const GHOST: LabPlantPersona = { handle: 'ghost', tenant: 'tenant_g', identities: ['ghost'] }
const OWNER = { principal: 'bob', tenant: 'tenant_b' }

let seq = 0
function lab(extra = ''): DbPlant {
  const file = join(dir, `db-${seq++}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`${SCHEMA} ${extra}`)
  db.close()
  return createDbPlant(
    { engine: 'sqlite', container: 'lab-db', file },
    {
      run: async argv => runFakeSqlite3Cli(argv, dir, printedRows),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
  )
}

async function read(plant: DbPlant, table: string, pk: string) {
  const live = await resolveLiveRowOwnership(plant, [ALICE, BOB], signal)
  return classifyRowWithFrontier(plant, { table, pk, owner: OWNER }, live, signal)
}

describe('DB row frontier', () => {
  it('a row the read does not find is absent, never an ownership verdict', async () => {
    assert.deepEqual(await read(lab(), 'notes', '999'), { kind: 'absent' })
    assert.equal((await read(lab(), 'notes', '1')).kind, 'classified')
  })

  it('a located row that is gone on its re-read fails the capture', async () => {
    const plant = lab()
    const live = await resolveLiveRowOwnership(plant, [ALICE, BOB], signal)
    // Read under another column list than the frontier's own, so the row is selected again.
    const stale = {
      target: { table: 'notes', pk: '999', owner: OWNER },
      ...{ columns: ['title'] as const, values: ['b1'] },
    }
    await assert.rejects(
      classifyLocated(plant, [stale], live, signal, { kind: 'every_row' }),
      /re-read absent/,
    )
  })

  it('a referencing row with a NULL key names its table uncovered', async () => {
    const hidden = await read(lab(`INSERT INTO shares VALUES (NULL, 1, 101);`), 'notes', '1')
    const keyed = await read(lab(`INSERT INTO shares VALUES ('s1', 1, 101);`), 'notes', '1')
    if (hidden.kind !== 'classified' || keyed.kind !== 'classified') return assert.fail()
    assert.deepEqual(hidden.omitted, [{ table: 'shares', reason: 'fk_unwalkable' }])
    assert.deepEqual(keyed.omitted, [])
    assert.ok(keyed.links.some(l => l.table === 'shares' && l.pk === 's1'))
  })

  it('the FK walk reads the parents of a NULL-key referrer: a hidden second holder is foreign', async () => {
    const shared = await read(lab(`INSERT INTO doc_holders VALUES (NULL, 1, 101);`), 'docs', '1')
    const sole = await read(lab(), 'docs', '1')
    if (shared.kind !== 'classified' || sole.kind !== 'classified') return assert.fail()
    assert.equal(shared.custody.owner.kind, 'owner_fk_foreign')
    assert.equal(sole.custody.owner.kind, 'owned')
  })
})

describe('owned row locate', () => {
  const locate = async (owner: string, personas: readonly LabPlantPersona[]) => {
    const plant = lab()
    const graph = await plant.introspect(signal)
    return locateOwnedRowKeys(plant, graph, { table: 'notes', owner }, { personas }, signal)
  }

  it('an owner the live plane cannot identify is refused, never an empty answer', async () => {
    assert.deepEqual(await locate('ghost', [ALICE, BOB, GHOST]), {
      kind: 'refused',
      reason: 'owner_identity_unresolved',
    })
    assert.deepEqual(await locate('nobody', [ALICE, BOB]), {
      kind: 'refused',
      reason: 'owner_persona_unknown',
    })
  })

  it('clean twin: an identified owner with no row answers empty, one with a row answers it', async () => {
    assert.deepEqual(await locate('alice', [ALICE, BOB]), { kind: 'complete', pks: [] })
    assert.deepEqual(await locate('bob', [ALICE, BOB]), { kind: 'complete', pks: ['1'] })
  })
})
