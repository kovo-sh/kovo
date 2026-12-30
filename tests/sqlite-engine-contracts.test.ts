/**
 * Real SQLite engine contracts for the lab fork's `S_0` path (always runs in the fast suite, < 1s, zero internal
 * mocks): every database here is a real `node:sqlite` file, and the only faked edge is the engine CLI, whose volumes are
 * directories of this host and whose helpers run as the real processes they name (`host-volumes.ts`).
 *
 *   - Capture: a copy of a live WAL database with the journals beside it, made while its writer stands still, holds every
 *     committed row; one of the main file alone holds none.
 *   - Check: SQLite recovers each frozen file on a copy of its own (`refusedSqliteOf`), so `S_0` keeps its journals byte for
 *     byte; a damaged or truncated one refuses the freeze, and nothing the check made is left.
 *   - Isolation: two forks cloned from one `S_0` write through their own WAL / SHM files; neither sees the other's
 *     writes nor live's post-snapshot writes, and live never sees a fork's.
 *   - Write / rollback parity: a rolled-back fork transaction leaves `S_0` content intact, and the same committed write
 *     on a WAL clone and a rollback-journal clone yields identical state.
 *
 * Defensive QA verification only: private dirs under `~/.cache/kovo/tmp`, benign canary rows.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  truncateSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { type TestContext, test } from 'node:test'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { CanonicalMount } from '../src/server/runtime/lab/lab-fork-host-paths.ts'
import { refusedSqliteOf } from '../src/server/runtime/lab/lab-fork-sqlite-check.ts'
import { frozenCopyOf } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import type {
  LiveContainerId,
  NonRootUidGid,
  S0VolumeName,
  SourceKey,
} from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import {
  copyMountIntoLabVolumeClone,
  createLabVolumeClone,
} from '../src/server/runtime/lab/lab-fork-volume-clone.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { hostVolumes } from './helpers/host-volumes.ts'

const LIVE = 'app-a_data'
const USER = '1000:1000' as NonRootUidGid
const signal = (): AbortSignal => AbortSignal.timeout(5_000)

function scratchDir(t: TestContext, prefix: string): string {
  const root = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(root, { recursive: true })
  const dir = mkdtempSync(join(root, prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function open(t: TestContext, file: string): DatabaseSync {
  const db = new DatabaseSync(file)
  t.after(() => {
    if (db.isOpen) db.close()
  })
  return db
}

/** A live app database in WAL mode with auto-checkpoint off: every committed row stays in `-wal` until close. */
function liveWalDb(t: TestContext, file: string, rows: number): DatabaseSync {
  const db = open(t, file)
  db.exec('PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;')
  db.exec('CREATE TABLE note (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, body TEXT NOT NULL)')
  const insert = db.prepare('INSERT INTO note (owner, body) VALUES (?, ?)')
  for (let i = 0; i < rows; i++) insert.run(i % 2 === 0 ? 'tenant-a' : 'tenant-b', `canary-${i}`)
  return db
}

const rows = (db: DatabaseSync): unknown[] =>
  db.prepare('SELECT id, owner, body FROM note ORDER BY id').all()
const sha256 = (data: string | Buffer): string => createHash('sha256').update(data).digest('hex')
const digest = (db: DatabaseSync): string => sha256(JSON.stringify(rows(db)))
const integrity = (db: DatabaseSync): unknown =>
  (db.prepare('PRAGMA integrity_check').get() as { integrity_check: unknown }).integrity_check

/** The database at `from` as a power cut would leave it: the file and its `-wal`. */
function crashCopy(from: string, to: string): void {
  for (const side of ['', '-wal'])
    if (existsSync(`${from}${side}`)) copyFileSync(`${from}${side}`, `${to}${side}`)
}

/** An engine whose one live volume is `dir/live`. */
function lab(t: TestContext) {
  const dir = scratchDir(t, 'ksec-')
  const [liveDir, state] = [join(dir, 'live'), join(dir, 'state')]
  for (const path of [liveDir, state]) mkdirSync(path)
  const volumes = hostVolumes(t, state, { [LIVE]: liveDir })
  const docker: DockerRunner = async argv => {
    assertSandboxRuleArgv(argv, 'lab')
    return volumes.answer(argv) ?? ''
  }
  const supervisor = new ContainerSupervisor({ docker, stateDir: state, ownerPid: process.pid })
  const io = hostForkIo({
    ...{ docker, supervisor },
    exec: {
      run: argv => docker([...argv]),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
  })
  /** One helper's copy of `source` in a new volume; answers the directory a container mounts of it. */
  const cloned = async (source: string, volumeName: string): Promise<string> => {
    await createLabVolumeClone(docker, { volumeName, labels: [] }, signal())
    const helper = { imageName: 'relay:1', labels: [], context: 'contract' }
    const copy = { volumeName, user: USER, source: `type=volume,source=${source}`, ...helper }
    await copyMountIntoLabVolumeClone(docker, copy, signal())
    const mount = `type=volume,source=${volumeName},target=/data,volume-subpath=kovo-clone`
    return volumes.pathIn(['run', '--mount', mount], '/data')
  }
  /** What the check says of `files` in the frozen volume `s0`. */
  const refusal = (s0: string, ...files: readonly string[]) => {
    const id = 'a'.repeat(64) as LiveContainerId
    const key = `volume:${LIVE}` as SourceKey
    const mount: CanonicalMount = {
      ...{ kind: 'volume', name: LIVE, subpath: null, target: '/data', readOnly: false },
    }
    const source = {
      ...({ kind: 'copied_volume', key, liveVolume: LIVE } as const),
      ...{ ownerUser: USER, allHoldersRoot: false },
    }
    const ledger = { runId: 'run-contract', created: [] }
    const input: Parameters<typeof refusedSqliteOf>[1] = {
      ...{ runId: 'run-contract', appImage: 'app-a:1', helperImage: 'relay:1', signal: signal() },
      s0: {
        app: { id, user: USER, rootfs: { kind: 'own_image' }, mounts: [mount] },
        siblings: [],
        sources: new Map([[key, frozenCopyOf(source, s0 as S0VolumeName)]]),
        observers: files.map(name => ({
          ...{ kind: 'sqlite', ownerId: id, physicalKey: `${key}/${name}` },
          live: { engine: 'sqlite', container: id, file: `/data/${name}` },
        })),
      },
    }
    return refusedSqliteOf(io, input, ledger)
  }
  return { liveDir, volumes, cloned, refusal }
}

const bytesIn = (dir: string): Record<string, string> =>
  Object.fromEntries(readdirSync(dir).map(name => [name, sha256(readFileSync(join(dir, name)))]))

test('capture: a copy with its journals holds every committed WAL-only row; the main file alone does not', async t => {
  const h = lab(t)
  const live = liveWalDb(t, join(h.liveDir, 'app.db'), 400)
  assert.ok(statSync(join(h.liveDir, 'app.db-wal')).size > 0, 'live rows sit in the WAL')
  const raw = join(h.liveDir, '..', 'raw.db')
  copyFileSync(join(h.liveDir, 'app.db'), raw)
  assert.equal(
    open(t, raw).prepare("SELECT count(*) AS n FROM sqlite_master WHERE name = 'note'").get()?.n,
    0,
    'the main file alone predates every WAL commit',
  )
  const s0 = await h.cloned(LIVE, 's0')
  const copy = open(t, join(s0, 'app.db'))
  assert.deepEqual(rows(copy), rows(live))
  assert.equal(integrity(copy), 'ok')
})

test('check: SQLite looks at a copy of each frozen file, and refuses a damaged or truncated one', async t => {
  const h = lab(t)
  const live = liveWalDb(t, join(h.liveDir, 'app.db'), 400)
  const cut = open(t, join(h.liveDir, 'cut.db'))
  cut.exec('CREATE TABLE note (body TEXT)')
  for (let i = 0; i < 400; i++) cut.prepare('INSERT INTO note VALUES (?)').run(`canary-${i}`)
  cut.close()
  const whole = statSync(join(h.liveDir, 'cut.db')).size
  truncateSync(join(h.liveDir, 'cut.db'), whole - 4096)
  writeFileSync(join(h.liveDir, 'not.db'), 'SQLite format 3\0'.padEnd(4096, 'x'))
  const s0 = await h.cloned(LIVE, 's0')
  const before = bytesIn(s0)
  assert.ok('app.db-wal' in before)

  assert.equal(await h.refusal('s0', 'app.db'), null)
  for (const name of ['cut.db', 'not.db']) {
    const refused = await h.refusal('s0', 'app.db', name)
    assert.equal(refused?.fault, 's0_freeze_refused', name)
    assert.match(refused.detail, new RegExp(`the copy of /data/${name} is damaged`))
  }
  const absent = await h.refusal('s0', 'gone.db')
  assert.match(absent?.detail ?? '', /could not look at the frozen files/)
  assert.deepEqual(bytesIn(s0), before, 'S_0 keeps its journals as they were')
  assert.deepEqual(h.volumes.left(), ['s0'], 'nothing of the check is left')
  assert.equal(rows(live).length, 400)
})

test('isolation: sibling forks of one S_0 write only their own WAL; live and forks never see each other', async t => {
  const h = lab(t)
  const live = liveWalDb(t, join(h.liveDir, 'app.db'), 64)
  const s0 = await h.cloned(LIVE, 's0')
  const s0Rows = rows(live)
  live.prepare('INSERT INTO note (owner, body) VALUES (?, ?)').run('tenant-a', 'live-after-s0')
  const [liveDigest, frozen] = [digest(live), bytesIn(s0)]
  const fork = (name: string) => h.cloned('s0,volume-subpath=kovo-clone', name)
  const [dirA, dirB] = [await fork('fork-a'), await fork('fork-b')]
  const [forkA, forkB] = [open(t, join(dirA, 'app.db')), open(t, join(dirB, 'app.db'))]
  for (const db of [forkA, forkB]) {
    assert.deepEqual(rows(db), s0Rows, 'a fork opens at S_0, never live post-snapshot state')
    db.exec('PRAGMA wal_autocheckpoint=0;')
  }
  forkA.prepare("UPDATE note SET body = 'fork-a-wrote' WHERE owner = 'tenant-b'").run()
  forkA.prepare("DELETE FROM note WHERE owner = 'tenant-a'").run()
  forkB.prepare('INSERT INTO note (owner, body) VALUES (?, ?)').run('tenant-b', 'fork-b-wrote')
  assert.deepEqual(readdirSync(dirA).sort(), ['app.db', 'app.db-shm', 'app.db-wal'])
  assert.equal(digest(live), liveDigest, 'no fork write reaches live')
  assert.ok(rows(forkB).every(r => (r as { body: string }).body !== 'fork-a-wrote'))
  assert.equal(rows(forkB).length, s0Rows.length + 1)
  assert.ok(rows(forkA).every(r => (r as { owner: string }).owner === 'tenant-b'))
  const fresh = open(t, join(await fork('fork-c'), 'app.db'))
  assert.deepEqual(rows(fresh), s0Rows, 'a later fork from the same S_0 is pristine')
  assert.deepEqual(bytesIn(s0), frozen, 'S_0 itself never moves')
})

test('write/rollback parity: a rolled-back fork write leaves S_0; one committed write is identical on WAL and DELETE clones', async t => {
  const dir = scratchDir(t, 'ksec-parity-')
  const live = liveWalDb(t, join(dir, 'app.db'), 120)
  crashCopy(join(dir, 'app.db'), join(dir, 's0.db'))
  const liveDigest = digest(live)
  const s0Digest = digest(open(t, join(dir, 's0.db')))
  const forks = (['WAL', 'DELETE'] as const).map((mode, i) => {
    const file = join(dir, `fork-${i}.db`)
    crashCopy(join(dir, 's0.db'), file)
    const db = open(t, file)
    db.exec(`PRAGMA journal_mode=${mode}`)
    return { mode, db }
  })
  const write = (db: DatabaseSync): void => {
    db.prepare("UPDATE note SET owner = 'tenant-b' WHERE id % 3 = 0").run()
    db.prepare('DELETE FROM note WHERE id % 7 = 0').run()
    db.prepare('INSERT INTO note (owner, body) VALUES (?, ?)').run('tenant-a', 'fork-write')
  }
  for (const { mode, db } of forks) {
    db.exec('BEGIN')
    write(db)
    assert.notEqual(digest(db), s0Digest, `${mode}: the write is visible inside its transaction`)
    db.exec('ROLLBACK')
    assert.equal(digest(db), s0Digest, `${mode}: rollback restores S_0`)
    assert.equal(integrity(db), 'ok')
    db.exec('BEGIN')
    write(db)
    db.exec('COMMIT')
  }
  const [walFork, deleteFork] = forks
  assert.ok(walFork !== undefined && deleteFork !== undefined)
  assert.notEqual(digest(walFork.db), s0Digest)
  assert.equal(
    digest(walFork.db),
    digest(deleteFork.db),
    'one write, one state, whatever the journal mode',
  )
  walFork.db.close()
  const reopened = open(t, join(dir, 'fork-0.db'))
  assert.equal(
    digest(reopened),
    digest(deleteFork.db),
    'the WAL fork checkpoints to the same state on close',
  )
  assert.equal(digest(live), liveDigest, 'live never moves')
})
