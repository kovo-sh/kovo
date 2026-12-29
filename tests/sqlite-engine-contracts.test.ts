/**
 * Real SQLite engine contracts for the lab fork's `S_0` path (always runs in the fast suite, < 1s, zero internal
 * mocks): every database here is a real `node:sqlite` file, and the only faked edge is the Docker exec boundary, where
 * each container argv is executed as the real host process it names (`base64`, `rm`, `mv`) against a host dir standing
 * in for the container's mount.
 *
 *   - Capture: `VACUUM INTO` a live WAL database holds every committed WAL-only row (a raw copy of the main file holds
 *     none) and is one whole rollback-journal database that `stageAttachSqliteS0` admits; a truncated stream fails
 *     closed.
 *   - Isolation: two forks staged from one `S_0` write through their own WAL / SHM files; neither sees the other's
 *     writes nor live's post-snapshot writes, and live never sees a fork's.
 *   - Journal swap: `copyIntoLabVolumeClone` (drop the live `-wal` / `-shm` / `-journal`, then copy `S_0` over the
 *     live path) opens exactly `S_0`; keeping the stale live WAL instead replays live's post-snapshot rows into the
 *     fork, which is why the drop step exists.
 *   - Write / rollback parity: a rolled-back fork transaction leaves `S_0` content intact, and the same committed write
 *     on a WAL clone and a rollback-journal clone yields identical state.
 *
 * Defensive QA verification only: private dirs under `~/.cache/kovo/tmp`, benign canary rows.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  truncateSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { join, posix } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { type TestContext, test } from 'node:test'
import { promisify } from 'node:util'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import {
  attachSqliteForkDir,
  removeAttachSqliteFork,
  attachSqliteS0HostFile,
  cloneAttachSqliteFork,
  removeAttachSqliteS0,
  stageAttachSqliteS0,
} from '../src/server/runtime/lab/lab-attach-sqlite-stage.ts'
import { copyIntoLabVolumeClone } from '../src/server/runtime/lab/lab-fork-volume-clone.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import type { LabPrimaryVolume } from '../src/server/runtime/lab/lab-runner-base.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

const execFileAsync = promisify(execFile)
const PRIMARY = 'kovo-lab-primary-sqlite'
/** The primary's data dir inside its container (the host dir standing in for it is per test). */
const DATA_DIR = '/data'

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
const digest = (db: DatabaseSync): string =>
  createHash('sha256')
    .update(JSON.stringify(rows(db)))
    .digest('hex')
const integrity = (db: DatabaseSync): unknown =>
  (db.prepare('PRAGMA integrity_check').get() as { integrity_check: unknown }).integrity_check

/** The Docker exec edge: `exec <PRIMARY> <cmd...>` runs `<cmd...>` as a real host process (paths are host paths). */
const primaryExec: DbPlantExecutor = {
  async run(argv, signal) {
    assert.equal(argv[0], 'exec')
    assert.equal(argv[1], PRIMARY)
    const [cmd, ...args] = argv.slice(2)
    assert.ok(cmd !== undefined, 'exec argv names a command')
    return (await execFileAsync(cmd, args, { signal, maxBuffer: 64 * 1024 * 1024 })).stdout
  },
  readSession: HERMETIC_READS,
}

const VALUE_FLAGS = new Set([
  '--name',
  '--network',
  '--user',
  '--cap-drop',
  '--security-opt',
  '--log-driver',
  '--label',
  '--entrypoint',
  '--mount',
])

/**
 * The Docker run edge for `--network none` `--read-only` volume helpers: runs `--entrypoint` with its args as a real
 * host process, each `--mount type=volume,source=<v>,target=<t>` path rewritten onto the host dir `volumes` maps
 * `<v>` to. Records every argv it ran.
 */
function volumeHelperEngine(volumes: ReadonlyMap<string, string>): {
  readonly docker: DockerRunner
  readonly calls: string[][]
} {
  const calls: string[][] = []
  const docker: DockerRunner = async (argv, signal) => {
    calls.push([...argv])
    assert.equal(argv[0], 'run')
    const flags = new Map<string, string[]>()
    let at = 1
    while (argv[at]?.startsWith('--')) {
      const flag = argv[at] ?? ''
      if (VALUE_FLAGS.has(flag)) {
        flags.set(flag, [...(flags.get(flag) ?? []), argv[at + 1] ?? ''])
        at += 2
      } else at += 1
    }
    assert.deepEqual(flags.get('--network'), ['none'])
    assert.ok(argv.includes('--read-only') && argv.includes('--rm'))
    const mounts = (flags.get('--mount') ?? []).map(spec => {
      const fields = new Map(spec.split(',').map(kv => kv.split('=') as [string, string]))
      const host = volumes.get(fields.get('source') ?? '')
      assert.ok(host !== undefined, `helper mounts a known volume: ${spec}`)
      return { target: fields.get('target') ?? '', host }
    })
    const onHost = (arg: string): string => {
      for (const m of mounts)
        if (arg === m.target || arg.startsWith(`${m.target}/`))
          return `${m.host}${arg.slice(m.target.length)}`
      return arg
    }
    const [entrypoint] = flags.get('--entrypoint') ?? []
    assert.ok(entrypoint !== undefined, 'helper names its entrypoint')
    const args = argv.slice(at + 1).map(onHost)
    return (await execFileAsync(entrypoint, args, { signal })).stdout
  }
  return { docker, calls }
}

test('capture: VACUUM INTO holds every committed WAL-only row as one whole database; a raw copy does not', async t => {
  const dir = scratchDir(t, 'ksec-cap-')
  const live = liveWalDb(t, join(dir, 'app.db'), 400)
  assert.ok(statSync(join(dir, 'app.db-wal')).size > 0, 'live rows sit in the WAL')
  copyFileSync(join(dir, 'app.db'), join(dir, 'raw.db'))
  const raw = open(t, join(dir, 'raw.db'))
  assert.equal(
    raw.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name = 'note'").get()?.n,
    0,
    'the main file alone predates every WAL commit',
  )
  live.exec(`VACUUM INTO '${join(dir, 's0.db')}'`)
  const bytes = readFileSync(join(dir, 's0.db'))
  assert.deepEqual([bytes[18], bytes[19]], [1, 1], 'S_0 is a rollback-journal file (no WAL needed)')
  assert.ok(!existsSync(join(dir, 's0.db-wal')))
  const s0 = open(t, join(dir, 's0.db'))
  assert.deepEqual(rows(s0), rows(live))
  assert.equal(integrity(s0), 'ok')

  const hostDir = attachSqliteForkDir(join(dir, 'state'), 'fork-1')
  const stage = (snapshotFile: string) => {
    const hostFile = attachSqliteS0HostFile(join(dir, 'state'), snapshotFile)
    const signal = AbortSignal.timeout(5_000)
    const input = { exec: primaryExec, primaryId: PRIMARY, snapshotFile, hostFile, signal }
    return { hostFile, staged: stageAttachSqliteS0(input) }
  }
  const s0Host = stage(join(dir, 's0.db'))
  await s0Host.staged
  assert.equal(statSync(s0Host.hostFile).mode & 0o777, 0o600, 'S_0 is the host owner alone’s')
  const staged = await cloneAttachSqliteFork(s0Host.hostFile, hostDir)
  assert.deepEqual(readFileSync(staged), bytes, 'the staged fork is byte-identical to S_0')
  assert.notEqual(statSync(staged).ino, statSync(s0Host.hostFile).ino, 'and an inode of its own')
  assert.equal(statSync(join(dir, 'state', 'attach-sqlite-forks')).mode & 0o777, 0o700)
  assert.equal(statSync(staged).mode & 0o777, 0o666)

  const truncated = join(dir, 'truncated.db')
  copyFileSync(join(dir, 's0.db'), truncated)
  truncateSync(truncated, bytes.length - bytes.readUInt16BE(16))
  const refused = stage(truncated)
  await assert.rejects(refused.staged, /truncated stream/)
  assert.ok(!existsSync(refused.hostFile), 'a refused stream stages nothing')
  removeAttachSqliteS0(s0Host.hostFile)
  removeAttachSqliteS0(s0Host.hostFile)
  assert.ok(!existsSync(s0Host.hostFile))
  removeAttachSqliteFork(hostDir)
  removeAttachSqliteFork(hostDir)
  assert.ok(!existsSync(hostDir))
})

test('isolation: sibling forks of one S_0 write only their own WAL; live and forks never see each other', async t => {
  const dir = scratchDir(t, 'ksec-iso-')
  const live = liveWalDb(t, join(dir, 'app.db'), 64)
  live.exec(`VACUUM INTO '${join(dir, 's0.db')}'`)
  const s0Rows = rows(live)
  live.prepare('INSERT INTO note (owner, body) VALUES (?, ?)').run('tenant-a', 'live-after-s0')
  const liveDigest = digest(live)
  const snapshotFile = join(dir, 's0.db')
  const hostFile = attachSqliteS0HostFile(join(dir, 'state'), snapshotFile)
  const signal = AbortSignal.timeout(5_000)
  await stageAttachSqliteS0({
    ...{ exec: primaryExec, primaryId: PRIMARY, snapshotFile, hostFile, signal },
  })
  const stage = (forkId: string) =>
    cloneAttachSqliteFork(hostFile, attachSqliteForkDir(join(dir, 'state'), forkId))
  const [fileA, fileB] = [await stage('fork-a'), await stage('fork-b')]
  const forkA = open(t, fileA)
  const forkB = open(t, fileB)
  for (const fork of [forkA, forkB]) {
    assert.deepEqual(rows(fork), s0Rows, 'a fork opens at S_0, never live post-snapshot state')
    fork.exec('PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;')
  }
  forkA.prepare("UPDATE note SET body = 'fork-a-wrote' WHERE owner = 'tenant-b'").run()
  forkA.prepare("DELETE FROM note WHERE owner = 'tenant-a'").run()
  forkB.prepare('INSERT INTO note (owner, body) VALUES (?, ?)').run('tenant-b', 'fork-b-wrote')
  assert.deepEqual(
    readdirSync(join(dir, 'state', 'attach-sqlite-forks', 'fork-a')).sort(),
    ['s0.db', 's0.db-shm', 's0.db-wal'],
    "fork A's journals live in its own private dir",
  )
  assert.equal(digest(live), liveDigest, 'no fork write reaches live')
  assert.ok(rows(forkB).every(r => (r as { body: string }).body !== 'fork-a-wrote'))
  assert.equal(rows(forkB).length, s0Rows.length + 1)
  assert.ok(rows(forkA).every(r => (r as { owner: string }).owner === 'tenant-b'))
  const fresh = open(t, await stage('fork-c'))
  assert.deepEqual(rows(fresh), s0Rows, 'a later fork from the same S_0 is pristine')
  assert.deepEqual(rows(open(t, hostFile)), s0Rows, 'S_0 itself never moves')
})

test('journal swap: copyIntoLabVolumeClone opens exactly S_0; a kept stale live WAL leaks live state', async t => {
  const root = scratchDir(t, 'ksec-swap-')
  const liveVolume = join(root, 'live-volume')
  mkdirSync(liveVolume)
  const live = liveWalDb(t, join(liveVolume, 'app.db'), 50)
  live.exec(`VACUUM INTO '${join(liveVolume, 's0.db')}'`)
  const s0Digest = digest(open(t, join(liveVolume, 's0.db')))
  const insert = live.prepare('INSERT INTO note (owner, body) VALUES (?, ?)')
  for (let i = 0; i < 20; i++) insert.run('tenant-b', `live-after-s0-${i}`)
  assert.ok(
    existsSync(join(liveVolume, 'app.db-wal')) && existsSync(join(liveVolume, 'app.db-shm')),
  )

  // The fork volume is a `cp -a` clone of the live volume taken while live runs: it carries live's journals.
  const cloneOf = (name: string): string => {
    const at = join(root, name)
    cpSync(liveVolume, at, { recursive: true })
    return at
  }
  const stale = cloneOf('stale-volume')
  rmSync(join(stale, 'app.db'))
  copyFileSync(join(stale, 's0.db'), join(stale, 'app.db'))
  const leaked = open(t, join(stale, 'app.db'))
  assert.equal(digest(leaked), digest(live), "a kept live WAL replays live's post-snapshot rows")
  assert.notEqual(digest(leaked), s0Digest)
  leaked.close()

  const forkHost = join(root, 'fork-volume')
  mkdirSync(forkHost)
  const engine = volumeHelperEngine(
    new Map([
      ['app-a_data', liveVolume],
      ['kovo-lab-fork-data', forkHost],
    ]),
  )
  const into: LabPrimaryVolume = {
    kind: 'volume',
    volumeName: 'kovo-lab-fork-data',
    volumeNonce: 'n1',
    dataDir: DATA_DIR,
    baselineVolume: null,
    user: `${process.getuid?.() ?? 1000}:${process.getgid?.() ?? 1000}`,
  }
  await copyIntoLabVolumeClone(
    engine.docker,
    {
      ...{ into, fromVolume: 'app-a_data', imageName: 'app-a:latest', labels: [], context: 'swap' },
      content: {
        kind: 'sqlite_fork',
        liveFile: posix.join(DATA_DIR, 'app.db'),
        forkFile: posix.join(DATA_DIR, 's0.db'),
      },
    },
    AbortSignal.timeout(5_000),
  )
  assert.equal(engine.calls.length, 1, 'one helper copies, drops the journals and installs S_0')
  assert.deepEqual(readdirSync(forkHost).sort(), ['app.db', 's0.db'], 'S_0 stays for a warm reset')
  const fork = open(t, join(forkHost, 'app.db'))
  assert.equal(digest(fork), s0Digest, 'the fork opens exactly S_0')
  assert.equal(integrity(fork), 'ok')
  assert.equal(
    live.prepare('SELECT count(*) AS n FROM note').get()?.n,
    70,
    'live keeps its own state',
  )
})

test('write/rollback parity: a rolled-back fork write leaves S_0; one committed write is identical on WAL and DELETE clones', async t => {
  const dir = scratchDir(t, 'ksec-parity-')
  const live = liveWalDb(t, join(dir, 'app.db'), 120)
  live.exec(`VACUUM INTO '${join(dir, 's0.db')}'`)
  const liveDigest = digest(live)
  const s0Digest = digest(open(t, join(dir, 's0.db')))
  const forks = (['WAL', 'DELETE'] as const).map((mode, i) => {
    const file = join(dir, `fork-${i}.db`)
    copyFileSync(join(dir, 's0.db'), file)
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
