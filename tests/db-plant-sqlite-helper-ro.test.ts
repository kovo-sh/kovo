/**
 * The SQLite helper container reads through a read-only mount: only a write shares the app's volumes writable, and a
 * WAL database keeps its uncheckpointed rows when the mount refuses SQLite a new `-shm`. The in-container clients read a
 * settled WAL database in the rootfs of a `read_only` container, which the helper cannot see.
 *
 * The host cases run the helper's real scripts on files and a directory their user cannot write. The Docker cases run the
 * exact argv on the real images, with `KOVO_REQUIRE_DOCKER_TESTS=1` alone (a missing image then fails it).
 */
import assert from 'node:assert/strict'
import { execFile, spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { DatabaseSync } from 'node:sqlite'
import { describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import { labRunIds } from '../src/server/core/ids/lab-ids.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import {
  SQLITE_HELPER_IMAGE,
  sqliteClientArgv,
  sqliteClientProbeArgv,
  sqliteScriptFrame,
  sqliteSessionArgv,
} from '../src/server/runtime/lab/db-plant-sqlite-client.ts'
import { discoverKovoLabDbConnections } from '../src/server/runtime/lab/lab-db-scope-kovo.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { strangerOwned } from './helpers/owner-labels.ts'
import { realPath, sqliteFiles } from './helpers/sqlite-archives.ts'

const HELPER = { kind: 'helper_container', user: '1000:1000' } as const
const COPY_DIR = '/kovo-wal-copy'
const ROWS = 'SELECT x FROM t ORDER BY rowid'
const at = (file: string, container = 'app') => ({ engine: 'sqlite', container, file }) as const

describe('the SQLite helper mounts', () => {
  const conn = at('/data/app.db')
  const volumesFrom = (argv: readonly string[]): string => {
    assert.equal(assertSandboxRuleArgv(argv, 'lab'), 'run')
    return argv[argv.indexOf('--volumes-from') + 1]!
  }

  it('are read-only for a probe, a read and a session, with a private tmpfs', () => {
    for (const argv of [
      sqliteClientProbeArgv(conn, 'helper_container'),
      sqliteClientArgv(conn, HELPER, 'SELECT 1', 'read'),
      sqliteSessionArgv(conn, HELPER),
    ]) {
      assert.equal(volumesFrom(argv), 'app:ro')
      assert.equal(argv[argv.indexOf('--tmpfs') + 1], `${COPY_DIR}:rw,noexec,nosuid,nodev`)
    }
  })

  it('are writable for a write alone, which so still blocks a freeze', () => {
    const argv = sqliteClientArgv(conn, HELPER, 'DELETE FROM t', 'write')
    assert.equal(volumesFrom(argv), 'app')
    assert.equal(argv.includes('--tmpfs'), false)
  })
})

describe('the SQLite helper labels', () => {
  const RUN = 'run-app-a'
  const helperArgvs = (conn: Parameters<typeof sqliteSessionArgv>[0]): string[][] => [
    sqliteClientProbeArgv(conn, 'helper_container'),
    sqliteClientArgv(conn, HELPER, 'SELECT 1', 'read'),
    sqliteClientArgv(conn, HELPER, 'DELETE FROM t', 'write'),
    sqliteSessionArgv(conn, HELPER),
  ]
  const LABELS = [
    ...['--label', 'dev.kovo.lab=1', '--label', `dev.kovo.run=${RUN}`],
    ...['--label', 'dev.kovo.role=sqlite-helper'],
  ]

  it('name the run and the role, never a service, and change nothing else of the argv', () => {
    const unlabelled = helperArgvs(at('/data/app.db'))
    for (const [i, argv] of helperArgvs({ ...at('/data/app.db'), runId: RUN }).entries()) {
      assert.equal(assertSandboxRuleArgv(argv, 'lab'), 'run')
      const from = argv.indexOf('--label')
      assert.deepEqual(argv.slice(from, from + LABELS.length), LABELS)
      assert.deepEqual(argv.toSpliced(from, LABELS.length), unlabelled[i])
      assert.ok(!argv.some(arg => arg.includes('dev.kovo.service')))
    }
    assert.ok(!unlabelled.flat().includes('--label'), 'no run, no label')
  })

  it('reach every file of a booted lab, whose discovery passes its own running helper by', async t => {
    const [app, helper] = ['a'.repeat(64), 'b'.repeat(64)]
    const touched: string[] = []
    const doc = ['/app-a', [], '/srv', [], {}, null, 'private']
    const found = await discoverKovoLabDbConnections(
      {
        run: async argv => {
          assertSandboxRuleArgv(argv, 'lab')
          if (argv[0] === 'ps') return `${app} web \n${helper}  sqlite-helper\n`
          touched.push(...argv)
          return argv[0] === 'inspect'
            ? JSON.stringify(doc)
            : (realPath(argv) ?? assert.fail(argv.join(' ')))
        },
        listSqliteFiles: async (query, signal) => {
          touched.push(...query.argv)
          return sqliteFiles(['/srv/app.db'])(query, signal)
        },
        readSession: HERMETIC_READS,
      },
      { kind: 'kovo_lab', labRunId: labRunIds.of(RUN) },
      t.signal,
      new Set(),
    )
    assert.deepEqual(found, { conns: [{ ...at('/srv/app.db', app), runId: RUN }], gaps: [] })
    assert.ok(touched.includes(app) && !touched.includes(helper))
  })
})

/** What the database's client left behind: open, closed cleanly, or gone with its `-wal` alone. */
type State = 'rollback' | 'live' | 'closed' | 'wal_only'
const EXPECTED: Record<State, string> = {
  rollback: 'base\n',
  live: 'base\nin-wal\n',
  closed: 'base\n',
  wal_only: 'base\nin-wal\n',
}

/** Every file of `dir` with its bytes: a read must change neither. */
const contentsOf = (dir: string): [string, string][] =>
  readdirSync(dir)
    .sort()
    .map(name => [name, readFileSync(join(dir, name)).toString('hex')])

/** A `state` database in a directory its user cannot write, and the host's stand-in for the helper's tmpfs. */
function readOnlyDb(t: TestContext, state: State): { dir: string; file: string; copies: string } {
  const root = mkdtempSync(join(tmpdir(), 'kovo sqlite-ro-'))
  const [made, dir, copies] = [join(root, 'made'), join(root, 'data'), join(root, 'copies')]
  for (const each of [made, dir, copies]) mkdirSync(each)
  const writer = new DatabaseSync(join(state === 'live' ? dir : made, 'app.db'))
  t.after(() => {
    if (writer.isOpen) writer.close()
    chmodSync(dir, 0o755)
    rmSync(root, { recursive: true, force: true })
  })
  if (state !== 'rollback') writer.exec('PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0')
  writer.exec("CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('base')")
  if (state === 'live' || state === 'wal_only')
    writer.exec("PRAGMA wal_checkpoint(TRUNCATE); INSERT INTO t VALUES ('in-wal')")
  else writer.close()
  if (state !== 'live')
    for (const suffix of state === 'wal_only' ? ['', '-wal'] : [''])
      copyFileSync(join(made, `app.db${suffix}`), join(dir, `app.db${suffix}`))
  for (const name of readdirSync(dir)) chmodSync(join(dir, name), 0o444)
  chmodSync(dir, 0o555)
  return { dir, file: join(dir, 'app.db'), copies }
}

/** The command `argv` runs in the helper, with `copies` for its tmpfs. */
const inHelper = (argv: readonly string[], copies: string): string[] =>
  argv.slice(argv.indexOf(SQLITE_HELPER_IMAGE) + 2).map(arg => (arg === COPY_DIR ? copies : arg))

const python = spawnSync('python3', ['-I', '-c', 'import sqlite3']).status === 0
const skip = !python
  ? 'python3 with sqlite3 missing'
  : process.getuid?.() === 0 && 'root ignores the file modes that stand for a read-only mount'

describe('the SQLite helper scripts on a directory they cannot write', { skip }, () => {
  for (const state of ['rollback', 'live', 'closed', 'wal_only'] as const)
    it(`a read sees every committed row (${state}) and changes nothing`, t => {
      const { dir, file, copies } = readOnlyDb(t, state)
      const before = contentsOf(dir)
      const argv = inHelper(sqliteClientArgv(at(file), HELPER, ROWS, 'read'), copies)
      const run = spawnSync('python3', argv, { encoding: 'utf8' })
      assert.equal(run.stdout, EXPECTED[state], run.stderr)
      assert.deepEqual(contentsOf(dir), before)
      assert.deepEqual(readdirSync(copies), [], 'no copy outlives its read')
    })

  it('refuses an absent file and a write, and names the SQL error of a copy', t => {
    const { dir, file, copies } = readOnlyDb(t, 'wal_only')
    const read = (path: string, sql: string) =>
      spawnSync('python3', inHelper(sqliteClientArgv(at(path), HELPER, sql, 'read'), copies), {
        encoding: 'utf8',
      })
    for (const [path, sql, why] of [
      [join(dir, 'absent.db'), ROWS, /unable to open database file/],
      [file, 'DELETE FROM t', /readonly database/],
      [file, 'SELECT * FROM missing', /no such table: missing/],
    ] as const) {
      const run = read(path, sql)
      assert.notEqual(run.status, 0)
      assert.match(run.stderr, why)
    }
    assert.deepEqual(readdirSync(copies), [])
  })

  it('a session copies anew per statement, and holds one copy through a transaction', async t => {
    const { dir, file, copies } = readOnlyDb(t, 'wal_only')
    await using teardown = new AsyncDisposableStack()
    const argv = inHelper(sqliteSessionArgv(at(file), HELPER), copies)
    const { child } = spawnDisposable(teardown, 'python3', argv, {
      stdio: ['pipe', 'pipe', 'inherit'],
    })
    const { stdin, stdout } = child
    assert.ok(stdin && stdout)
    const lines = createInterface({ input: stdout })[Symbol.asyncIterator]()
    const ask = async (sql: string): Promise<string[]> => {
      stdin.write(sqliteScriptFrame(sql, 'END'))
      const rows: string[] = []
      for (;;) {
        const { value, done } = await lines.next()
        if (done === true) assert.fail(`the session ended in ${sql}`)
        if (value === 'END') return rows
        rows.push(value)
      }
    }
    /** The app opens the file, commits one more row and is gone, its `-wal` left as it was at that commit. */
    const commit = (row: string): void => {
      const made = join(dir, '..', 'made', 'app.db')
      const writer = new DatabaseSync(made)
      writer.prepare('INSERT INTO t VALUES (?)').run(row)
      chmodSync(dir, 0o755)
      chmodSync(`${file}-wal`, 0o644)
      copyFileSync(`${made}-wal`, `${file}-wal`)
      chmodSync(dir, 0o555)
      writer.close()
    }
    assert.deepEqual(await ask(ROWS), ['base', 'in-wal'])
    await ask('BEGIN')
    assert.deepEqual(await ask(ROWS), ['base', 'in-wal'])
    commit('later')
    assert.deepEqual(await ask(ROWS), ['base', 'in-wal'], 'one snapshot')
    await ask('COMMIT')
    assert.deepEqual(await ask(ROWS), ['base', 'in-wal', 'later'])
    const closed = once(child, 'close')
    stdin.end()
    await closed
    assert.equal(child.exitCode, 0)
    assert.deepEqual(readdirSync(copies), [])
  })
})

const MOUNTINFO = '/proc/self/mountinfo'
const ROOT = (options: string) => `30 1 0:50 / / ${options} - overlay overlay rw\n`
/** The kernel writes a blank of the path in octal. */
const MOUNT = (path: string) =>
  `31 30 0:51 / ${path.replaceAll(' ', '\\040')} ro,relatime - ext4 /dev/x rw\n`

describe('the in-container clients on a file of a read-only rootfs', { skip }, () => {
  for (const kind of ['python3_stdlib', 'node_sqlite'] as const) {
    const cmd = kind === 'python3_stdlib' ? 'python3' : process.execPath
    /** Reads `file` once and through a session, with `mounts` for the container's mount table. */
    const reads = (file: string, mounts: string) => {
      const table = join(file, '..', '..', 'mountinfo')
      writeFileSync(table, mounts)
      const conn = at(file)
      return [
        sqliteClientArgv(conn, { kind }, ROWS, 'read'),
        sqliteSessionArgv(conn, { kind }),
      ].map(argv => {
        const client = argv.indexOf(kind === 'python3_stdlib' ? 'python3' : 'node')
        const args = argv.slice(client + 1).map(arg => arg.replace(MOUNTINFO, table))
        assert.ok(args.join('').includes(table))
        return spawnSync(cmd, args, { encoding: 'utf8', input: sqliteScriptFrame(ROWS, 'END') })
      })
    }

    it(`${kind} reads a closed WAL database and a rollback one, and changes nothing`, t => {
      for (const state of ['closed', 'rollback'] as const) {
        const { dir, file } = readOnlyDb(t, state)
        const before = contentsOf(dir)
        // An elder root mount lies under the one in force, and a sibling's name only starts like the file's directory.
        const [single, session] = reads(
          file,
          ROOT('rw') + ROOT('ro,relatime') + MOUNT(dir.slice(0, -1)),
        )
        assert.equal(single!.stdout, EXPECTED[state], single!.stderr)
        assert.equal(session!.stdout, `${EXPECTED[state]}END\n`, session!.stderr)
        assert.deepEqual(contentsOf(dir), before)
      }
    })

    it(`${kind} never skips a pending -wal, nor trusts a writable root or a volume`, t => {
      const wal = readOnlyDb(t, 'wal_only').file
      const closed = readOnlyDb(t, 'closed').file
      for (const [file, mounts] of [
        [wal, ROOT('ro')],
        [closed, ROOT('rw,relatime')],
        [closed, ROOT('ro') + ROOT('rw')],
        [closed, ROOT('ro') + MOUNT(join(closed, '..'))],
        [closed, ROOT('ro') + MOUNT(closed)],
      ] as const)
        for (const run of reads(file, mounts)) {
          assert.notEqual(run.status, 0, `${mounts}${run.stdout}`)
          assert.equal(run.stdout, '')
          assert.match(run.stderr, /unable to open database file|readonly database/)
        }
    })
  }
})

const docker = async (args: readonly string[]): Promise<string> =>
  (await promisify(execFile)('docker', [...args])).stdout

/** The four databases in `/data`, `live.db` still open. */
const SEED = `
import shutil, sqlite3, time
def make(name, mode):
    c = sqlite3.connect('/data/' + name + '.db', isolation_level=None)
    c.executescript('PRAGMA journal_mode=' + mode + "; PRAGMA wal_autocheckpoint=0; CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('base')")
    return c
live = make('live', 'WAL')
live.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchall()
live.execute("INSERT INTO t VALUES ('in-wal')")
make('closed', 'WAL').close()
make('rollback', 'DELETE').close()
for suffix in ('', '-wal'):
    shutil.copy('/data/live.db' + suffix, '/data/wal_only.db' + suffix)
print('up', flush=True)
time.sleep(300)
`

describe('the SQLite helper container on a real engine', () => {
  const opted = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
  const unset = !opted && 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run'

  it(
    'reads rollback and WAL databases over a :ro mount, and writes over its own',
    { skip: unset },
    async t => {
      const app = `kovo-helper-ro-${randomBytes(4).toString('hex')}`
      const hardened = ['--network=none', '--cap-drop=ALL', '--security-opt=no-new-privileges']
      const mount = ['--mount', `type=volume,source=${app},target=/data`]
      t.after(async () => {
        await docker(['rm', '--force', app])
        await docker(['volume', 'rm', '--force', app])
      })
      const image = [SQLITE_HELPER_IMAGE, 'python3', '-I', '-c']
      const open = "import os; os.chmod('/data', 0o777)"
      await docker(['volume', 'create', ...strangerOwned, app])
      await docker(['run', '--rm', ...hardened, '--user', '0:0', ...mount, ...image, open])
      const run = ['run', '--detach', ...strangerOwned, '--name', app, ...hardened, ...mount]
      await docker([...run, '--user', '1000:1000', ...image, SEED])
      while (!(await docker(['logs', app])).includes('up'))
        assert.match(await docker(['inspect', '-f', '{{.State.Status}}', app]), /running/)

      const list =
        "import os; print(sorted((e.name, e.stat().st_mtime_ns) for e in os.scandir('/data')))"
      const files = () => docker(['exec', app, 'python3', '-I', '-c', list])
      const before = await files()
      for (const state of ['rollback', 'live', 'closed', 'wal_only'] as const) {
        const conn = at(`/data/${state}.db`, app)
        assert.equal(await docker(sqliteClientProbeArgv(conn, 'helper_container')), '1000:1000\n')
        assert.equal(await docker(sqliteClientArgv(conn, HELPER, ROWS, 'read')), EXPECTED[state])
        const session = spawnSync('docker', sqliteSessionArgv(conn, HELPER), {
          ...{ encoding: 'utf8', input: sqliteScriptFrame(ROWS, 'END') },
        })
        assert.equal(session.stdout, `${EXPECTED[state]}END\n`, session.stderr)
      }
      assert.equal(await files(), before, 'no read touched the volume')

      const live = at('/data/live.db', app)
      await docker(sqliteClientArgv(live, HELPER, "INSERT INTO t VALUES ('written')", 'write'))
      assert.equal(
        await docker(sqliteClientArgv(live, HELPER, ROWS, 'read')),
        'base\nin-wal\nwritten\n',
      )
    },
  )

  for (const [kind, image, command] of [
    ['python3_stdlib', SQLITE_HELPER_IMAGE, ['python3', '-I', '-c']],
    ['node_sqlite', 'node:24-bookworm-slim', ['node', '-e']],
  ] as const)
    it(
      `${kind} reads a WAL database in the rootfs of a read_only container`,
      { skip: unset },
      async t => {
        const name = `kovo-rootfs-ro-${randomBytes(4).toString('hex')}`
        const hardened = ['--network=none', '--cap-drop=ALL', '--security-opt=no-new-privileges']
        t.after(async () => {
          await docker(['rm', '--force', name, `${name}-seed`])
          await docker(['image', 'rm', '--force', name])
        })
        const sql =
          "PRAGMA journal_mode=WAL; CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('base')"
        const file = '/var/tmp/app.db'
        const seed =
          kind === 'python3_stdlib'
            ? `import sqlite3; c = sqlite3.connect('${file}'); c.executescript("${sql}"); c.close()`
            : `const d = new (require('node:sqlite').DatabaseSync)('${file}'); d.exec("${sql}"); d.close()`
        const user = ['--user', '1000:1000']
        await docker([
          ...['run', ...strangerOwned, '--name', `${name}-seed`, ...hardened, ...user],
          ...[image, ...command, seed],
        ])
        await docker(['commit', `${name}-seed`, name])
        await docker([
          ...[
            'run',
            '--detach',
            '--read-only',
            ...strangerOwned,
            '--name',
            name,
            ...hardened,
            ...user,
          ],
          ...[name, 'sleep', '300'],
        ])
        const conn = at(file, name)
        assert.equal(await docker(sqliteClientArgv(conn, { kind }, ROWS, 'read')), 'base\n')
        const session = spawnSync('docker', sqliteSessionArgv(conn, { kind }), {
          ...{ encoding: 'utf8', input: sqliteScriptFrame(ROWS, 'END') },
        })
        assert.equal(session.stdout, 'base\nEND\n', session.stderr)
        await assert.rejects(docker(sqliteClientArgv(conn, { kind }, 'DELETE FROM t', 'write')))
      },
    )
})
