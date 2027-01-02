/**
 * The SQLite files that the engine runner reads from a `find` listing or an archive (`listSqliteFiles`), with a real `docker` child
 * process on `PATH`, and that an executor of its own finds the same ones. A search command that is just run gives what it prints.
 * Of a listing only the SQLite files are kept, however it is cut into chunks and however long it is. Of an archive: whether the
 * archive is whole decides, not how the command ends, and of a folder that a setting names no more is read than it takes to see
 * that it is no file.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { once } from 'node:events'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import { TARGET_LOG_READ_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-lab.ts'
import {
  listSqliteFiles,
  runEngineArgv,
} from '../src/server/runtime/lab/container-engine-runner.ts'
import { createLabDbExecutor } from '../src/server/runtime/lab/db-plant-read-session.ts'
import { err, isErr, ok } from '../src/server/core/fx/result.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import {
  engineArgvError,
  type EngineArgvFailure,
} from '../src/server/runtime/lab/engine-argv-exit-error.ts'
import { findSqlite } from '../src/server/runtime/lab/lab-db-discovery.ts'
import {
  folderOnDisk,
  headsFound,
  namedFile,
  sqliteFilesShownBy,
  type SqliteFileQuery,
  type SqliteListing,
} from '../src/server/runtime/lab/lab-sqlite-archive.ts'
import { labTargetLogEngine } from '../src/server/runtime/lab/target-log-reader.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

/** The environment of a `docker` that writes what `body` says; `file(name)` is a tar entry of a SQLite database. */
function engineOf(t: TestContext, body: string): NodeJS.ProcessEnv {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-archive-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeFileSync(
    join(dir, 'docker'),
    `#!/usr/bin/env node
const file = name => {
  const entry = Buffer.alloc(1024)
  entry.write(name)
  entry.write('00000000020', 124)
  entry.write('0', 156)
  entry.write('SQLite format 3', 512)
  return entry
}
const end = Buffer.alloc(1024)
${body}
`,
  )
  chmodSync(join(dir, 'docker'), 0o755)
  return { ...process.env, PATH: `${dir}:${process.env.PATH}`, DOCKER_HOST: 'unix:///x.sock' }
}
const ask = (t: TestContext, body: string, query: SqliteFileQuery): Promise<SqliteListing> =>
  listSqliteFiles(query, t.signal, engineOf(t, body))
/** The search must fail as `kind`, for the reason `why`. */
const failsAs = async (
  asked: Promise<SqliteListing>,
  kind: 'exited' | 'killed' | 'cut_output',
  why: RegExp,
): Promise<void> => {
  const listing = await asked
  assert.ok(isErr(listing))
  assert.equal(listing.error.kind, kind)
  assert.match(listing.error.message, why)
}

test('a whole archive counts, though the program that packed it complains', async t => {
  const body = `process.stdout.write(Buffer.concat([file('data/app.db'), end]))
    process.stderr.write('a file changed as it was read')
    process.exitCode = 1`
  assert.deepEqual(await ask(t, body, folderOnDisk('app', '/data')), ok(['data/app.db']))
})

test('an archive that is cut is an error, though the command ends well', async t => {
  const cut = `process.stdout.write(file('data/app.db'))`
  await failsAs(ask(t, cut, folderOnDisk('app', '/data')), 'cut_output', /no end marker/)
  const inside = `process.stdout.write(file('data/app.db').subarray(0, 700))`
  await failsAs(ask(t, inside, folderOnDisk('app', '/data')), 'cut_output', /ended inside an entry/)
  const refused = `process.stderr.write('No such container: app'); process.exitCode = 1`
  await failsAs(ask(t, refused, folderOnDisk('app', '/data')), 'exited', /No such container: app/)
  const killed = `process.stdout.write(file('data/app.db'), () => process.kill(process.pid, 'SIGKILL'))`
  await failsAs(ask(t, killed, folderOnDisk('app', '/data')), 'killed', /no end marker/)
})

test('of a folder that a setting names, nothing is read after its first file', async t => {
  const endless = `const more = err => err ? process.exit(1) : process.stdout.write(file('data/app.db'), more)
    process.stdout.on('error', () => process.exit(1))
    more()`
  assert.deepEqual(await ask(t, endless, namedFile('app', '/data')), ok([]))
  const itself = `process.stdout.write(Buffer.concat([file('app.db'), end]))`
  assert.deepEqual(await ask(t, itself, namedFile('app', '/data/app.db')), ok(['itself']))
})

const listing = headsFound('app', ['/srv'], '+')

test('batch boundaries: a glued next-batch header parses exactly; file bytes list nothing', async t => {
  const out = [
    // Batch 1: a foreign file whose bytes mimic a header line, then a SQLite file with no newline after it.
    '==> /srv/x/mimic <==\\n==> /srv/app/f <',
    '\\n==> /srv/x/li',
    've <==\\nSQLite for',
    'mat 3\\0==> /srv/x/blob <==\\n0123456789abcdef',
    '==> /srv/x/täil <==\\nSQLite format 3\\0',
  ]
  const body = `const [part, ...parts] = ${JSON.stringify(out).replaceAll('\\\\', '\\')}
    const next = part => part && process.stdout.write(part, () => setTimeout(next, 20, parts.shift()))
    next(part)`
  assert.deepEqual(await ask(t, body, listing), ok(['/srv/x/live', '/srv/x/täil']))
})

test('a listing of more files than the log reader keeps bytes is whole for it, and a find that fails is an error', async t => {
  const body = `const line = n => '==> /srv/file-' + n + ' <==\\n0123456789abcdef\\n'
    process.stdout.write('==> /srv/first.db <==\\nSQLite format 3\\0\\n')
    for (let n = 0; n < 9000; n++) process.stdout.write(line(n))`
  const logs = labTargetLogEngine(engineOf(t, body))
  assert.deepEqual(await logs.listSqliteFiles(listing, t.signal), ok(['/srv/first.db']))
  const printed = await logs.run(listing.argv, t.signal, TARGET_LOG_READ_MAX_BYTES)
  assert.equal(printed.truncated, true, 'the output itself is longer than that')
  const denied = `process.stderr.write('find: /srv/x: Permission denied'); process.exitCode = 1`
  await failsAs(ask(t, denied, listing), 'exited', /Permission denied/)
  const killed = `process.kill(process.pid, 'SIGKILL')`
  await failsAs(ask(t, killed, listing), 'killed', /signal SIGKILL/)
})

test('a command that looks like a search is a command: run gives what it printed', async t => {
  const shown = '==> /srv/app.db <==\nSQLite format 3\0'
  const env = engineOf(t, `process.stdout.write(${JSON.stringify(shown)})`)
  assert.equal(await runEngineArgv(listing.argv, t.signal, 'lab', env), shown)
  assert.equal(await runEngineArgv(folderOnDisk('app', '/srv').argv, t.signal, 'lab', env), shown)
  const failing = engineOf(
    t,
    `process.stdout.write(${JSON.stringify(shown)}); process.exitCode = 1`,
  )
  const copy = runEngineArgv(folderOnDisk('app', '/srv').argv, t.signal, 'lab', failing)
  await assert.rejects(copy, /cp\): exit 1/)
})

/** An executor that shares nothing with the engine runner but the reader of what a search shows. */
function ownExecutor(t: TestContext, env: NodeJS.ProcessEnv): DbPlantExecutor {
  const failure = (code: unknown, stderr: string): EngineArgvFailure =>
    typeof code === 'number'
      ? { kind: 'exited', code, stderr, message: stderr }
      : { kind: 'killed', message: stderr }
  return {
    run: async (argv, signal) => {
      try {
        return (await promisify(execFile)('docker', [...argv], { env, signal })).stdout
      } catch (error) {
        const { code, stderr = '' } = error as { readonly code?: unknown; readonly stderr?: string }
        throw engineArgvError(failure(code, stderr))
      }
    },
    listSqliteFiles: async (query, signal) => {
      const { child } = spawnDisposable(t, 'docker', [...query.argv], { env, signal })
      assert.ok(child.stdout && child.stderr)
      const stderr: Buffer[] = []
      child.stderr.on('data', (chunk: Buffer) => stderr.push(chunk))
      const closed = once(child, 'close')
      const files = await sqliteFilesShownBy(query, child.stdout).catch((why: Error) => why)
      const [code] = await closed
      if (files instanceof Error || (code !== 0 && query.shows === 'heads'))
        return err(failure(code, Buffer.concat(stderr).toString() || String(files)))
      return ok(files)
    },
    readSession: HERMETIC_READS,
  }
}

test('an executor of its own finds the files that the engine runner finds, inside a container and from outside', async t => {
  const app = mkdtempSync(join(tmpdir(), 'kovo-own-exec-'))
  t.after(() => rmSync(app, { recursive: true, force: true }))
  const write = (path: string, start: string): string => {
    const file = join(app, path)
    mkdirSync(join(file, '..'), { recursive: true })
    writeFileSync(file, `${start}\0${'x'.repeat(64)}`)
    return file
  }
  const wanted = [write('data/app.db', 'SQLite format 3'), write('no-extension', 'SQLite format 3')]
  const named = write('node_modules/pkg/named.db', 'SQLite format 3')
  write('data/notes.db', 'plain text')
  // The engine runs the real programs over this folder; an image without `find` runs none.
  const engine = (programs: 'ships find' | 'ships none') => `
import { spawnSync } from 'node:child_process'
import { basename, dirname } from 'node:path'
const [verb, , ...words] = process.argv.slice(2)
if (verb === 'exec' && ${programs === 'ships none'}) {
  process.stderr.write('exec: not found in $PATH')
  process.exit(127)
}
const path = process.argv.at(-2).slice('app:'.length)
const [program, args] = verb === 'exec'
  ? [words[0], words.slice(1)]
  : ['tar', ['-C', dirname(path), '-cf', '-', basename(path)]]
process.exitCode = spawnSync(program, args, { stdio: 'inherit' }).status`
  const meta = {
    ...{ id: 'app', env: new Map([['DATABASE_URL', `sqlite:///${named}`]]), workdir: app },
    ...{ mounts: [], ram: { tmpfs: [], shm: 'absent' } as const },
  }
  for (const programs of ['ships find', 'ships none'] as const) {
    const env = engineOf(t, engine(programs))
    const shared = await findSqlite(meta, createLabDbExecutor(env, t.signal), t.signal)
    assert.deepEqual(shared.files, [...wanted, named].sort(), programs)
    assert.deepEqual(shared.unread, [], programs)
    assert.deepEqual(await findSqlite(meta, ownExecutor(t, env), t.signal), shared, programs)
  }
})
