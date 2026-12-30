/**
 * What the engine runner keeps of a `find` listing or an archive (`lab-sqlite-archive.ts`), with a real `docker` child process on
 * `PATH`. Of a listing only the SQLite files, however it is cut into chunks and however long it is. Of an archive: whether the
 * archive is whole decides, not how the command ends, and of a folder that a setting names no more is read than it takes to see
 * that it is no file.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { TARGET_LOG_READ_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-lab.ts'
import { runEngineArgvTail } from '../src/server/runtime/lab/container-engine-runner.ts'
import {
  firstBytes,
  folderOnDisk,
  namedFile,
} from '../src/server/runtime/lab/lab-sqlite-archive.ts'

/** Runs `argv` over a `docker` that writes what `body` says; `file(name)` is a tar entry of a SQLite database. */
const ask = async (t: TestContext, body: string, argv: readonly string[]): Promise<string> =>
  (await askTail(t, body, argv, Number.POSITIVE_INFINITY)).bytes.toString()

function askTail(t: TestContext, body: string, argv: readonly string[], maxBytes: number) {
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
  const env = { ...process.env, PATH: `${dir}:${process.env.PATH}`, DOCKER_HOST: 'unix:///x.sock' }
  return runEngineArgvTail(argv, t.signal, 'lab', env, maxBytes)
}

test('a whole archive counts, though the program that packed it complains', async t => {
  const body = `process.stdout.write(Buffer.concat([file('data/app.db'), end]))
    process.stderr.write('a file changed as it was read')
    process.exitCode = 1`
  assert.equal(await ask(t, body, folderOnDisk('app', '/data')), '["data/app.db"]')
})

test('an archive that is cut is an error, though the command ends well', async t => {
  const cut = `process.stdout.write(file('data/app.db'))`
  await assert.rejects(ask(t, cut, folderOnDisk('app', '/data')), /no end marker/)
  const inside = `process.stdout.write(file('data/app.db').subarray(0, 700))`
  await assert.rejects(ask(t, inside, folderOnDisk('app', '/data')), /ended inside an entry/)
  const refused = `process.stderr.write('No such container: app'); process.exitCode = 1`
  await assert.rejects(ask(t, refused, folderOnDisk('app', '/data')), /No such container: app/)
})

test('of a folder that a setting names, nothing is read after its first file', async t => {
  const endless = `const more = err => err ? process.exit(1) : process.stdout.write(file('data/app.db'), more)
    process.stdout.on('error', () => process.exit(1))
    more()`
  assert.equal(await ask(t, endless, namedFile('app', '/data')), '[]')
  const itself = `process.stdout.write(Buffer.concat([file('app.db'), end]))`
  assert.equal(await ask(t, itself, namedFile('app', '/data/app.db')), '["itself"]')
})

const listing = ['exec', 'app', 'find', '/srv', ...firstBytes('+')]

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
  assert.equal(await ask(t, body, listing), '["/srv/x/live","/srv/x/täil"]')
})

test('a listing of more files than the log reader keeps bytes is whole for it, and a find that fails is an error', async t => {
  const body = `const line = n => '==> /srv/file-' + n + ' <==\\n0123456789abcdef\\n'
    process.stdout.write('==> /srv/first.db <==\\nSQLite format 3\\0\\n')
    for (let n = 0; n < 9000; n++) process.stdout.write(line(n))`
  const kept = await askTail(t, body, listing, TARGET_LOG_READ_MAX_BYTES)
  assert.deepEqual([kept.bytes.toString(), kept.truncated], ['["/srv/first.db"]', false])
  const denied = `process.stderr.write('find: /srv/x: Permission denied'); process.exitCode = 1`
  await assert.rejects(ask(t, denied, listing), /Permission denied/)
})
