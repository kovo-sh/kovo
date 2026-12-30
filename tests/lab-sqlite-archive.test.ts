/**
 * What the engine runner keeps of an archive (`lab-sqlite-archive.ts`), with a real `docker` child process on `PATH`: whether the
 * archive is whole decides, not how the command ends, and of a folder that a setting names no more is read than it takes to see
 * that it is no file.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { runEngineArgv } from '../src/server/runtime/lab/container-engine-runner.ts'
import {
  folderOnDisk,
  foldersInMemory,
  namedFile,
} from '../src/server/runtime/lab/lab-sqlite-archive.ts'

/** Runs `argv` over a `docker` that writes what `body` says; `file(name)` is a tar entry of a SQLite database. */
function ask(t: TestContext, body: string, argv: readonly string[]): Promise<string> {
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
  return runEngineArgv(argv, t.signal, 'lab', env)
}

test('a whole archive counts, though the program that packed it complains', async t => {
  const body = `process.stdout.write(Buffer.concat([file('ram/app.db'), end]))
    process.stderr.write('tar: ram/other: Permission denied')
    process.exitCode = 2`
  assert.equal(await ask(t, body, foldersInMemory('app', ['/ram'])), '["ram/app.db"]')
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
  const endless = `const more = () => process.stdout.write(file('data/app.db'), more)
    process.stdout.on('error', () => process.exit(1))
    more()`
  assert.equal(await ask(t, endless, namedFile('app', '/data')), '[]')
  const itself = `process.stdout.write(Buffer.concat([file('app.db'), end]))`
  assert.equal(await ask(t, itself, namedFile('app', '/data/app.db')), '["itself"]')
})
