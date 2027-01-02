/**
 * A search for SQLite files that the engine gave no answer to says nothing of the files (`lab-db-discovery.ts`): the place it was
 * about stays unread, which refuses a fork. With a real `docker` child process on `PATH`, which runs this host's own programs over a
 * temp tree and fails as the real CLI does.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { createLabDbExecutor } from '../src/server/runtime/lab/db-plant-read-session.ts'
import { findSqlite } from '../src/server/runtime/lab/lab-db-discovery.ts'

/** What the Docker CLI (29.9) prints when nothing listens at its socket; it exits 1. */
const UNREACHABLE =
  'failed to connect to the docker API at unix:///x.sock; check if the path is correct and if the daemon is running: ' +
  'dial unix /x.sock: connect: no such file or directory'

/** What is found in a folder with one database, when the `docker` of `first` answers some commands itself (`words`: its argv). */
async function found(
  t: TestContext,
  first: (app: string) => string,
  env: (app: string) => Readonly<Record<string, string>> = () => ({}),
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-unanswered-'))
  const app = join(dir, 'app')
  const locked = join(app, 'locked')
  mkdirSync(locked, { recursive: true })
  writeFileSync(join(app, 'app.db'), `SQLite format 3\0${'x'.repeat(64)}`)
  t.after(() => {
    chmodSync(locked, 0o700)
    rmSync(dir, { recursive: true, force: true })
  })
  writeFileSync(
    join(dir, 'docker'),
    `#!/usr/bin/env node
const { spawnSync } = require('node:child_process')
const words = process.argv.slice(2)
${first(app)}
process.exitCode = spawnSync(words[2], words.slice(3), { stdio: 'inherit' }).status
`,
  )
  chmodSync(join(dir, 'docker'), 0o755)
  const docker = {
    ...process.env,
    PATH: `${dir}:${process.env.PATH}`,
    DOCKER_HOST: 'unix:///x.sock',
  }
  const meta = {
    ...{ id: 'app', env: new Map(Object.entries(env(app))), workdir: app, mounts: [] },
    ram: { tmpfs: [], shm: 'absent' } as const,
  }
  const { files, ...rest } = await findSqlite(meta, createLabDbExecutor(docker, t.signal), t.signal)
  return { app, locked, files: files.map(file => file.slice(app.length)), ...rest }
}

test('an engine that is not reachable does not say that the file of a setting is not there', async t => {
  const answer = await found(
    t,
    () => `if (words[0] === 'cp') {
      process.stderr.write(${JSON.stringify(UNREACHABLE)})
      process.exit(1)
    }`,
    () => ({ DATABASE_URL: 'sqlite:////opt/state/app.db' }),
  )
  assert.deepEqual(answer.files, ['/app.db'])
  assert.deepEqual(answer.awaited, [])
  assert.deepEqual(answer.unread, [`DATABASE_URL: Docker command failed (cp): ${UNREACHABLE}`])
})

for (const [what, look, attested] of [
  ['that the OS refuses is no gap', '', true],
  [
    'whose look was killed is not shown to be closed to the app',
    `process.kill(process.pid, 'SIGKILL')`,
    false,
  ],
] as const)
  test(
    `a folder ${what}`,
    { skip: process.getuid?.() === 0 && 'root may search every folder' },
    async t => {
      const answer = await found(t, app => {
        chmodSync(join(app, 'locked'), 0)
        return `if (words.includes(${JSON.stringify(`${join(app, 'locked')}/.`)})) { ${look} }`
      })
      if (attested) {
        assert.deepEqual(answer.unread, [])
        assert.deepEqual(answer.notes, [`unsearchable ${answer.locked}`])
        return
      }
      assert.deepEqual(answer.notes, [])
      assert.equal(answer.unread.length, 1)
      assert.match(answer.unread[0] ?? '', /Permission denied/)
    },
  )
