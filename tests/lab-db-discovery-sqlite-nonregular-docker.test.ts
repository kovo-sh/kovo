/**
 * The in-container commands of `sqliteCandidateFiles` (`test ! -f`, `test -e`, `od`) on real GNU and BusyBox images,
 * through the production engine runner: directories, a FIFO and a device are dropped, SQLite files and a symlink to one
 * are kept, and a container where neither binary can be found keeps every candidate.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then a missing daemon or image fails it (never pulled).
 *
 * @landing-docker-images alpine:3.24.0 node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { test, type TestContext } from 'node:test'
import { runEngineArgv } from '../src/server/runtime/lab/container-engine-runner.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { sqliteCandidateFiles } from '../src/server/runtime/lab/lab-db-discovery.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { strangerOwned } from './helpers/owner-labels.ts'

const skip =
  process.env['KOVO_REQUIRE_DOCKER_TESTS'] === '1' ? false : 'KOVO_REQUIRE_DOCKER_TESTS unset'
const exec: DbPlantExecutor = {
  run: (argv, signal) => runEngineArgv(argv, signal, 'lab', process.env),
  readSession: HERMETIC_READS,
}
const docker = (...args: string[]): string => execFileSync('docker', args, { encoding: 'utf8' })

const KEPT = ['/tmp/app.sqlite', '/tmp/empty.sqlite', '/tmp/link.sqlite', '/tmp/absent.sqlite']
const DROPPED = ['/etc', '/tmp/dirlink', '/tmp/app.pipe', '/dev/null', '/tmp/text.db']
const LAYOUT = [
  "printf 'SQLite format 3\\000' > /tmp/app.sqlite",
  ': > /tmp/empty.sqlite',
  'ln -s app.sqlite /tmp/link.sqlite',
  'ln -s /etc /tmp/dirlink',
  'mkfifo /tmp/app.pipe',
  "printf 'plain text, no database' > /tmp/text.db",
].join(' && ')

/** An idle unprivileged container of `image` holding the paths above; `path` is the `PATH` its execs search. */
function start(t: TestContext, image: string, path: string): string {
  const name = `kovo-nonregular-${randomBytes(4).toString('hex')}`
  t.after(() => docker('rm', '-f', name))
  const hardened = ['--network', 'none', '--user', '1000:1000', '--cap-drop', 'ALL']
  const own = ['--pull', 'never', '--security-opt', 'no-new-privileges', '--env', `PATH=${path}`]
  docker(
    'run',
    '-d',
    ...strangerOwned,
    '--name',
    name,
    ...hardened,
    ...own,
    '--entrypoint',
    '/bin/sleep',
    image,
    '300',
  )
  docker('exec', '--env', 'PATH=/usr/bin:/bin', name, '/bin/sh', '-c', LAYOUT)
  return name
}

for (const image of ['alpine:3.24.0', 'node:24-bookworm-slim']) {
  test(`${image}: only regular SQLite candidates are kept`, { skip }, async t => {
    const name = start(t, image, '/usr/bin:/bin')
    const signal = AbortSignal.timeout(30_000)
    assert.deepEqual(await sqliteCandidateFiles(name, [...KEPT, ...DROPPED], exec, signal), KEPT)
  })

  test(`${image}: a container without the binaries keeps every candidate`, { skip }, async t => {
    const name = start(t, image, '/nonexistent')
    const signal = AbortSignal.timeout(30_000)
    const files = [...KEPT, ...DROPPED]
    assert.deepEqual(await sqliteCandidateFiles(name, files, exec, signal), files)
  })
}
