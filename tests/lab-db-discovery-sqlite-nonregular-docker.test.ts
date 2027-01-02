/**
 * How the SQLite files of a live lab are found (`findSqlite`), in real containers and through the production engine runner: a
 * database in a volume, one in the container's own files and one in memory, on GNU and BusyBox images, by the container's own
 * `find` and `head`, and from outside when one of them or every program is out of its reach.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then a missing daemon or image fails it (never pulled).
 *
 * @landing-docker-images alpine:3.24.0 node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import {
  listSqliteFiles,
  runEngineArgv,
} from '../src/server/runtime/lab/container-engine-runner.ts'
import { isErr } from '../src/server/core/fx/result.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { inspectContainerMeta } from '../src/server/runtime/lab/lab-db-anchor.ts'
import { findSqlite } from '../src/server/runtime/lab/lab-db-discovery.ts'
import { folderOnDisk } from '../src/server/runtime/lab/lab-sqlite-archive.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { strangerOwned } from './helpers/owner-labels.ts'

const skip =
  process.env['KOVO_REQUIRE_DOCKER_TESTS'] === '1' ? false : 'KOVO_REQUIRE_DOCKER_TESTS unset'
const exec: DbPlantExecutor = {
  run: (argv, signal) => runEngineArgv(argv, signal, 'lab', process.env),
  listSqliteFiles: (query, signal) => listSqliteFiles(query, signal, process.env),
  readSession: HERMETIC_READS,
}
const docker = (...args: string[]): string => execFileSync('docker', args, { encoding: 'utf8' })

const write = (path: string, start = 'SQLite format 3\\000'): string =>
  `mkdir -p "$(dirname ${path})" && printf '${start} and more' > ${path}`

/** An idle unprivileged container in `/tmp/app`, with a volume at `/data` and memory at `/ram`; `path` is its `PATH`. */
function start(t: TestContext, image: string, path: string, env: readonly string[] = []): string {
  const name = `kovo-sqlite-find-${randomBytes(4).toString('hex')}`
  t.after(() => {
    docker('rm', '-f', '-v', name)
    docker('volume', 'rm', '-f', name)
  })
  docker('volume', 'create', ...strangerOwned, name)
  docker(
    ...['run', '-d', ...strangerOwned, '--name', name, '--network', 'none', '--pull', 'never'],
    ...['--user', '1000:1000', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'],
    ...['--volume', `${name}:/tmp/data`, '--tmpfs', '/ram:mode=1777', '--workdir', '/tmp/app'],
    ...[`PATH=${path}`, ...env].flatMap(setting => ['--env', setting]),
    ...['--entrypoint', '/bin/sleep', image, '300'],
  )
  return name
}
/** Runs `script` in it as root: the volume and the working directory are root's. */
const prepare = (name: string, ...script: readonly string[]): string =>
  docker(
    ...['exec', '--user', '0', '--env', 'PATH=/usr/bin:/bin', name, '/bin/sh', '-c'],
    script.join(' && '),
  )

async function found(t: TestContext, name: string) {
  const id = docker('inspect', '--format', '{{.ID}}', name).trim()
  const read = await inspectContainerMeta(exec, id, t.signal)
  assert.ok(read.kind === 'inspected')
  return findSqlite(read.meta, exec, t.signal)
}

for (const image of ['alpine:3.24.0', 'node:24-bookworm-slim']) {
  test(`${image}: databases in a volume, in its own files and in memory`, { skip }, async t => {
    const name = start(t, image, '/usr/bin:/bin')
    prepare(
      name,
      write('/tmp/data/deep/volume.db'),
      write('/tmp/app/own'),
      write('/ram/memory.db'),
      write('/dev/shm/shared.db'),
      write('/tmp/app/text.db', 'plain text, no database'),
      ': > /tmp/app/empty.db',
      write('/tmp/app/node_modules/pkg/fixture.db'),
      write('/tmp/elsewhere.db'),
      'mkfifo /tmp/app/pipe.db',
      'mkdir /tmp/app/folder.db',
      'ln -s /etc /tmp/app/folder-link.db',
      // A folder that no process of the app may read stops no search.
      'mkdir -m 700 /tmp/app/private',
      write('/tmp/app/private/x', 'none'),
      // Nor does a file that it may not read: the engine says what that is.
      write('/tmp/app/locked.db'),
      write('/tmp/app/locked-text.db', 'plain text, no database'),
      'chmod 600 /tmp/app/locked.db /tmp/app/locked-text.db',
    )
    const files = [
      '/dev/shm/shared.db',
      '/ram/memory.db',
      '/tmp/app/locked.db',
      '/tmp/app/own',
      '/tmp/data/deep/volume.db',
    ]
    const notes = [
      'unsearchable /tmp/app/private',
      'unreadable /tmp/app/locked-text.db is no SQLite file',
    ]
    assert.deepEqual(await found(t, name), { files, unread: [], awaited: [], notes })
  })

  test(`${image}: nothing of it is run to find what is on its disk`, { skip }, async t => {
    const settings = ['DATABASE_URL=sqlite+aiosqlite:////opt/state/link.db', 'DATA_DIR=/etc/x.db']
    const name = start(t, image, '/nonexistent', settings)
    prepare(
      name,
      write('/tmp/data/volume.db'),
      write('/opt/state/real.db'),
      'ln -s real.db /opt/state/link.db',
      'ln -s /dev/null /etc/x.db',
    )
    assert.deepEqual(await found(t, name), {
      files: ['/opt/state/link.db', '/tmp/data/volume.db'],
      unread: ['/ram: in memory, not looked at'],
      // The engine has no `/dev` of the container to look in.
      awaited: ['DATA_DIR names no SQLite file that is there'],
      notes: [
        'the image has no usable find: read from outside',
        '/dev/shm: in memory, not looked at',
      ],
    })
  })

  test(
    `${image}: a find without a head is not used; a link to a file it found is no second one`,
    { skip },
    async t => {
      const settings = ['DATABASE_URL=sqlite:////tmp/app/link.db', 'NEXT_DB=/tmp/data/later.db']
      const name = start(t, image, '/opt/programs', settings)
      prepare(
        name,
        'mkdir -p /opt/programs /tmp/app',
        'ln -s "$(command -v find)" /opt/programs/find',
        write('/tmp/data/volume.db'),
        'ln -s ../data/volume.db /tmp/app/link.db',
      )
      const awaited = ['NEXT_DB names no SQLite file that is there']
      const outside = await found(t, name)
      assert.deepEqual(outside.awaited, awaited)
      assert.equal(outside.notes[0], 'the image has no usable head: read from outside')
      assert.ok(outside.files.includes('/tmp/data/volume.db'))
      prepare(name, 'for p in head readlink; do ln -s "$(command -v $p)" /opt/programs/$p; done')
      const files = ['/tmp/data/volume.db']
      assert.deepEqual(await found(t, name), { files, unread: [], awaited, notes: [] })
    },
  )
}

test(
  'a folder of a container that is gone is an error, never an empty listing',
  { skip },
  async t => {
    const name = start(t, 'alpine:3.24.0', '/usr/bin:/bin')
    docker('rm', '-f', name)
    const listing = await exec.listSqliteFiles(folderOnDisk(name, '/tmp/app'), t.signal)
    assert.ok(isErr(listing) && listing.error.kind === 'exited')
    assert.equal(listing.error.code, 1)
    assert.match(listing.error.stderr, /No such container/)
  },
)
