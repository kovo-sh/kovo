/**
 * What a VM template capture reads from volumes, on a real engine (`lab-vm-snapshot-capture-edge-cases.test.ts` has the
 * rest): a SQLite app without any client of its own, through the helper image as the engine loaded it, and a `0600` file
 * of root.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then a missing daemon or image fails it (never pulled).
 *
 * @landing-docker-images alpine:3.24.0 node:24-bookworm-slim docker.io/library/python:3.14.8-slim-trixie@sha256:fbecd461fc72d21b2143c6eaba25143738079154a6d0ea3da3aec724f50eed4a
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { test } from 'node:test'
import { promisify } from 'node:util'
import { guestSqlOf } from '../src/server/runtime/lab/lab-fork-snapshot-pod.ts'
import { SQLITE_HELPER_IMAGE } from '../src/server/runtime/lab/db-plant-sqlite-client.ts'
import { LAB_PROXY_IMAGE_DEFAULT } from '../src/server/lab-proxy.ts'
import { createDbPlant } from '../src/server/runtime/lab/db-plant.ts'
import { volumeReaderArgv } from '../src/server/runtime/lab/lab-volume-tar-stream.ts'
import { stageImagesIntoGuest } from '../src/server/runtime/lab/vm/vm-image-stage.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { kovoOwned, strangerOwned } from './helpers/owner-labels.ts'

const skip =
  process.env['KOVO_REQUIRE_DOCKER_TESTS'] === '1' ? false : 'KOVO_REQUIRE_DOCKER_TESTS unset'
const exec = promisify(execFile)

test('reads a real SQLite volume through the helper a real engine loaded', { skip }, async t => {
  const app = `kovo-stage-sqlite-${randomBytes(4).toString('hex')}`
  const volume = `${app}-data`
  // Image archives may not live under the RAM-backed /tmp.
  const scratchDir = mkdtempSync('/var/tmp/kvc-')
  t.after(async () => {
    rmSync(scratchDir, { recursive: true, force: true })
    await exec('docker', ['rm', '--force', app])
    await exec('docker', ['volume', 'rm', '--force', volume])
  })
  const env = {
    ...process.env,
    DOCKER_HOST: process.env.DOCKER_HOST ?? 'unix:///var/run/docker.sock',
  }
  const hardened = ['--network=none', '--cap-drop=ALL', '--security-opt=no-new-privileges']
  const mount = ['--mount', `type=volume,source=${volume},target=/data`]
  const seed =
    "import os, sqlite3; c = sqlite3.connect('/data/app.db'); c.execute('CREATE TABLE notes (id INTEGER PRIMARY KEY)'); c.close(); os.chmod('/data', 0o777); os.chmod('/data/app.db', 0o666)"
  await exec('docker', ['volume', 'create', ...strangerOwned, volume])
  await exec('docker', [
    ...['run', '--rm', '--pull', 'never', ...strangerOwned, ...hardened, '--user', '0:0', ...mount],
    ...[SQLITE_HELPER_IMAGE, 'python3', '-c', seed],
  ])
  await exec('docker', [
    ...['run', '--detach', '--pull', 'never', ...strangerOwned, '--name', app, ...hardened],
    ...['--user', '1000:1000', ...mount, 'alpine:3.24.0', 'sleep', '300'],
  ])
  const { guestImages: map } = await stageImagesIntoGuest({
    ...{ images: [], cachedImages: [SQLITE_HELPER_IMAGE], guest: { env }, hostEnv: env },
    ...{ scratchDir, signal: t.signal },
  })
  const live = { engine: 'sqlite', container: app, file: '/data/app.db' } as const
  const sql = guestSqlOf({ kind: 'sql', connections: [live], gaps: [] }, map)
  const [conn] = sql.kind === 'sql' ? sql.connections : assert.fail(sql.kind)
  assert.ok(conn.engine === 'sqlite')
  assert.match(conn.helperImage ?? '', /^sha256:[0-9a-f]{64}$/)
  const plant = createDbPlant(conn, {
    run: async argv => (await exec('docker', [...argv], { env })).stdout,
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  })
  assert.deepEqual([...(await plant.introspect(t.signal)).tables.keys()], ['notes'])
})

test('reads a 0600 file of root, which the fork user then owns', { skip }, async t => {
  const name = `kovo-volread-${randomBytes(4).toString('hex')}`
  const [from, to] = [`${name}-from`, `${name}-to`]
  t.after(() => exec('docker', ['volume', 'rm', '--force', from, to]))
  for (const volume of [from, to])
    await exec('docker', ['volume', 'create', ...strangerOwned, volume])
  const image = LAB_PROXY_IMAGE_DEFAULT
  const hardened = ['--network=none', '--cap-drop=ALL', '--security-opt=no-new-privileges']
  const own = ['run', '--rm', '--pull', 'never', ...strangerOwned, ...hardened]
  const at = (volume: string) => ['--mount', `type=volume,source=${volume},target=/v`]
  const sh = (volume: string, user: string, script: string) =>
    exec('docker', [
      ...[...own, '--user', user, ...at(volume)],
      ...['--entrypoint', 'sh', image, '-c', script],
    ])
  await sh(from, '0:0', 'umask 077; mkdir /v/d; echo benign > /v/d/key')
  await sh(to, '0:0', 'chmod 777 /v')
  await assert.rejects(sh(from, '1000:1000', 'cat /v/d/key'), /Permission denied/)
  const argv = volumeReaderArgv(
    { volume: from, mountedAt: '/kovo-from', entry: '.' },
    { image, name, labels: kovoOwned, reader: { kind: 'root' } },
  )
  const { stdout } = await exec('docker', argv, { encoding: 'buffer' })
  const writer = exec('docker', [
    ...own,
    ...['--interactive', '--user', '1000:1000', ...at(to), '--entrypoint', 'sh', image],
    ...['-c', 'mkdir /v/in && tar -C /v/in --no-same-owner -xf - && stat -c "%u %a" /v/in/d/key'],
  ])
  writer.child.stdin?.end(stdout)
  assert.equal((await writer).stdout.trim(), '1000 600')
  assert.equal((await sh(to, '1000:1000', 'cat /v/in/d/key')).stdout, 'benign\n')
})
