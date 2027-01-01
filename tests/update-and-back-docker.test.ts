/**
 * One real update of Kovo's server and the way back, with the real `kovo up`, `kovo upgrade` and `kovo upgrade --back`, the
 * Compose file of the CLI and a real engine: the two versions of the CLI are copies of this one, and the two server images hold
 * this source. A stand-in for the server's web part opens the real store; the older one leaves the database in the form before.
 *
 * It runs `look` and `back` of `src/server/storage/store-before-migration.ts` as the CLI does, in a container of the server
 * image beside the running server, on the volume with the data. Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`.
 *
 * @landing-docker-images node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  chmodSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { STORE_SCHEMA_VERSION } from '../src/server/storage/store-session.ts'
import { strangerOwned, strangerOwner } from './helpers/owner-labels.ts'

const ROOT = resolve(import.meta.dirname, '..')
const OLD_FORM = STORE_SCHEMA_VERSION - 1
const docker = (...args: string[]) => execFileSync('docker', args, { encoding: 'utf8' })

/**
 * The older server writes "before" into a new database and stamps the form before, and never changes one that is there. The newer
 * one opens the database as every start does. While `/data/slow` is there, its change of the database does not end.
 */
const SERVER = `
import { createServer } from 'node:http'
import { existsSync } from 'node:fs'
import { changeStoreForm } from '/app/src/server/storage/store-before-migration.ts'
import { acquireProcessLock, releaseProcessLock } from '/app/src/server/storage/store-facade-open.ts'
import { openSqliteDatabase } from '/app/src/server/storage/store-session.ts'
import { Store } from '/app/src/server/store.ts'
const isOlder = process.env.OLDER === '1'
if (!isOlder && existsSync('/data/slow')) {
  const lock = acquireProcessLock('/data')
  const client = openSqliteDatabase('/data/kovo.sqlite')
  const up = () => {
    while (existsSync('/data/slow')) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100)
  }
  changeStoreForm(client, '/data/kovo.sqlite', [{ version: ${STORE_SCHEMA_VERSION}, name: 'slow', up }])
  client.close()
  releaseProcessLock(lock)
}
const store = isOlder && existsSync('/data/kovo.sqlite') ? null : new Store('/data', { autoRecover: false })
if (isOlder)
  store?.client.exec("UPDATE workspaces SET name = 'before'; PRAGMA user_version = ${OLD_FORM}")
process.once('SIGTERM', () => { store?.close(); process.exit(0) })
createServer((_req, res) => res.end('ok')).listen(8000, '0.0.0.0')
`

async function freePort(): Promise<number> {
  const server = createServer()
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  const address = server.address()
  assert.ok(address !== null && typeof address === 'object')
  server.closeAllConnections()
  await new Promise(done => server.close(done))
  return address.port
}

test(
  'a real update changes the database on its volume, and kovo upgrade --back puts the one from before back',
  { skip: process.env.KOVO_REQUIRE_DOCKER_TESTS !== '1' && 'needs KOVO_REQUIRE_DOCKER_TESTS=1' },
  async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-update-back-'))
    const home = join(dir, 'home')
    const project = `kovo-back-${process.pid}`
    const images = { older: `${project}:older`, newer: `${project}:newer` }
    mkdirSync(home)
    t.after(() => {
      docker('compose', '--project-name', project, 'down', '--volumes', '--remove-orphans')
      for (const image of Object.values(images)) docker('image', 'rm', '-f', image)
      rmSync(dir, { recursive: true, force: true })
    })

    const context = join(dir, 'image')
    mkdirSync(context)
    writeFileSync(join(context, 'server.mjs'), SERVER)
    cpSync(join(ROOT, 'src'), join(context, 'app', 'src'), { recursive: true })
    cpSync(join(ROOT, 'packages', 'cli', 'src'), join(context, 'app', 'packages', 'cli', 'src'), {
      recursive: true,
    })
    cpSync(join(ROOT, 'package.json'), join(context, 'app', 'package.json'))
    // The probe of the CLI for Chromium's sandbox is no part of this: it gets a stand-in, and no browser starts.
    const noBrowser = join(dir, 'no-browser')
    mkdirSync(noBrowser)
    writeFileSync(
      join(noBrowser, 'index.js'),
      'exports.chromium = { launch: async () => ({ close: async () => {} }) }\n',
    )
    chmodSync(noBrowser, 0o755)
    chmodSync(join(noBrowser, 'index.js'), 0o644)
    for (const [name, version] of [
      ['older', 'v0.0.6'],
      ['newer', 'v0.0.7'],
    ] as const) {
      writeFileSync(
        join(context, 'Dockerfile'),
        [
          'FROM node:24-bookworm-slim',
          `LABEL org.opencontainers.image.version=${version}`,
          'COPY . /',
          'RUN chmod -R a+rX /app /server.mjs && mkdir /data /scratch && chown 10001:10001 /data /scratch',
          `ENV OLDER=${name === 'older' ? 1 : 0}`,
          'WORKDIR /app',
          'USER 10001:10001',
          'CMD ["node", "/server.mjs"]',
        ].join('\n'),
      )
      docker('build', '-q', '-t', images[name], context)
    }
    const modules = realpathSync(join(ROOT, 'node_modules'))
    writeFileSync(
      join(home, 'compose.override.yml'),
      JSON.stringify({
        services: {
          kovo: {
            labels: strangerOwner,
            volumes: [
              `${modules}:/app/node_modules:ro`,
              `${noBrowser}:/app/node_modules/playwright-core:ro`,
            ],
          },
        },
      }),
    )

    const port = String(await freePort())
    /** `kovo …` of the version, with one envelope as its answer. */
    const kovo = async (version: 'older' | 'newer', ...args: string[]) => {
      const cli = join(dir, version, '.kovo', 'cli')
      cpSync(join(ROOT, 'packages', 'cli'), cli, { recursive: true })
      const manifest = join(cli, 'package.json')
      const release = version === 'older' ? '0.0.6' : '0.0.7'
      writeFileSync(
        manifest,
        JSON.stringify({ ...JSON.parse(readFileSync(manifest, 'utf8')), version: release }),
      )
      const { runCli } = await import(pathToFileURL(join(cli, 'src', 'cli.mjs')).href)
      let stdout = ''
      await runCli([...args, '--dir', home, '--json'], {
        homedir: dir,
        env: {
          PATH: process.env.PATH,
          HOME: process.env.HOME,
          KOVO_IMAGE: images[version],
          KOVO_WORKER_IMAGE: images[version],
          KOVO_COMPOSE_PROJECT: project,
          KOVO_PORT: port,
          KOVO_DISABLE_UPDATE_CHECK: '1',
        },
        stdout: (text: string) => (stdout += text),
        stderr: () => {},
      })
      return JSON.parse(stdout)
    }
    const volume = `${project}_kovo_data:/data`
    const onVolume = (...command: string[]) =>
      docker('run', '--rm', '-v', volume, images.newer, ...command)
    /** The form and the workspace of each database on the volume, and its rights. */
    const databases = (): Record<string, unknown> => {
      const script = `
        const { readdirSync, statSync } = require('node:fs')
        const { DatabaseSync } = require('node:sqlite')
        const names = readdirSync('/data').filter(name => /^kovo\\.sqlite(?!.*-(wal|shm)$)/.test(name))
        console.log(JSON.stringify(Object.fromEntries(names.map(name => {
          const db = new DatabaseSync('/data/' + name)
          const { user_version } = db.prepare('PRAGMA user_version').get()
          const row = db.prepare('SELECT name FROM workspaces').get()
          return [name, [user_version, row.name, (statSync('/data/' + name).mode & 0o777).toString(8)]]
        }))))`
      return JSON.parse(onVolume('node', '-e', script))
    }

    const first = await kovo('older', 'up')
    assert.equal(first.status, 'ok', JSON.stringify(first))
    const old = [OLD_FORM, 'before', '600']
    assert.deepEqual(databases(), { 'kovo.sqlite': old })

    const server = `${project}-kovo-1`
    const state = () => docker('inspect', '--format', '{{.State.Status}}', server).trim()

    // Another process holds the data folder, so the new server ends again and again. Then the folder comes free.
    const holder = `${project}-holder`
    const hold = `const { DatabaseSync } = require('node:sqlite')
      new DatabaseSync('/data/process-lock.sqlite').exec('BEGIN EXCLUSIVE')
      console.log('held')
      setInterval(() => {}, 1000)`
    docker('stop', server)
    const mount = [...strangerOwned, '-v', volume]
    const holdData = async () => {
      docker('run', '-d', '--name', holder, ...mount, images.newer, 'node', '-e', hold)
      while (!docker('logs', holder).includes('held'))
        await new Promise(done => setTimeout(done, 50))
    }
    t.after(() => docker('rm', '-f', holder))
    await holdData()
    const held = await kovo('newer', 'upgrade', '--timeout', '4')
    assert.match(held.data.message, /Kovo stopped the new server.*did not change Kovo's database/)
    docker('rm', '-f', holder)
    assert.equal(state(), 'exited', 'nobody is left that could change the database now')
    assert.deepEqual(databases(), { 'kovo.sqlite': old })

    // A change that takes longer than the wait, and one that is killed in the middle.
    onVolume('touch', '/data/slow')
    const startedAt = () => docker('inspect', '--format', '{{.State.StartedAt}}', server)
    const slow = await kovo('newer', 'upgrade', '--timeout', '4')
    assert.match(slow.data.message, /still at work on Kovo's database, and it is at step 1 of 1/)
    assert.doesNotMatch(JSON.stringify(slow), /--back|version before/)
    assert.deepEqual([slow.status, slow.exitCode, slow.data.next?.kind], ['ok', 0, 'running'])
    const begun = startedAt()
    const waits = await kovo('newer', 'up', '--timeout', '1')
    assert.match(waits.data.message, /still at work on Kovo's database/)
    assert.deepEqual([state(), startedAt()], ['running', begun], 'the same start goes on')
    docker('kill', server)
    assert.deepEqual(databases()['kovo.sqlite'], old, 'a change that was cut off is none')
    const anew = await kovo('newer', 'upgrade', '--timeout', '4')
    assert.match(anew.data.message, /still at work on Kovo's database/)
    onVolume('rm', '/data/slow')

    const update = await kovo('newer', 'upgrade', '--force')
    assert.deepEqual([update.status, update.data.kind], ['ok', 'upgraded'], JSON.stringify(update))
    const changed = [STORE_SCHEMA_VERSION, 'before', '600']
    const copy = `kovo.sqlite.form-${OLD_FORM}`
    assert.deepEqual(databases(), { 'kovo.sqlite': changed, [copy]: old })
    // The record of this version, from before its first start.
    const { servers } = JSON.parse(readFileSync(join(home, 'kovo-cli.json'), 'utf8'))
    const pin = { kind: 'release', tag: 'v0.0.7' }
    assert.deepEqual(servers.at(-1), {
      pin,
      reads: STORE_SCHEMA_VERSION,
      form: OLD_FORM,
      known: 'started',
    })

    // This version signed an account in, and its session has a field that the older one refuses.
    const session = '/data/credentials/persona-0.v3.session'
    const signIn = () => {
      const newer = JSON.stringify({ v: 3, session: { signedInAs: { subject: 'ada' } } })
      const write = `mkdir -p -m 700 /data/credentials && umask 077 && echo '${newer}' > ${session}`
      onVolume('sh', '-c', write)
    }
    const saved = () => onVolume('sh', '-c', `stat -c %a:%u ${session} && cat ${session}`)
    const readable = '600:10001\n{"v":3,"session":{}}'
    signIn()

    const question = await kovo('newer', 'upgrade', '--back', '--force')
    assert.equal(question.status, 'needs_human', JSON.stringify(question))
    const back = await kovo('newer', 'upgrade', '--back', '--force', '--yes')
    assert.equal(back.status, 'ok', JSON.stringify(back))
    assert.match(back.remediation[0].command, /KOVO_INSTALL_REF=v0\.0\.6/)
    assert.deepEqual(databases(), { 'kovo.sqlite': old, [back.data.kept]: changed })
    assert.equal(saved(), readable)

    const again = await kovo('older', 'up')
    assert.equal(again.status, 'ok', JSON.stringify(again))
    assert.deepEqual(databases(), { 'kovo.sqlite': old, [back.data.kept]: changed })

    // The command that the way back named for later, as the user's shell runs it.
    const [, remove] =
      /removes it for good, while Kovo runs: `([^`]+)`/.exec(back.data.message) ?? []
    assert.ok(remove, back.data.message)
    execFileSync('sh', ['-c', remove])
    assert.deepEqual(databases(), { 'kovo.sqlite': old })

    // An update that never gets to the database: only the session is in the way of the older version.
    docker('stop', server)
    await holdData()
    await kovo('newer', 'upgrade', '--timeout', '4')
    docker('rm', '-f', holder)
    signIn()
    const files = await kovo('newer', 'upgrade', '--back', '--force')
    assert.deepEqual([files.status, files.data.kept], ['ok', null], JSON.stringify(files))
    assert.equal(saved(), readable)
    assert.deepEqual(databases(), { 'kovo.sqlite': old })
  },
)
