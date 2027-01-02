/**
 * The lab copy gate and the mounts of a lab, on a real engine: a database that starts from a file of the app's folder, through
 * the volume `kovo lab boot` makes of that folder; the same folder when the lab may write to it; and volumes of a lab at the
 * places where the gate's own container has its programs, or below each other. The set-up: `helpers/lab-copy-gate-rig.ts`.
 *
 * Gate: only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image fails.
 *
 * @landing-docker-images node:24-bookworm-slim postgres:16-alpine
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { chmodSync, mkdirSync, readFileSync, truncateSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { promisify } from 'node:util'
import { Rig, docker, expectKind, live, skip, wholeRound } from './helpers/lab-copy-gate-rig.ts'

const { mountAppPaths } = await import('../packages/cli/src/lab-app-mounts.mjs' as string)

const POSTGRES = 'postgres:16-alpine'
const INIT = 'CREATE TABLE seeded AS SELECT generate_series(1, 1000) AS n;\n'

interface Entry {
  readonly source: string
  readonly target: string
  readonly read_only?: boolean
  readonly volume: { readonly subpath?: string }
}

describe('the lab copy gate and what a lab mounts', { skip }, () => {
  let rig: Rig
  before(async () => {
    rig = await Rig.open([POSTGRES])
  })
  after(() => rig?.close())

  /** An app's folder with a file for its database, and one no mount has. */
  function appFolder(name: string): string {
    const folder = join(rig.root, `app-of-${name}`)
    for (const dir of ['db', '.kovo']) mkdirSync(join(folder, dir), { recursive: true })
    writeFileSync(join(folder, '.kovo', 'lab.compose.yml'), 'services: {}\n')
    writeFileSync(join(folder, 'db', 'init.sql'), INIT)
    writeFileSync(join(folder, 'beside'), '')
    truncateSync(join(folder, 'beside'), 2 ** 30)
    for (const path of ['', 'db', 'db/init.sql']) chmodSync(join(folder, path), 0o755)
    return folder
  }

  /** The `docker run` arguments for one path of the app, mounted as `kovo lab boot` does where the engine has a copy of it. */
  async function throughVolume(
    name: string,
    folder: string,
    path: string,
    target: string,
    readOnly: boolean,
  ): Promise<string[]> {
    const project = `${rig.tag}-${name}`
    const run = (args: string[]) =>
      promisify(execFile)('docker', args).then(
        out => ({ code: 0, ...out }),
        err => ({ code: 1, stdout: '', stderr: String(err) }),
      )
    const volumes = [
      { type: 'bind', source: join(folder, path), target, read_only: readOnly, bind: {} },
    ]
    const model = { name: project, services: { one: { volumes } } }
    let held = model as unknown as { services: { one: { volumes: Entry[] } } }
    const mounted = await mountAppPaths(
      { docker: run },
      { hold: (next: typeof held) => (held = next) },
      {
        ...{ home: rig.root, project, model, override: '{"services":{}}' },
        composeFile: '.kovo/lab.compose.yml',
        place: { root: folder, hostRoot: folder, platform: 'linux', copied: true },
        onDownload: () => {},
      },
    )
    assert.equal(mounted.kind, 'mounted', JSON.stringify(mounted))
    const [entry] = held.services.one.volumes
    assert.ok(entry !== undefined && entry.source === 'kovo-app-folder', JSON.stringify(entry))
    const { subpath = '' } = entry.volume
    return [
      '--mount',
      [
        ...['type=volume', `source=${project}_${entry.source}`, `target=${entry.target}`],
        ...(subpath === '' ? [] : [`volume-subpath=${subpath}`]),
        ...['volume-nocopy', ...(entry.read_only === true ? ['readonly'] : [])],
      ].join(','),
    ]
  }

  const postgres = (mount: readonly string[]) => ({
    db: {
      image: POSTGRES,
      args: [
        ...['--env', 'POSTGRES_USER=app', '--env', 'POSTGRES_PASSWORD=lab'],
        ...['--env', 'POSTGRES_DB=app', '--env', 'POSTGRES_HOST_AUTH_METHOD=trust', ...mount],
      ],
    },
    app: ['--user', '1000:1000', '--env', 'DB=postgres'],
  })
  const recordNow = (): string => readFileSync(rig.recordFile, 'utf8')

  test('a database that starts from a file of the app folder gets a copy with all its data', async t => {
    const folder = appFolder('seeded')
    const at = '/docker-entrypoint-initdb.d/init.sql'
    const mount = await throughVolume('seeded', folder, 'db/init.sql', at, true)
    const lab = await rig.startLab('seeded', postgres(mount))
    const first = expectKind(await rig.ask({ kind: 'freeze', lab: lab.name }), 'frozen')
    assert.ok(first.copiedBytes < 2 ** 30, 'only the mounted file is copied, not its folder')
    const what = { kind: 'frozen', frozen: first.frozen }
    expectKind(await rig.ask({ kind: 'remove', what }), 'removed')
    await wholeRound(t, rig, {
      ...{ lab, uid: 1000, database: 'app', port: 5432 },
      also: async (own, rows) => {
        const seeded = rows
          .find(db => db.name === 'app')
          ?.tables.find(table => table.name === 'seeded')
        assert.equal(seeded?.rows.length, 1000)
        const inCopy = (...cmd: string[]) => docker('exec', `${own}-database`, ...cmd)
        assert.equal(await inCopy('cat', at), INIT.trim())
        await assert.rejects(inCopy('sh', '-c', `echo x >> ${at}`), /Read-only/)
      },
    })
    assert.equal(readFileSync(join(folder, 'db', 'init.sql'), 'utf8'), INIT)
  })

  test('the app folder is refused when the lab may write to it, and the lab runs on', async () => {
    const folder = appFolder('writable')
    chmodSync(join(folder, 'db'), 0o777)
    const mount = await throughVolume('writable', folder, 'db', '/work', false)
    const lab = await rig.startLab('writable', postgres(mount))
    const { reason } = expectKind(
      await rig.ask({ kind: 'freeze', lab: lab.name }),
      'data_on_host_path',
    )
    assert.match(reason, /^The database may write to the app's own folder on the computer/)
    assert.deepEqual(rig.journal(lab.name, lab.containers), { paused: [], made: [] })
    assert.deepEqual(await live(lab), { uid: 1000, balance: '100' })
    await rig.drop(lab.name, lab.containers, lab.network)
  })

  test('a volume of the lab where the gate has its own programs changes nothing', async () => {
    const app = await rig.idle('programs', [
      ...['--volume', `${rig.tag}-programs:/usr/local/bin`],
      ...['--volume', `${rig.tag}-programs-data:/data`],
    ])
    const js = `new (require('node:sqlite').DatabaseSync)('/data/a.db').exec('CREATE TABLE a (b)')`
    await docker('exec', app, 'node', '-e', js)
    // Another program in place of Node: it says that everything is seven bytes long.
    const other = `cd /usr/local/bin && mv node own-node && printf '%s\\n' '#!/bin/sh' \\
      'case "$*" in *setInterval*) exec sleep infinity;; *) echo 7;; esac' > node && chmod 755 node`
    await docker('exec', app, 'sh', '-c', other)
    assert.equal(await docker('exec', app, 'node'), '7')
    const lab = rig.record('programs', app)
    const small = rig.gateHere(
      'programs-small',
      recordNow(),
      () => Infinity,
      () => 2 ** 20,
    )
    expectKind(await small({ kind: 'freeze', lab }), 'too_little_disk')
    const { copiedBytes } = expectKind(await rig.ask({ kind: 'freeze', lab }), 'frozen')
    assert.ok(copiedBytes > 2 ** 20)
    await rig.drop(lab, [app])
  })

  test('a volume below another one counts in both, as both copies hold it', async () => {
    const MiB = 2 ** 20
    const app = await rig.idle('nested', [
      ...['--volume', `${rig.tag}-nested:/data`, '--volume', `${rig.tag}-nested-in:/data/in`],
    ])
    const js = `const fs = require('node:fs')
      new (require('node:sqlite').DatabaseSync)('/data/a.db').exec('CREATE TABLE a (b)')
      fs.writeFileSync('/data/own', Buffer.alloc(3 * ${MiB}))
      fs.writeFileSync('/data/in/own', Buffer.alloc(5 * ${MiB}))
      fs.linkSync('/data/in/own', '/data/in/again')`
    await docker('exec', app, 'node', '-e', js)
    const lab = rig.record('nested', app)
    // 3 and 5 in the outer copy, 5 in the inner one; a second name of a file takes no room.
    const withRoom = (name: string, bytes: number) =>
      rig.gateHere(
        name,
        recordNow(),
        () => Infinity,
        () => bytes,
      )({ kind: 'freeze', lab })
    expectKind(await withRoom('nested-12', 12 * MiB), 'too_little_disk')
    const here = expectKind(await withRoom('nested-15', 15 * MiB), 'frozen')
    assert.ok(here.copiedBytes > 13 * MiB && here.copiedBytes < 15 * MiB, `${here.copiedBytes}`)
    await rig.drop(lab, [app])
  })
})
