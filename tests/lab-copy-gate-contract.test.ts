/**
 * What the lab copy gate accepts and never does, without an engine: the four requests, the record of the labs, the rights a
 * copy may take over, the files it finds in an archive, and that a paused lab always goes on. The same against a real
 * engine: `lab-copy-gate-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import type { RequestListener } from 'node:http'
import { stripTypeScriptTypes } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { isCopyId, isLabName, readLabCopyRequest } from '../src/domain/lab-copies.ts'
import { Engine } from '../src/server/runtime/lab-copy-gate/engine.ts'
import { Journal } from '../src/server/runtime/lab-copy-gate/journal.ts'
import { recordedLab } from '../src/server/runtime/lab-copy-gate/lab-record.ts'
import { originalOf } from '../src/server/runtime/lab-copy-gate/original.ts'
import { Refused } from '../src/server/runtime/lab-copy-gate/refusal.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { tarFiles } from '../src/server/runtime/lab-copy-gate/tar-files.ts'
import { Workshop } from '../src/server/runtime/lab-copy-gate/workshop.ts'
import { fromTest } from './helpers/disposable.ts'

const ID = 'ab'.repeat(16)
const never = new AbortController().signal
const [APP, DB, EXT] = ['a', 'b', 'c'].map(char => char.repeat(64)) as [string, string, string]

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'copy-gate-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const refusedAs = (kind: string) => (err: unknown) =>
  err instanceof Refused && err.refusal.kind === kind && err.refusal.reason.endsWith('.')

test('the gate loads no installed package: nothing is installed beside it', () => {
  // Each program by its full name: a change to any file it loads then selects this test.
  const files = new Set([
    new URL('../src/server/runtime/lab-copy-gate/main.ts', import.meta.url).href,
    new URL('../src/server/runtime/lab-copy-gate/serve.ts', import.meta.url).href,
    new URL('../src/server/runtime/lab-copy-gate/recover.ts', import.meta.url).href,
  ])
  // The set grows while it is walked.
  for (const file of files) {
    const code = stripTypeScriptTypes(readFileSync(new URL(file), 'utf8'))
    for (const [, name = ''] of code.matchAll(
      /^(?:import|export|\})(?:[^'\n]* from)? '([^']+)'/gm,
    )) {
      assert.ok(name.startsWith('.') || name.startsWith('node:'), `${file} loads ${name}`)
      if (name.startsWith('.')) files.add(new URL(name, file).href)
    }
  }
  assert.ok(
    [...files].some(file => file.endsWith('/lab-sqlite-places.ts')),
    'it walks the graph',
  )
})

test('each of the requests is read as it is', () => {
  for (const request of [
    { kind: 'freeze', lab: 'kovo-lab-app-a' },
    { kind: 'copy', frozen: ID },
    { kind: 'read', copy: ID },
    { kind: 'lost', lab: 'kovo-lab-app-a' },
    { kind: 'remove', what: { kind: 'copy', copy: ID } },
    { kind: 'remove', what: { kind: 'frozen', frozen: ID } },
    { kind: 'remove', what: { kind: 'lab', lab: 'kovo-lab-app-a' } },
  ])
    assert.deepEqual(readLabCopyRequest(JSON.stringify(request)), { kind: 'request', request })
})

test('a request with a field, a kind or a value of its own is refused', () => {
  for (const request of [
    { kind: 'freeze', lab: 'kovo-lab-app-a', image: 'x' },
    { kind: 'copy', frozen: ID, network: 'host' },
    { kind: 'remove', what: { kind: 'copy', copy: ID, volume: 'x' } },
    { kind: 'remove', what: ID },
    { kind: 'exec', copy: ID },
    { kind: 'read', lab: 'kovo-lab-app-a' },
    { kind: 'freeze', lab: '../kovo' },
    { kind: 'freeze', lab: '--all' },
    { kind: 'lost', lab: '--all' },
    { kind: 'freeze', lab: ['kovo-lab-app-a'] },
    { kind: 'copy', frozen: `${ID}\n` },
    { kind: 'copy', frozen: ID.toUpperCase() },
    { kind: 'copy' },
    [],
    null,
    'freeze',
  ])
    assert.equal(readLabCopyRequest(JSON.stringify(request)).kind, 'malformed_request')
  const hidden = `{"kind":"freeze","lab":"app-a","__proto__":{"image":"x"}}`
  assert.equal(readLabCopyRequest(hidden).kind, 'malformed_request')
  assert.equal(readLabCopyRequest('{').kind, 'malformed_request')
})

test('only a record wholly in its form names the containers of a lab', t => {
  const file = join(scratch(t), 'labs.json')
  const good = { lab: 'app-a', app: { container: APP, port: 3000 }, services: [DB], kovo: [EXT] }
  const name = 'app-a'
  assert.ok(isLabName(name))
  const read = (value: unknown) => {
    writeFileSync(file, JSON.stringify(value))
    return recordedLab(file, name)
  }
  assert.deepEqual(read({ version: 1, labs: [good] }), good)
  assert.throws(() => read({ version: 1, labs: [] }), refusedAs('lab_not_recorded'))
  for (const bad of [
    { ...good, app: { container: 'app-a-web-1', port: 3000 } },
    { ...good, app: { container: `${APP}/../x`, port: 3000 } },
    { ...good, app: { container: APP, port: 0 } },
    { ...good, services: [APP] },
    { ...good, kovo: ['$(id)'] },
    { ...good, extra: true },
  ])
    assert.throws(() => read({ version: 1, labs: [good, bad] }), refusedAs('record_unreadable'))
  assert.throws(() => recordedLab(join(file, 'none'), name), refusedAs('record_unreadable'))
})

/** An engine's description of a container that asks for nothing special. */
const described = (host: object = {}, more: object = {}) => ({
  ...{ Id: APP, Image: 'sha256:1', State: { Running: true, Pid: 7, StartedAt: 'now' }, Mounts: [] },
  Config: {
    Env: ['A=1=2', 'B'],
    Cmd: ['serve'],
    Labels: { 'com.docker.compose.project': 'app-a' },
  },
  HostConfig: {
    NetworkMode: 'app-a_default',
    IpcMode: 'private',
    Memory: 5,
    Privileged: false,
    ...host,
  },
  NetworkSettings: { Networks: { x: { Aliases: ['web'], DNSNames: ['web', 'app-a-web-1'] } } },
  ...more,
})

test('a copy keeps the limits and rights of its original, and none of its labels', () => {
  const host = {
    CapDrop: ['ALL'],
    ReadonlyRootfs: true,
    Tmpfs: { '/tmp': 'size=1m' },
    PortBindings: { x: [] },
  }
  const { config, hostConfig, aliases, env, inMemory } = originalOf(described(host), 'app')
  const { PortBindings: _published, ...kept } = host
  assert.deepEqual(hostConfig, { Memory: 5, IpcMode: 'private', ...kept })
  assert.deepEqual(config.Labels, { 'com.docker.compose.project': '' })
  assert.deepEqual(aliases, ['app-a-web-1', 'web'])
  assert.equal(env.get('A'), '1=2')
  assert.ok(inMemory.includes('/tmp'))
  assert.deepEqual(originalOf(described(), 'app').hostConfig.CapDrop, ['NET_RAW'])
})

test('a right no copy may have refuses the copy, also one Kovo does not know', () => {
  for (const host of [
    { Privileged: true },
    { CapAdd: ['SYS_ADMIN'] },
    { Devices: [{ PathOnHost: '/dev/kvm' }] },
    { DeviceRequests: [{ Count: -1 }] },
    { PidMode: 'host' },
    { IpcMode: 'container:x' },
    { UTSMode: 'host' },
    { UsernsMode: 'host' },
    { NetworkMode: 'host' },
    { NetworkMode: `container:${DB}` },
    { SecurityOpt: ['seccomp=unconfined'] },
    { SecurityOpt: ['label=disable'] },
    { CgroupParent: '/x' },
    { VolumesFrom: ['x'] },
    { ExtraHosts: ['db:10.0.0.1'] },
    { SettingOfANewerEngine: 'on' },
  ])
    assert.throws(() => originalOf(described(host), 'app'), refusedAs('setting_not_copied'))
})

test('the log of a copy goes where that of its original does, but never away from the engine', () => {
  const logOf = (LogConfig: object): unknown =>
    originalOf(described({ LogConfig }), 'app').hostConfig.LogConfig
  const bounded = { Type: 'json-file', Config: { 'max-size': '10m' } }
  assert.deepEqual(logOf(bounded), bounded)
  assert.deepEqual(logOf({ Type: 'syslog', Config: { 'syslog-address': 'udp://10.0.0.1:514' } }), {
    Type: 'none',
  })
})

test('a folder of a volume is known by its path, however the lab file writes it', () => {
  const at = (Target: string, Subpath: string) => {
    const Mounts = [{ Type: 'volume', Source: 'v', Target, VolumeOptions: { Subpath } }]
    const seen = { Mounts: [{ Type: 'volume', Name: 'v', Destination: '/data', RW: true }] }
    const [mount] = originalOf(described({ Mounts }, seen), 'app').mounts
    return mount?.kind === 'volume' ? mount.subpath : null
  }
  for (const target of ['/data', '/data/', '/x/../data']) assert.equal(at(target, 'a'), 'a')
  const tmpfs = { Mounts: [{ Type: 'tmpfs', Target: '/var/lib/data/' }] }
  assert.ok(originalOf(described(tmpfs), 'app').inMemory.includes('/var/lib/data'))
})

test('names and mounts a copy could not take over safely are refused', () => {
  const alias = { NetworkSettings: { Networks: { x: { Aliases: ['web;reboot'] } } } }
  assert.throws(() => originalOf(described({}, alias), 'app'), refusedAs('unsafe_name'))
  const mounted = (mount: object) => () =>
    originalOf(described({}, { Mounts: [{ Destination: '/data', RW: true, ...mount }] }), 'app')
  assert.throws(mounted({ Type: 'bind', Source: '/home' }), refusedAs('data_on_host_path'))
  assert.throws(mounted({ Type: 'npipe' }), refusedAs('setting_not_copied'))
  const climbing = { Type: 'volume', Name: 'v', Destination: '/data/../etc' }
  assert.throws(mounted(climbing), refusedAs('unsafe_name'))
})

/** One tar entry as the engine writes it. */
function entry(name: string, type: string, body: Buffer = Buffer.alloc(0)): Buffer {
  const header = Buffer.alloc(512)
  header.write(name, 0)
  header.write(body.length.toString(8).padStart(11, '0'), 124)
  header.write(type, 156)
  header.write('ustar', 257)
  return Buffer.concat([header, body, Buffer.alloc((512 - (body.length % 512)) % 512)])
}

test('every file of an archive is found, however it arrives, and a cut one is an error', async () => {
  const long = `data/${'deep/'.repeat(40)}app.db`
  const record = ` path=${long}\n`
  const tar = Buffer.concat([
    entry('data/', '5'),
    entry('data/a', '0', Buffer.from('SQLite format 3\0 and more')),
    entry('data/link', '2'),
    entry('x', 'x', Buffer.from(`${record.length + 3}${record}`)),
    entry('cut', '0', Buffer.alloc(1000, 'b')),
    entry('data/empty', '0'),
    Buffer.alloc(1024),
  ])
  const read = async (bytes: Buffer, step: number) => {
    const chunks = async function* () {
      for (let at = 0; at < bytes.length; at += step) yield bytes.subarray(at, at + step)
    }
    const files: string[][] = []
    for await (const { path, start } of tarFiles(chunks(), 6)) files.push([path, start.toString()])
    return files
  }
  const wanted = [
    ['data/a', 'SQLite'],
    [long, 'bbbbbb'],
    ['data/empty', ''],
  ]
  for (const step of [1, 7, 512, tar.length]) assert.deepEqual(await read(tar, step), wanted)
  await assert.rejects(read(tar.subarray(0, 700), 100), /ended inside/)
})

/** An engine of two containers whose `pause` and `unpause` the test decides on. */
async function fakeEngine(
  t: TestContext,
  act: (container: string, verb: string) => Promise<number>,
): Promise<{ readonly paused: Set<string>; readonly shop: Workshop; readonly journal: Journal }> {
  const dir = scratch(t)
  const paused = new Set<string>()
  const decide: RequestListener = (request, response) => {
    const [, , , container = '', verb = ''] = (request.url ?? '').split('/')
    if (verb === 'json')
      return response.end(
        JSON.stringify({ State: { Running: true, Paused: paused.has(container) } }),
      )
    void act(container, verb).then(status => {
      if (status === 204 && verb === 'pause') paused.add(container)
      if (status === 204 && verb === 'unpause') paused.delete(container)
      response.writeHead(status).end()
    })
  }
  const socket = join(dir, 'engine.sock')
  await listenDisposable(fromTest(t), decide, { socketPath: socket })
  const journal = new Journal(dir)
  const identity = { gate: 'reach', helperImage: 'helper', log: () => {}, stopping: never }
  return { paused, journal, shop: new Workshop(new Engine(socket), journal, identity) }
}

test('a lab goes on although the engine refuses to unpause it at first', async t => {
  let refusals = 2
  const { paused, shop, journal } = await fakeEngine(t, async (_container, verb) =>
    verb === 'unpause' && refusals-- > 0 ? 500 : 204,
  )
  const work = shop.whilePaused([APP, DB], never, async pause => {
    await pause([APP, DB])
    assert.deepEqual([...paused].sort(), [APP, DB])
    assert.deepEqual(journal.paused, [APP, DB], 'a killed gate finds both')
    throw new Error('the copy failed')
  })
  await assert.rejects(work, /the copy failed/)
  assert.deepEqual([[...paused], journal.paused], [[], []])
})

test('a pause that lands after another one failed is undone too', async t => {
  const { paused, shop } = await fakeEngine(t, async (container, verb) => {
    if (verb !== 'pause') return 204
    if (container === DB) return 500
    await delay(200)
    return 204
  })
  await assert.rejects(
    shop.whilePaused([APP, DB], never, pause => pause([APP, DB])),
    /500/,
  )
  await delay(300)
  assert.deepEqual([...paused], [])
})

test('a lab goes on as soon as nobody waits, although the engine still works on what was asked', async t => {
  const { paused, shop, journal } = await fakeEngine(t, async () => 204)
  const caller = new AbortController()
  const engineCall = Promise.withResolvers<void>()
  const work = shop.whilePaused([APP, DB], caller.signal, async pause => {
    await pause([APP, DB])
    caller.abort(new Error('the gate is stopping'))
    await engineCall.promise
    await pause([DB])
  })
  work.catch(() => {})
  while (journal.paused.length > 0) await delay(5)
  assert.deepEqual([...paused], [])
  engineCall.resolve()
  await assert.rejects(work, /the gate is stopping/)
  assert.deepEqual([...paused], [], 'and nothing pauses it again')
})

test('a journal that is not wholly in its form is not used at all', t => {
  const dir = scratch(t)
  const file = join(dir, 'journal.json')
  const made = { kind: 'volume', name: `kovo-copy-${ID}-data0`, lab: 'app-a', owner: ID }
  const read = (value: unknown): Journal => {
    writeFileSync(file, typeof value === 'string' ? value : JSON.stringify(value))
    return new Journal(dir)
  }
  assert.equal(new Journal(dir).whole, false, 'there is none yet')
  const good = read({ paused: [APP], made: [made] })
  assert.deepEqual([good.whole, good.paused, good.made, good.work], [true, [APP], [made], null])
  const work = { lab: 'app-a', end: 'not_known' }
  assert.deepEqual(read({ paused: [], made: [], work }).work, work)
  const reading = read({ paused: [`kovo-copy-${ID}-app`], made: [] })
  assert.ok(reading.whole, 'a gate that was killed while it read a copy')
  for (const bad of [
    '{"paused":["',
    { paused: ['app-a-web-1'], made: [] },
    { paused: ['kovo-copy-x-app'], made: [] },
    { paused: [APP], made: [{ ...made, name: 'postgres_data' }] },
    { paused: [APP], made: [{ ...made, name: `kovo-copy-${'cd'.repeat(16)}-data0` }] },
    { paused: [APP], made: [{ ...made, name: `kovo-copy-${ID}-` }] },
    { paused: [APP], made: [{ ...made, kind: 'secret' }] },
    { paused: [APP], made: [], work: { lab: '../a', end: 'not_known' } },
    { paused: [APP], made: [], work: { lab: 'app-a' } },
    { paused: [APP], made: [], work: { lab: 'app-a', end: 'by magic' } },
    { paused: [APP] },
    [],
  ]) {
    const { whole, paused, made: things } = read(bad)
    assert.deepEqual([whole, paused, things], [false, [], []], JSON.stringify(bad))
  }
})

test('ids of the gate are only what it could have drawn', () => {
  assert.ok(isCopyId(ID))
  for (const id of ['', ID.slice(1), `${ID}0`, `${ID.slice(1)}/`, 7, null]) assert.ok(!isCopyId(id))
})
