/**
 * What the lab copy gate makes of a lab before it pauses it, without an engine: which volume counts as the folder of the app, what
 * is refused, also for want of memory, and how the container that measures the mounts gets them. The same on a real engine:
 * `lab-copy-gate-app-folder-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { isFrozenId, isLabName } from '../src/domain/lab-copies.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { Engine } from '../src/server/runtime/lab-copy-gate/engine.ts'
import { freeze } from '../src/server/runtime/lab-copy-gate/freeze.ts'
import { Journal } from '../src/server/runtime/lab-copy-gate/journal.ts'
import { appFolderVolumeOf } from '../src/server/runtime/lab-copy-gate/lab-record.ts'
import { Refused } from '../src/server/runtime/lab-copy-gate/refusal.ts'
import { Workshop } from '../src/server/runtime/lab-copy-gate/workshop.ts'
import { fromTest } from './helpers/disposable.ts'

const { APP_FOLDER_VOLUME } = await import('../packages/cli/src/lab-mount-policy.mjs' as string)

const never = new AbortController().signal
const APP = 'a'.repeat(64)
const [lab, id]: string[] = ['kovo-lab-app-a-0123abcd', 'ab'.repeat(16)]
if (!isLabName(lab) || !isFrozenId(id)) throw new Error('no names of the gate')
const FOLDER = `${lab}_kovo-app-folder`
/** What `makeAppVolume` in `lab-app-mounts.mjs` gives the volume. */
const BOUND = { type: 'none', o: 'bind', device: '/var/lib/kovo/apps/app-a' }

type Mount = {
  readonly target: string
  readonly subpath?: string
  readonly writable?: boolean
} & ({ readonly volume: string } | { readonly source: string })

/**
 * Freezes a lab whose app has `mounts`, on an engine with these volumes that ends the freeze at its first container: the one
 * that measures. Answers that container, or the refusal before it.
 */
async function measured(
  t: TestContext,
  mounts: readonly Mount[],
  volumes: Readonly<Record<string, object>>,
  freeMemory = Infinity,
) {
  const dir = mkdtempSync(join(tmpdir(), 'copy-gate-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  let made: { HostConfig: Record<string, unknown> } | null = null
  const container = {
    ...{ Id: APP, State: { Running: true, Pid: 7, StartedAt: 'now' }, Config: {}, SizeRw: 0 },
    HostConfig: {
      NetworkMode: 'lab',
      Mounts: mounts.map(({ target: Target, subpath: Subpath }) => {
        return { Type: 'volume', Target, VolumeOptions: { Subpath } }
      }),
    },
    Mounts: mounts.map(mount => ({
      ...{ Destination: mount.target, RW: mount.writable === true },
      ...('volume' in mount
        ? { Type: 'volume', Name: mount.volume }
        : { Type: 'bind', Source: mount.source }),
    })),
  }
  const socketPath = join(dir, 'engine.sock')
  await listenDisposable(
    fromTest(t),
    (request, response) => {
      const [, , kind, name = '', verb] = (request.url ?? '').split(/[/?]/)
      assert.notEqual(verb, 'pause')
      if (kind === 'volumes')
        return response.end(JSON.stringify({ Driver: 'local', Options: volumes[name] }))
      if (name === 'json') return response.end('[]')
      if (verb === 'stats') return response.end('{"memory_stats":{"usage":2097152}}')
      if (name !== 'create') return response.end(JSON.stringify(container))
      let body = ''
      request.on('data', chunk => (body += String(chunk)))
      request.on('end', () => {
        made = JSON.parse(body)
        response.writeHead(500).end('that is enough')
      })
    },
    { socketPath },
  )
  const identity = { gate: 'reach', helperImage: 'helper', log: () => {}, stopping: never }
  const shop = new Workshop(new Engine(socketPath), new Journal(dir), identity)
  const recorded = { lab, app: { container: APP, port: 3000 }, services: [], kovo: [] } as never
  const room = { freeMemory: () => freeMemory, freeDisk: () => Infinity }
  const still = (): void => assert.fail('the lab stands still')
  const freezing = freeze(shop, recorded, id as never, room, never, still)
  const err = await freezing.catch((err: unknown) => err)
  if (err instanceof Refused) {
    assert.equal(made, null)
    return err.refusal
  }
  assert.match(String(err), /that is enough/)
  assert.ok(made !== null)
  return { kind: 'measured', host: (made as { HostConfig: Record<string, unknown> }).HostConfig }
}

test('a lab whose copy would find too little memory is refused before it stands still, and before its data is measured', async t => {
  const mounts = [{ volume: 'data', target: '/data', writable: true }]
  assert.deepEqual(await measured(t, mounts, {}, 2 ** 21 - 1), {
    kind: 'too_little_memory',
    reason: 'A copy needs about 2 MiB of memory, and that much is not free.',
  })
  assert.equal((await measured(t, mounts, {}, 2 ** 21)).kind, 'measured')
})

test('the gate and the command call the volume of the app folder by the same name', () => {
  assert.equal(appFolderVolumeOf(lab), `${lab}_${APP_FOLDER_VOLUME}`)
})

test('the folder of the app counts as read-only files of the computer, by its name and its options together', async t => {
  const readOnly = { volume: FOLDER, target: '/seed.sql', subpath: 'db/seed.sql' }
  assert.equal((await measured(t, [readOnly], { [FOLDER]: BOUND })).kind, 'measured')
  for (const options of [
    { ...BOUND, o: 'bind,rw' },
    { ...BOUND, type: 'nfs' },
    { ...BOUND, device: 'app-a' },
    { ...BOUND, more: 'x' },
    { type: 'none', o: 'bind' },
  ])
    assert.equal((await measured(t, [readOnly], { [FOLDER]: options })).kind, 'data_on_host_path')
  const tmpfs = { type: 'tmpfs', device: 'tmpfs' }
  assert.equal((await measured(t, [readOnly], { [FOLDER]: tmpfs })).kind, 'data_in_memory')
  // The names a lab file can give, with the very same options.
  for (const volume of [`${lab}_data`, 'kovo-app-folder', 'kovo-lab-other_kovo-app-folder'])
    assert.equal(
      (await measured(t, [{ ...readOnly, volume }], { [volume]: BOUND })).kind,
      'data_on_host_path',
    )
})

test('the folder of the app is refused when the lab may write to it, and the reason says so', async t => {
  const mounts = [{ volume: FOLDER, target: '/app', writable: true }]
  const refusal = await measured(t, mounts, { [FOLDER]: BOUND })
  assert.deepEqual(refusal, {
    kind: 'data_on_host_path',
    reason:
      "The app may write to the app's own folder on the computer, or to a path in it. " +
      'In the lab file, mount that path read-only, and use a named volume for what is written.',
  })
})

test('what measures the mounts has each of them read-only at a path of the gate, whatever path the lab has it at', async t => {
  const mounts = [
    { volume: 'data', target: '/usr/local/bin', writable: true },
    { volume: 'nested', target: '/usr/local/bin/x', subpath: 'in/it', writable: true },
    { volume: FOLDER, target: '/usr/local/lib', subpath: 'lib' },
    { source: '/home/ann/app/a.sql', target: '/a.sql' },
  ]
  const out = await measured(t, mounts, { [FOLDER]: BOUND })
  assert.ok('host' in out, JSON.stringify(out))
  assert.equal(out.host.VolumesFrom, undefined)
  assert.equal(out.host.ReadonlyRootfs, true)
  assert.deepEqual(
    [out.host.CapDrop, out.host.CapAdd, out.host.NetworkMode],
    [['ALL'], ['DAC_OVERRIDE'], 'none'],
  )
  const volume = (Source: string, more = {}) => ({
    ...{ Type: 'volume', Source, VolumeOptions: { NoCopy: true, ...more } },
  })
  assert.deepEqual(
    out.host.Mounts,
    [
      volume('data'),
      volume('nested', { Subpath: 'in/it' }),
      volume(FOLDER, { Subpath: 'lib' }),
      { Type: 'bind', Source: '/home/ann/app/a.sql' },
    ].map((mount, at) => ({ ...mount, Target: `/kovo-data/${at}`, ReadOnly: true })),
  )
})
