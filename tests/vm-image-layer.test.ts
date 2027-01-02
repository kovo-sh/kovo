/**
 * Image layers of a worker (`$0`, no Docker or KVM): the real template builder and the real layer build over a
 * scripted QEMU, a `docker` shim for both engines, and the kernel's own `flock`. Real VMs: `lab-vm-snapshot-loopback.test.ts`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import {
  appendFileSync,
  existsSync,
  readFileSync,
  readdirSync,
  rmSync,
  truncateSync,
  writeFileSync,
} from 'node:fs'
import { delimiter, join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import { mintS0ImageName } from '../src/server/runtime/lab/sandbox-rule-s0-freeze.ts'
import { buildVmImageLayer } from '../src/server/runtime/lab/vm/vm-image-layer.ts'
import { captureTemplate } from '../src/server/runtime/lab/vm/vm-template-builder.ts'
import {
  checkTemplate,
  sha256OfFile,
  templateFiles,
} from '../src/server/runtime/lab/vm/vm-template-store.ts'
import { topologyDigestOf } from '../src/server/runtime/lab/vm/vm-machine-spec.ts'
import { HEALTHY, scratch, scripted } from './helpers/scripted-qemu.ts'
import { published } from './helpers/vm-host-artifacts.ts'

const HOST_ENGINE = 'unix:///run/host.sock'
const IMAGES = ['app-a:1', 'app-a-db:1']
const CACHED = ['app-a-cli:1', 'never-pulled:1']
const idOf = (text: string): string => createHash('sha256').update(text).digest('hex')

/** What both engines answer; the shim reads it at every call. */
interface Engines {
  /** The host's image ids by ref. */
  readonly ids: Readonly<Record<string, string>>
  readonly guestKnows: boolean
  readonly sync: 'ok' | 'fails' | 'hangs'
}

const SHIM = `
const fs = require('fs'), [stateFile, log, ...argv] = process.argv.slice(2)
const state = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
const side = process.env.DOCKER_HOST === '${HOST_ENGINE}' ? 'host' : 'guest'
const fail = why => { process.stderr.write(why); process.exit(1) }
const verb = argv[0] === 'image' ? argv[1] : argv[0]
fs.appendFileSync(log, side + ' ' + verb + '\\n')
if (verb === 'inspect') {
  const format = argv[3], refs = argv.slice(4)
  if (side === 'guest') { if (!state.guestKnows) fail('No such image'); console.log(refs.join('\\n')) }
  else for (const ref of refs) {
    const id = state.ids[ref] ?? Object.values(state.ids).find(known => 'sha256:' + known === ref)
    if (!id) fail('No such image')
    console.log(format === '{{.Id}}' ? 'sha256:' + id : 'arm64')
  }
} else if (verb === 'save') {
  if (!state.ids[argv[4]]) fail('No such image')
  fs.writeFileSync(argv[3], argv[4])
} else if (verb === 'load') console.log('Loaded image: guest/' + fs.readFileSync(argv[3], 'utf8'))
else if (verb === 'run') {
  if (argv[argv.indexOf('--network') + 1] !== 'none' || argv.at(-2) !== 'sync') fail('not the sync container')
  if (state.sync === 'fails') fail('sync: exit 1')
  if (state.sync === 'hangs') setInterval(() => {}, 1000)
}
`

/** One worker: its guest image, its layers and its engines. */
async function worker(t: TestContext) {
  const qemu = await scripted(t, HEALTHY, ['ok'], 'aarch64')
  const bin = scratch(t, '/var/tmp')
  const [stateFile, log] = [join(bin, 'state.json'), join(bin, 'log')]
  let engines: Engines = {
    ids: Object.fromEntries([...IMAGES, CACHED[0] ?? ''].map(image => [image, idOf(image)])),
    ...{ guestKnows: true, sync: 'ok' },
  }
  const set = (change: Partial<Engines>): void => {
    engines = { ...engines, ...change }
    writeFileSync(stateFile, JSON.stringify(engines))
  }
  set({})
  writeFileSync(log, '')
  writeFileSync(join(bin, 'shim.cjs'), SHIM)
  const shim = `#!/bin/sh\nexec ${process.execPath} ${bin}/shim.cjs ${stateFile} ${log} "$@"\n`
  writeFileSync(join(bin, 'docker'), shim, { mode: 0o755 })
  const { template, binding, target } = qemu.input
  const createDisk = "require('fs').writeFileSync(process.argv.at(-1), process.argv.at(-2))"
  const qemuImg = { argv: [process.execPath, '-e', createDisk], env: {} }
  const ports = {
    ...qemu.input.ports,
    env: { PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`, DOCKER_HOST: HOST_ENGINE },
    host: { ...qemu.input.ports.host, qemuImg },
  }
  const layersDir = join(ports.host.guestImage.path, '..', 'layers')
  const builds = published(t, 'lab.fork.vm_image_layer_build')
  const refused = published(t, 'lab.fork.vm_image_layer_refused')
  const captured = published(t, 'lab.fork.vm_template_captured')
  const asked = { guest: template.guest, target, images: IMAGES, cachedImages: CACHED }
  const layers = (): string[] =>
    existsSync(layersDir)
      ? readdirSync(layersDir)
          .filter(name => !name.endsWith('.lock'))
          .map(name => join(layersDir, name))
      : []
  /** Capture, and say what moved until the stack was up. */
  const capture = async (host = ports.host) => {
    const before = readFileSync(log, 'utf8').length
    let [moved, refs]: [string[], [string, string][]] = [[], []]
    const out = await captureTemplate({
      ...{ ...asked, ports: { ...ports, host }, binding, signal: AbortSignal.timeout(60_000) },
      bringUpS0: async (_engine, _signal, guestImages) => {
        const verbs = readFileSync(log, 'utf8').slice(before).trim().split('\n')
        moved = verbs.filter(verb => verb === 'host save' || verb === 'guest load')
        refs = [...guestImages]
      },
    })
    assert.ok(out.kind === 'captured', JSON.stringify(out))
    t.after(out.dispose)
    const { imageSource, imageStages } = captured.at(-1) ?? {}
    const backing = readFileSync(templateFiles(out.template.dir).disk, 'utf8')
    return { ...out, moved, refs, imageSource, imageStages: imageStages as unknown[], backing }
  }
  const ended = async (count: number): Promise<unknown> => {
    while (builds.length < count) await delay(10, undefined, { signal: t.signal })
    return builds[count - 1]?.['outcome']
  }
  /** A worker that has the layer of its images, and no template any more. */
  const withLayer = async () => {
    const first = await capture()
    assert.equal(await ended(1), 'built')
    await first.dispose()
    const [layer = assert.fail('no layer'), ...others] = layers()
    assert.deepEqual(others, [])
    return { first, layer, disk: join(layer, 'layer.qcow2'), map: join(layer, 'layer.json') }
  }
  const calls = (): string => readFileSync(log, 'utf8')
  return {
    builds,
    calls,
    qemu,
    ports,
    asked,
    binding,
    set,
    capture,
    ended,
    withLayer,
    layers,
    refused,
  }
}

/** Two needed images and the one cached image the host has, each saved and loaded. */
const ALL_MOVED = Array.from({ length: 3 }, () => ['host save', 'guest load']).flat()

test('a second capture of the same images starts on the layer, and moves nothing', async t => {
  const on = await worker(t)
  const { first, disk } = await on.withLayer()
  assert.deepEqual(first.moved, ALL_MOVED)
  assert.deepEqual([first.imageSource, first.imageStages.length], [{ kind: 'loaded' }, 3])
  on.qemu.nothingLeft()

  const second = await on.capture()
  assert.deepEqual(second.moved, [])
  assert.deepEqual(second.refs, first.refs)
  assert.equal(second.refs.length, 3, 'the image the host lacks has no ref')
  assert.deepEqual([second.imageSource, second.imageStages], [{ kind: 'layer' }, []])
  assert.deepEqual([first.backing, second.backing], [on.ports.host.guestImage.path, disk])
  await second.dispose()
  on.qemu.nothingLeft()
  assert.deepEqual(on.refused, [])
})

test('another tag of the same images finds them by id', async t => {
  const on = await worker(t)
  await on.withLayer()
  const retagged = 'app-a:run-2'
  on.set({ ids: { [retagged]: idOf('app-a:1'), 'app-a-db:1': idOf('app-a-db:1') } })
  on.asked.images = [retagged, 'app-a-db:1']
  on.asked.cachedImages = []
  // The cached images are part of the name, so this stack gets a layer of its own, built from `retagged`.
  const loaded = await on.capture()
  assert.equal(await on.ended(2), 'built')
  await loaded.dispose()
  on.set({ ids: { 'app-a:run-3': idOf('app-a:1'), 'app-a-db:1': idOf('app-a-db:1') } })
  on.asked.images = ['app-a:run-3', 'app-a-db:1']
  const hit = await on.capture()
  assert.deepEqual(hit.moved, [])
  assert.deepEqual(hit.refs, [
    ['app-a:run-3', `guest/${retagged}`],
    ['app-a-db:1', 'guest/app-a-db:1'],
  ])
})

test('an image the run committed is never on a layer: it holds the state of that run', async t => {
  const on = await worker(t)
  const committed = mintS0ImageName()
  on.set({ ids: { [committed]: idOf('rootfs'), 'app-a-db:1': idOf('app-a-db:1') } })
  on.asked.images = [committed, 'app-a-db:1']
  const { imageSource, moved, dispose } = await on.capture()
  assert.deepEqual(imageSource, { kind: 'loaded' })
  assert.equal(moved.length, 4)
  const input = { ...on.asked, ports: on.ports, signal: AbortSignal.timeout(5_000) }
  await assert.rejects(buildVmImageLayer(input), /a run committed/)
  await dispose()
  assert.deepEqual([on.layers(), on.builds], [[], []])
})

test('a changed image or guest image is another layer, and the old one goes', async t => {
  const on = await worker(t)
  const { layer } = await on.withLayer()
  const ids = Object.fromEntries([...IMAGES, 'app-a-cli:1'].map(image => [image, idOf(image)]))
  on.set({ ids: { ...ids, 'app-a:1': idOf('rebuilt') } })
  const rebuilt = await on.capture()
  assert.deepEqual(rebuilt.moved, ALL_MOVED)
  assert.equal(await on.ended(2), 'built')
  const [next = assert.fail('no layer'), ...others] = on.layers()
  assert.deepEqual(others, [])
  assert.notEqual(next, layer, 'the host has lost an image of the first layer')
  await rebuilt.dispose()

  const { guestImage } = on.ports.host
  appendFileSync(guestImage.path, ' of another build')
  const sha256 = await sha256OfFile(guestImage.path, AbortSignal.timeout(5_000))
  const other = await on.capture({ ...on.ports.host, guestImage: { ...guestImage, sha256 } })
  assert.deepEqual(other.moved, ALL_MOVED)
  assert.equal(await on.ended(3), 'built')
  assert.equal(on.layers().length, 1)
  assert.notDeepEqual(on.layers(), [next])
  assert.deepEqual(on.refused, [], 'none of them was broken')
})

type Layer = { readonly layer: string; readonly disk: string; readonly map: string }
const BREAKS: readonly (readonly [string, string, (layer: Layer) => void])[] = [
  ['a cut disk', 'seal', ({ disk }) => truncateSync(disk, 1)],
  ['an edited disk', 'seal', ({ disk }) => writeFileSync(disk, readFileSync(disk, 'utf8'))],
  ['a missing disk', 'no_disk', ({ disk }) => rmSync(disk)],
  ['a broken map', 'map', ({ map }) => truncateSync(map, 40)],
  [
    'a map with a field of its own',
    'map',
    ({ map }) => writeFileSync(map, readFileSync(map, 'utf8').replace('{', '{"more":1,')),
  ],
  [
    'a map without one of the images',
    'map',
    ({ map }) => {
      const facts = JSON.parse(readFileSync(map, 'utf8')) as { images: unknown[] }
      writeFileSync(map, JSON.stringify({ ...facts, images: facts.images.slice(1) }))
    },
  ],
]
test('a layer that is not what was sealed is reported and built anew, and the images are loaded', async t => {
  const on = await worker(t)
  const made = await on.withLayer()
  for (const [nth, [what, reason, break_]] of BREAKS.entries()) {
    break_(made)
    const next = await on.capture()
    assert.deepEqual(next.moved, ALL_MOVED, what)
    assert.deepEqual(next.imageSource, { kind: 'loaded' }, what)
    assert.deepEqual(on.refused.splice(0), [{ by: 1, runId: 'run-cont', reason }], what)
    assert.equal(await on.ended(nth + 2), 'built', what)
    await next.dispose()
    assert.deepEqual(on.layers(), [made.layer], what)
  }
  assert.deepEqual((await on.capture()).moved, [], 'the last one built serves')
})

test('a guest engine that lacks a ref of the map costs the layer, not the capture', async t => {
  const on = await worker(t)
  const { layer } = await on.withLayer()
  on.set({ guestKnows: false, sync: 'fails' })
  const next = await on.capture()
  assert.deepEqual(next.moved, ALL_MOVED)
  assert.equal(next.backing, on.ports.host.guestImage.path, 'it started over on the guest image')
  assert.deepEqual(on.refused, [{ by: 1, runId: 'run-cont', reason: 'unknown_ref' }])
  assert.equal(await on.ended(2), 'failed')
  assert.ok(!existsSync(layer))
  await next.dispose()
  on.qemu.nothingLeft()
})

test('a layer no guest starts on costs the layer, not the capture', async t => {
  const on = await worker(t)
  await on.withLayer()
  const { qemu } = on.ports.host
  const refusing = 'case "$*" in *layers*) echo corrupt >&2; exit 1;; esac; exec "$@"'
  const argv = ['/bin/sh', '-c', refusing, 'sh', ...qemu.argv]
  const next = await on.capture({ ...on.ports.host, qemu: { ...qemu, argv } })
  assert.deepEqual(next.moved, ALL_MOVED)
  assert.deepEqual(next.imageSource, { kind: 'loaded' })
  assert.deepEqual(on.refused, [{ by: 1, runId: 'run-cont', reason: 'no_boot' }])
})

test('a live template keeps its layer, whose host image is gone; the next scan removes it', async t => {
  const on = await worker(t)
  const { layer, disk } = await on.withLayer()
  const live = await on.capture()
  assert.deepEqual(live.moved, [])
  on.set({ ids: { 'app-b:1': idOf('app-b:1') } })
  on.asked.images = ['app-b:1']
  on.asked.cachedImages = []
  const second = await on.capture()
  assert.equal(await on.ended(2), 'built')
  assert.ok(existsSync(disk), 'a template is on it')
  await second.dispose()
  await live.dispose()
  await on.capture()
  while (existsSync(layer)) await delay(10, undefined, { signal: t.signal })
  assert.equal(on.layers().length, 1)
})

test('two builders of one key leave one layer', async t => {
  const on = await worker(t)
  const input = { ...on.asked, ports: on.ports, signal: AbortSignal.timeout(30_000) }
  const outcomes = await Promise.all([buildVmImageLayer(input), buildVmImageLayer(input)])
  assert.ok(outcomes.includes('built'), outcomes.join())
  assert.ok(!outcomes.every(outcome => outcome === 'built'), outcomes.join())
  assert.equal(on.layers().length, 1)
  assert.equal(await buildVmImageLayer(input), 'present')
  on.qemu.nothingLeft()
})

test('a builder that is killed leaves no layer and blocks nobody', async t => {
  const on = await worker(t)
  on.set({ sync: 'hangs' })
  const { guest, ...asked } = on.asked
  const { runId, host, scratchBaseDir, socketBaseDir, env } = on.ports
  const config = {
    ...{ ...asked, guest: { ...guest, agentKey: guest.agentKey.toString('hex') } },
    ports: { runId, host, scratchBaseDir, socketBaseDir, env },
  }
  const at = (path: string) =>
    JSON.stringify(new URL(`../src/server/runtime/lab/${path}`, import.meta.url).href)
  const program = `
    import { buildVmImageLayer } from ${at('vm/vm-image-layer.ts')}
    const { guest, ports, ...asked } = JSON.parse(process.env.BUILD)
    const custody = { claimArtifact: () => {}, releaseArtifact: () => {} }
    const openRelays = () => { throw new Error('a layer has no relay of a run') }
    await buildVmImageLayer({
      ...asked, guest: { ...guest, agentKey: Buffer.from(guest.agentKey, 'hex') },
      ports: { ...ports, custody, openRelays }, signal: new AbortController().signal,
    })`
  const scope = { defer: (end: () => void | Promise<void>) => t.after(end) }
  const builder = spawnDisposable(
    scope,
    process.execPath,
    ['--input-type=module', '--eval', program],
    {
      env: { ...process.env, BUILD: JSON.stringify(config) },
      stdio: ['ignore', 'ignore', 'inherit'],
    },
  ).child
  while (!on.calls().includes('guest run')) {
    assert.equal(builder.exitCode, null, 'the builder ended by itself')
    await delay(20, undefined, { signal: t.signal })
  }
  const input = { ...on.asked, ports: on.ports, signal: AbortSignal.timeout(30_000) }
  assert.equal(await buildVmImageLayer(input), 'taken')
  builder.kill('SIGKILL')
  await once(builder, 'exit')
  const named = () => on.layers().filter(dir => !dir.includes('kovo-lab-vm-'))
  assert.deepEqual(named(), [], 'what it left has the name recovery removes')
  on.set({ sync: 'ok' })
  // The kernel drops the lock once the holder saw its owner go.
  let outcome = await buildVmImageLayer(input)
  while (outcome === 'taken') outcome = await buildVmImageLayer(input)
  assert.equal(outcome, 'built')
  assert.equal(named().length, 1)
})

test('a failed build leaves no layer, and the template as it was', async t => {
  const on = await worker(t)
  on.set({ sync: 'fails' })
  const { template, dispose, imageSource } = await on.capture()
  assert.equal(await on.ended(1), 'failed')
  assert.deepEqual([imageSource, on.layers()], [{ kind: 'loaded' }, []])
  const topologyDigest = topologyDigestOf(on.asked.guest.shape)
  const want = { ...on.binding, topologyDigest }
  const check = await checkTemplate(template, want, AbortSignal.timeout(5_000))
  assert.equal(check.kind, 'match')
  await dispose()
  on.qemu.nothingLeft()
})

test('the end of the run ends the build, and nothing of it is left', async t => {
  const on = await worker(t)
  on.set({ sync: 'hangs' })
  const { dispose } = await on.capture()
  while (!on.calls().includes('guest run')) await delay(10, undefined, { signal: t.signal })
  await dispose()
  assert.equal(await on.ended(1), 'run_ended')
  assert.deepEqual(on.layers(), [])
  on.qemu.nothingLeft()
})
