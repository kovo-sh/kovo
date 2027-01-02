/**
 * Snapshot forks on Linux/arm64, wired end to end (`$0`, no KVM: a scripted QEMU, a `docker` shim on `PATH`): the kernel
 * and initrd of the guest image reach QEMU at capture and restore, the guest gets its generation id from the host before
 * anything reads it, and a run whose image is built for another CPU never starts a VM. The real aarch64 image is built in
 * `vm-guest-image-arm64.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { delimiter, join } from 'node:path'
import { describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import { probeCloningHost } from '../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import { restoreClone } from '../src/server/runtime/lab/vm/vm-clone-materializer.ts'
import { imagesForGuest } from '../src/server/runtime/lab/vm/vm-image-stage.ts'
import { captureTemplate } from '../src/server/runtime/lab/vm/vm-template-builder.ts'
import { VM_RAM_STAGE } from '../src/server/runtime/lab/vm/vm-template-store.ts'
import { readProcStartTicks } from '../src/server/runtime/sandbox/worker-backend-owner.ts'
import { HEALTHY, scratch, scripted } from './helpers/scripted-qemu.ts'
import type { Machine } from './helpers/scripted-qemu.ts'
import { published } from './helpers/vm-host-artifacts.ts'

type Scripted = Awaited<ReturnType<typeof scripted>>
const armed = (t: TestContext, guest: Machine['guest'] = 'answers') =>
  scripted(t, { ...HEALTHY, guest }, ['ok'], 'aarch64')

/** Every argv of `qemu` boots exactly the kernel its guest image names, on the board of its CPU. */
function assertDirectKernel({ input, starts }: Scripted): void {
  const { boot } = input.ports.host.guestImage
  assert.ok(boot.kind === 'direct_kernel')
  const { kernelPath, initrdPath, kernelAppend } = boot.directKernel
  assert.equal(starts().length, 1)
  for (const { argv } of starts()) {
    const after = (flag: string) => argv[argv.indexOf(flag) + 1]
    assert.deepEqual(['-kernel', '-initrd', '-append', '-machine', '-accel'].map(after), [
      kernelPath,
      initrdPath,
      kernelAppend,
      'virt,memory-backend=ram0',
      'kvm',
    ])
  }
}

/** The guest agent's operations, in order. */
const asked = ({ log }: Scripted): string[] =>
  log()
    .map(line => line.split(' ')[0] ?? '')
    .filter(op => !['connect', 'cont'].includes(op))

describe('an aarch64 clone', () => {
  it('is restored with its kernel, and gated once it reseeded for its own generation id', async t => {
    const qemu = await armed(t)
    const restored = await restoreClone(qemu.input)
    assert.ok(restored.kind === 'restored', JSON.stringify(restored))
    t.after(() => restored.clone.dispose())
    const { gates } = await restored.clone.gate(qemu.signal)
    assert.notEqual(gates.cloneGenId, qemu.input.template.identity.templateGenId)
    assertDirectKernel(qemu)
    const ops = ['generation_reset', 'vmgenid_read', 'clock_step', 'vmgenid_read']
    assert.deepEqual(asked(qemu), ops)
    await restored.clone.dispose()
    qemu.nothingLeft()
  })

  it('never serves when its guest refuses or ignores the id', async t => {
    for (const [guest, why] of [
      ['refuses_generation', /closed before its reply/],
      ['ignores_generation', /reports generation/],
    ] as const) {
      const qemu = await armed(t, guest)
      const restored = await restoreClone(qemu.input)
      assert.ok(restored.kind === 'restored', JSON.stringify(restored))
      await assert.rejects(restored.clone.gate(qemu.signal), why)
      qemu.nothingLeft()
    }
  })
})

it('an x86_64 clone gets neither a kernel nor a generation id over the agent', async t => {
  const qemu = await scripted(t, HEALTHY)
  const restored = await restoreClone(qemu.input)
  assert.ok(restored.kind === 'restored', JSON.stringify(restored))
  t.after(() => restored.clone.dispose())
  await restored.clone.gate(qemu.signal)
  assert.deepEqual(asked(qemu), ['clock_step', 'vmgenid_read'])
  assert.ok(qemu.starts().every(({ argv }) => !argv.includes('-kernel')))
})

/** A `docker` whose engine has `images`, each built for the architecture it names; it can do nothing but inspect them. */
function engineWith(t: TestContext, images: Readonly<Record<string, string>>) {
  const dir = scratch(t, '/var/tmp')
  const [bin, log] = [join(dir, 'bin'), join(dir, 'log')]
  mkdirSync(bin)
  writeFileSync(log, '')
  const script = `#!${process.execPath}
const argv = process.argv.slice(2), images = ${JSON.stringify(images)}
require('fs').appendFileSync(${JSON.stringify(log)}, argv.join(' ') + '\\n')
const image = argv.at(-1)
if (argv.slice(0, -1).join(' ') !== 'image inspect --format {{.Architecture}}') process.exit(2)
if (!(image in images)) { process.stderr.write('No such image: ' + image); process.exit(1) }
console.log(images[image])
`
  writeFileSync(join(bin, 'docker'), script, { mode: 0o755 })
  const PATH = `${bin}${delimiter}${process.env.PATH ?? ''}`
  const env = { PATH, DOCKER_HOST: 'unix:///run/host.sock' }
  return { env, calls: () => readFileSync(log, 'utf8').split('\n').filter(Boolean) }
}

/** Capture a template on the scripted QEMU; the stack, and the RAM dirs of the host while it comes up, are only noted. */
async function capture(
  { input, signal, log }: Scripted,
  env: NodeJS.ProcessEnv,
  images: readonly string[],
) {
  const upAfter: string[][] = []
  const ramDirs: string[] = []
  const { ports, template, binding, target } = input
  // `qemu-img create ... <overlay>`
  const createDisk = "require('fs').writeFileSync(process.argv.at(-1), 'disk')"
  const qemuImg = { argv: [process.execPath, '-e', createDisk], env: {} }
  const captured = await captureTemplate({
    ...{ ports: { ...ports, env, host: { ...ports.host, qemuImg } }, guest: template.guest },
    ...{ binding, target, images, cachedImages: [], signal },
    bringUpS0: async () => {
      upAfter.push(log())
      ramDirs.push(...readdirSync(VM_RAM_STAGE).filter(name => name.startsWith('kovo-lab-vm-')))
    },
  })
  return { captured, upAfter, ramDirs }
}

describe('an aarch64 capture', () => {
  it('names this process as owner of its RAM dir, so a sweep removes it after a kill', async t => {
    const qemu = await armed(t)
    const { captured, ramDirs } = await capture(qemu, { PATH: process.env.PATH }, [])
    assert.ok(captured.kind === 'captured', JSON.stringify(captured))
    // The shape `scripts/lib/dead-shm-dirs.mts` reads an owner from.
    const owners = ramDirs.map(name => /-(\d+-\d+)-[A-Za-z0-9]{6}$/.exec(name)?.[1])
    assert.ok(owners.includes(`${process.pid}-${readProcStartTicks()}`), ramDirs.join())
    await captured.dispose()
  })

  it('boots the kernel, and reseeds the guest before its stack starts', async t => {
    const qemu = await armed(t)
    const { captured, upAfter } = await capture(qemu, { PATH: process.env.PATH }, [])
    assert.ok(captured.kind === 'captured', JSON.stringify(captured))
    assertDirectKernel(qemu)
    assert.equal(upAfter.length, 1)
    assert.deepEqual(asked(qemu), ['clock_read', 'generation_reset', 'vmgenid_read'])
    assert.ok(upAfter[0]?.includes('vmgenid_read running'), 'reseeded by then')
    assert.equal(
      captured.template.identity.topologyDigest,
      qemu.input.template.identity.topologyDigest,
    )
    await captured.dispose()
    qemu.nothingLeft()
  })

  it('ends on cold Docker when the guest does not reseed, before its stack starts', async t => {
    for (const guest of ['refuses_generation', 'ignores_generation'] as const) {
      const qemu = await armed(t, guest)
      const { captured, upAfter } = await capture(qemu, { PATH: process.env.PATH }, [])
      assert.equal(captured.kind, 'cold_docker_only')
      assert.deepEqual(upAfter, [])
      qemu.nothingLeft()
    }
  })

  it('never boots an altered kernel', async t => {
    const qemu = await armed(t)
    const { boot } = qemu.input.ports.host.guestImage
    assert.ok(boot.kind === 'direct_kernel')
    writeFileSync(boot.directKernel.kernelPath, 'altered')
    const { captured } = await capture(qemu, { PATH: process.env.PATH }, [])
    assert.ok(captured.kind === 'cold_docker_only')
    assert.match(captured.detail, /guest image .*guest\.vmlinuz: SHA-256/)
    assert.deepEqual(qemu.starts(), [])
    qemu.nothingLeft()
  })

  it('stays on cold Docker as `arch_mismatch`, with no VM, for an amd64-only app image', async t => {
    const qemu = await armed(t)
    const engine = engineWith(t, { 'app-a:1': 'amd64', 'app-a-db:1': 'arm64' })
    const before = readdirSync(VM_RAM_STAGE).filter(name => name.startsWith('kovo-lab-vm-'))
    const { captured, upAfter } = await capture(qemu, engine.env, ['app-a-db:1', 'app-a:1'])
    assert.ok(captured.kind === 'cold_docker_only')
    assert.match(captured.detail, /arch_mismatch: image app-a:1 is built for "amd64"/)
    assert.deepEqual([qemu.starts(), upAfter], [[], []])
    const after = readdirSync(VM_RAM_STAGE).filter(name => name.startsWith('kovo-lab-vm-'))
    assert.deepEqual(
      after.filter(name => !before.includes(name)),
      [],
    )
    qemu.nothingLeft()
  })
})

describe('the images a guest can run', () => {
  const HELPER = 'sqlite-helper:1'
  const ask = (
    env: NodeJS.ProcessEnv,
    arch: 'x86_64' | 'aarch64',
    images: string[],
    cachedImages: string[] = [],
  ) =>
    imagesForGuest({
      ...{ arch, images, cachedImages, hostEnv: env },
      signal: AbortSignal.timeout(20_000),
    })

  it('are all of them, unasked, on x86_64', async t => {
    const { env, calls } = engineWith(t, {})
    const out = await ask(env, 'x86_64', ['app-a:1'], [HELPER])
    assert.deepEqual(out, { images: ['app-a:1'], cachedImages: [HELPER] })
    assert.deepEqual(calls(), [])
  })

  it('are the arm64 ones on aarch64; a needed other one throws, and so does one of no known CPU', async t => {
    const { env } = engineWith(t, { 'app-a:1': 'arm64', 'app-b:1': 'arm', 'app-c:1': '' })
    const out = await ask(env, 'aarch64', ['app-a:1'])
    assert.deepEqual(out, { images: ['app-a:1'], cachedImages: [] })
    await assert.rejects(
      ask(env, 'aarch64', ['app-a:1', 'app-b:1']),
      /^Error: arch_mismatch: .*"arm"/,
    )
    await assert.rejects(ask(env, 'aarch64', ['app-c:1']), /arch_mismatch: .*""/)
    await assert.rejects(ask(env, 'aarch64', ['absent:1']), /No such image/)
  })

  it('go without a cached one of another CPU, and say so', async t => {
    const left = published(t, 'lab.fork.snapshot_cached_image_not_staged')
    const { env } = engineWith(t, { 'app-a:1': 'arm64', [HELPER]: 'amd64', 'relay:1': 'arm64' })
    const out = await ask(env, 'aarch64', ['app-a:1'], [HELPER, 'relay:1', 'absent:1'])
    assert.deepEqual(out, { images: ['app-a:1'], cachedImages: ['relay:1'] })
    const told = left as { image: string; detail: string }[]
    assert.deepEqual(
      told.map(({ image }) => image),
      [HELPER, 'absent:1'],
    )
    assert.match(told[0]?.detail ?? '', /arch_mismatch/)
  })
})

describe('which hosts are probed for cloning', () => {
  /** What this process would answer on a `platform`/`arch` host whose Kovo home is empty. */
  async function probed(t: TestContext, platform: string, arch: string): Promise<string> {
    using held = new DisposableStack()
    for (const [name, value] of Object.entries({ platform, arch })) {
      const own = Object.getOwnPropertyDescriptor(process, name) ?? assert.fail(name)
      Object.defineProperty(process, name, { ...own, value })
      held.defer(() => void Object.defineProperty(process, name, own))
    }
    const host = await probeCloningHost(scratch(t))
    return host.kind === 'cold_docker_only' ? host.detail : assert.fail(host.kind)
  }

  it('Linux on arm64 looks for its own guest image; no Mac clones', async t => {
    assert.match(await probed(t, 'linux', 'arm64'), /^guest_image_missing: .*\/guest-aarch64-/)
    assert.match(await probed(t, 'linux', 'x64'), /^guest_image_missing: .*\/guest-[0-9a-f]{64}\./)
    assert.match(await probed(t, 'darwin', 'arm64'), /^hvf_not_enabled: /)
    assert.match(await probed(t, 'darwin', 'x64'), /^unsupported_platform: /)
    assert.match(await probed(t, 'linux', 'riscv64'), /^unsupported_arch: /)
  })
})
