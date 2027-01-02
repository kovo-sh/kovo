/**
 * A lab's VM ends when the process that started it ends, however that happens, and a VM that dies while its guest boots
 * is noticed at once. Every process and every kill here is real:
 *
 *   (1) `$0`, no Docker, no KVM: the real launch over a scripted QEMU, which ends with its parent only when asked to;
 *   (2) with `KOVO_REQUIRE_KVM_TESTS=1`, the same over the pinned QEMU, where the kernel delivers the parent's death.
 *
 * @landing-docker-images python:3.12-alpine
 * @landing-requires-kvm
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { existsSync, mkdirSync, readdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import {
  claimVm,
  createOverlayDisk,
  launchVm,
} from '../src/server/runtime/lab/vm/vm-guest-engine.ts'
import type { KvmSnapshotHost } from '../src/server/runtime/lab/vm/vm-guest-engine.ts'
import { captureTemplate } from '../src/server/runtime/lab/vm/vm-template-builder.ts'
import { PROC_VM_PROCESSES } from '../src/server/runtime/sandbox/container-supervisor-vm-reap.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { HEALTHY, runOver, scratch, scripted } from './helpers/scripted-qemu.ts'
import { REQUIRE_KVM, provisionedCloningHost, published } from './helpers/vm-host-artifacts.ts'

const src = (path: string): string =>
  JSON.stringify(new URL(`../src/server/${path}`, import.meta.url).href)

/** A server with one claimed VM: says its pid once it serves, and closes normally when its stdin ends. */
const SERVER = `
import { RunScope } from ${src('core/fx/run-scope.ts')}
import { claimVm, launchVm } from ${src('runtime/lab/vm/vm-guest-engine.ts')}
import { ContainerSupervisor } from ${src('runtime/sandbox/container-supervisor.ts')}
const { host, dir, machine, memoryMiB } = JSON.parse(process.argv[2])
const custody = new ContainerSupervisor({ stateDir: dir + '/state' })
const scope = new RunScope()
const ports = { runId: 'run-a', custody, scratchBaseDir: dir + '/vms', socketBaseDir: dir + '/vms' }
const vm = claimVm(scope, ports, 'f')
const { pid } = await launchVm(scope, {
  host, vm, machine,
  guest: { shape: { cpus: 1, memoryMiB }, agentPort: 7000, appPort: 8080, agentKey: Buffer.alloc(32, 9) },
  relays: { socketDir: vm.socketDir, guestForwards: [], endHelpers: async () => {}, close: async () => {} },
  signal: AbortSignal.timeout(20_000),
})
console.log(pid)
process.stdin.resume().once('end', () => scope.dispose())
`

const generationId = '00000000-0000-4000-8000-000000000000'
type Machine = Omit<Parameters<typeof launchVm>[1]['machine'], 'generationId'>

/** {@link SERVER} in a process of its own, serving its VM. */
async function serving(
  t: TestContext,
  dir: string,
  host: Omit<KvmSnapshotHost, 'guestImage'>,
  machine: Machine,
  memoryMiB: number,
) {
  const [script, vms, bin] = [join(dir, 'server.mjs'), join(dir, 'vms'), join(dir, 'bin')]
  for (const path of [vms, bin]) mkdirSync(path)
  writeFileSync(script, SERVER)
  writeFileSync(join(bin, 'docker'), '#!/bin/sh\nexit 0\n', { mode: 0o755 })
  const input = { host, dir, machine: { ...machine, generationId }, memoryMiB }
  const { child } = spawnDisposable(t, process.execPath, [script, JSON.stringify(input)], {
    env: { ...process.env, PATH: bin, DOCKER_HOST: 'unix:///run/kovo-test/docker.sock' },
    stdio: ['pipe', 'pipe', 'inherit'],
  })
  const closed = once(child, 'close')
  const lines = createInterface(child.stdout ?? assert.fail('no stdout'))
  const first = await Promise.race([once(lines, 'line'), closed])
  const pid = Number(first[0])
  const runs = (): boolean => PROC_VM_PROCESSES.cmdline(pid).includes(vms)
  t.after(() => {
    if (runs()) process.kill(-pid, 'SIGKILL')
  })
  assert.ok(runs(), 'the VM runs')
  /** The VM is gone within a second or two, with no recovery pass. */
  const gone = async (): Promise<void> => {
    const giveUpAt = Date.now() + 2_000
    while (runs()) {
      assert.ok(Date.now() < giveUpAt, `the VM (pid ${pid}) outlived the process that started it`)
      await delay(10)
    }
  }
  return { child, closed, gone, left: () => readdirSync(vms) }
}

async function scriptedServer(t: TestContext) {
  const { input } = await scripted(t, HEALTHY)
  const dir = scratch(t, '/var/tmp')
  const machine: Machine = {
    ...{ mode: 'restore', ramWrites: 'private', ramFile: join(dir, 'ram') },
    ...{ overlayDisk: join(dir, 'disk'), backingDisk: join(dir, 'base') },
  }
  return serving(t, dir, input.ports.host, machine, 1)
}

/** `node -e <this> <marker> <QEMU argv>`: the real QEMU, whose first start finds its first port taken. */
const TAKE_PORT = `
const fs = require('fs'), { spawn } = require('child_process')
const [marker, program, ...args] = process.argv.slice(1)
if (fs.existsSync(marker)) process.execve(program, [program, ...args], process.env)
fs.writeFileSync(marker, '')
const port = Number(/hostfwd=tcp:127\\.0\\.0\\.1:(\\d+)/.exec(args.join(' '))[1])
require('net').createServer().listen(port, '127.0.0.1', () =>
  spawn(program, args, { stdio: 'inherit' }).once('exit', code => process.exit(code)))
`

/** A disk over the guest image of `host`, for a machine that boots it. */
async function bootable(t: TestContext, host: KvmSnapshotHost) {
  const dir = scratch(t, '/var/tmp')
  const [overlayDisk, backingDisk] = [join(dir, 'disk.qcow2'), host.guestImage.path]
  await createOverlayDisk(host.qemuImg, { path: overlayDisk, backing: backingDisk }, t.signal)
  const ramFile = join(dir, 'ram')
  const machine = { mode: 'capture', ramWrites: 'to_file', ramFile, overlayDisk, backingDisk }
  return { dir, machine: machine as Machine }
}

describe('the VM of a server', () => {
  it('ends when the server is killed by SIGKILL', async t => {
    const { child, closed, gone } = await scriptedServer(t)
    child.kill('SIGKILL')
    await closed
    await gone()
  })

  it('ends, and leaves nothing, when the server closes normally or is stopped by a signal', async t => {
    for (const how of ['normally', 'SIGTERM'] as const) {
      const { child, closed, gone, left } = await scriptedServer(t)
      if (how === 'normally') child.stdin?.end()
      else child.kill(how)
      const [code] = await closed
      if (how === 'normally') assert.equal(code, 0)
      await gone()
      assert.deepEqual(left(), [], how)
    }
  })

  it(
    'ends with it on the pinned QEMU too',
    { skip: REQUIRE_KVM ? false : 'KOVO_REQUIRE_KVM_TESTS is not set' },
    async t => {
      const { vm: host } = await provisionedCloningHost(t.signal)
      const { dir, machine } = await bootable(t, host)
      const { child, closed, gone } = await serving(t, dir, host, machine, 256)
      assert.ok(existsSync(machine.ramFile))
      child.kill('SIGKILL')
      await closed
      await gone()
    },
  )
})

it('a VM killed while the guest boots for the first copy sends the run to cold Docker at once', async t => {
  const healthTimeoutMs = 300_000
  const qemu = await scripted(t, { ...HEALTHY, guest: 'mute', healthTimeoutMs }, ['ok'], 'aarch64')
  const { ports } = qemu.input
  const createDisk = "require('fs').writeFileSync(process.argv.at(-1), 'disk')"
  const host = { ...ports.host, qemuImg: { argv: [process.execPath, '-e', createDisk], env: {} } }
  const env = { PATH: process.env.PATH }
  const { run, target } = runOver(
    { ...qemu.input, ports: { ...ports, host, env } },
    captureTemplate,
  )
  const copy = run.clone(target, qemu.signal)
  const early = copy.then(ended => assert.fail(`ended before its VM did: ${JSON.stringify(ended)}`))
  early.catch(() => undefined) // once the VM is killed the copy does end
  while (!qemu.log().includes('dialed')) await Promise.race([early, delay(10)])
  const [pid, ...others] = qemu.running()
  assert.deepEqual(others, [])
  process.kill(Number(pid), 'SIGKILL')
  const noticed = await Promise.race([copy, delay(2_000, 'still waiting', { ref: false })])
  assert.ok(typeof noticed === 'object', 'the copy still waits for a dead VM')
  assert.ok(noticed.kind === 'cold_docker_only', noticed.kind)
  assert.match(noticed.detail, /^VM template capture: .* ended with SIGKILL/)
  qemu.nothingLeft()
  await run.close()
})

describe('a QEMU that is started as a child', () => {
  it(
    'is started again on fresh ports when the pinned one finds a port taken',
    { skip: REQUIRE_KVM ? false : 'KOVO_REQUIRE_KVM_TESTS is not set' },
    async t => {
      const retried = published(t, 'lab.fork.vm_hostfwd_retry')
      const { vm: host } = await provisionedCloningHost(t.signal)
      const { dir, machine } = await bootable(t, host)
      const launcher = [process.execPath, '-e', TAKE_PORT, join(dir, 'taken'), ...host.qemu.argv]
      const scope = new RunScope()
      t.after(() => scope.dispose())
      const custody = { claimArtifact: () => {}, releaseArtifact: () => {} }
      const bases = { scratchBaseDir: dir, socketBaseDir: dir }
      const vm = claimVm(scope, { runId: 'run-a', custody, ...bases }, 'f')
      const { socketDir } = vm
      const { qmp } = await launchVm(scope, {
        host: { ...host, qemu: { ...host.qemu, argv: launcher } },
        ...{ vm, signal: AbortSignal.timeout(20_000), machine: { ...machine, generationId } },
        guest: {
          ...{ shape: { cpus: 1, memoryMiB: 256 }, agentPort: 7000, appPort: 8080 },
          agentKey: Buffer.alloc(32, 9),
        },
        relays: { socketDir, guestForwards: [], endHelpers: async () => {}, close: async () => {} },
      })
      assert.deepEqual(retried, [{ by: 1, attempt: 1 }])
      assert.equal((await qmp.execute('query-status', {})).kind, 'ok')
    },
  )

  it('never blocks on what it prints, and its end is told while a child of it holds its stderr', async t => {
    const dir = scratch(t, '/var/tmp')
    const held = join(dir, 'held')
    writeFileSync(held, '')
    const holder = `setTimeout(() => require('fs').rmSync(${JSON.stringify(held)}, { force: true }), 3000)`
    const chatty = `
const { spawn } = require('child_process')
spawn(process.execPath, ['-e', ${JSON.stringify(holder)}], { stdio: ['ignore', 'ignore', 'inherit'] })
for (let i = 0; i < 40; i += 1) require('fs').writeSync(2, 'x'.repeat(65536))
require('fs').writeSync(2, 'last words')
process.exit(3)`
    const scope = new RunScope()
    t.after(() => scope.dispose())
    const custody = { claimArtifact: () => {}, releaseArtifact: () => {} }
    const bases = { scratchBaseDir: dir, socketBaseDir: dir }
    const vm = claimVm(scope, { runId: 'run-a', custody, ...bases }, 'f')
    const { input } = await scripted(t, HEALTHY)
    const launched = launchVm(scope, {
      host: {
        ...input.ports.host,
        qemu: { argv: [process.execPath, '-e', chatty, '--'], env: {} },
      },
      ...{ vm, guest: input.template.guest, signal: AbortSignal.timeout(20_000) },
      relays: {
        ...{ socketDir: vm.socketDir, guestForwards: [] },
        ...{ endHelpers: async () => {}, close: async () => {} },
      },
      machine: {
        ...{ mode: 'restore', ramWrites: 'private', ramFile: join(dir, 'ram') },
        ...{ overlayDisk: join(dir, 'disk'), backingDisk: join(dir, 'base'), generationId },
      },
    })
    await assert.rejects(launched, (err: Error) => {
      assert.match(err.message, /ended with 3: \[\d+ earlier bytes dropped\] x+last words$/)
      assert.ok(err.message.length < 70_000)
      return true
    })
    assert.ok(existsSync(held), 'told while the child of it runs')
  })
})
