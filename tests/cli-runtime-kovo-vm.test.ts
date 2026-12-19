/**
 * The Linux Kovo VM as a sandbox runtime (`packages/cli/src/runtime/linux-vm-runtime.mjs`) and the Linux runtime
 * dispatch (`runtime/index.mjs`): install progress, the Ready engine the stack drives, reboot restarts, the native
 * fallback advice and an uninstall that removes the VM. Hermetic: every VM / artifact / client port is a recorded
 * fake; the dispatch test only touches a temp home.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const { createVmRuntime, VM_ENGINE } = await load('src/runtime/linux-vm-runtime.mjs')
const { runtimeFor } = await load('src/runtime/index.mjs')
const setupState = await load('src/setup-state.mjs')

const HOME = '/home/alice'
const MB = 1024 * 1024
const ARTIFACTS = {
  kind: 'ready',
  qemu: { argv: ['ld-musl', 'qemu'], env: {} },
  qemuImg: { argv: ['ld-musl', 'qemu-img'], env: {} },
  baseImage: 'img',
  firmware: 'fw',
}

function fakes(status: string) {
  const calls: string[] = []
  const notices: { label: string; step: number; total: number }[] = []
  const ports: Record<string, (...args: any[]) => any> = {
    vmStatus: async () => ({ kind: status }),
    startVm: async (
      _ctx: unknown,
      artifacts: unknown,
      opts: { cpus: number; onProgress: (m: string) => void },
    ) => {
      assert.equal(artifacts, ARTIFACTS)
      assert.equal(opts.cpus, 2)
      calls.push('startVm')
      opts.onProgress('Booting and provisioning the Kovo VM (first boot).')
      return {
        kind: 'running',
        dockerHost: `unix://${HOME}/.kovo/run/docker.sock`,
        qmpSocket: 'q',
        pid: 42,
      }
    },
    stopVm: async () => {
      calls.push('stopVm')
      return { kind: 'stopped', how: 'powerdown' }
    },
    removeVm: async () => {
      calls.push('removeVm')
      return { kind: 'removed', removed: [`${HOME}/.kovo/vm`] }
    },
    forwardPort: async (_ctx: unknown, f: { hostPort: number; guestPort: number }) => {
      calls.push(`forward:${f.hostPort}->${f.guestPort}`)
      return { kind: 'ok' }
    },
    ensureVmArtifacts: async (
      _ctx: unknown,
      opts: { kovoHome: string; onProgress: (e: object) => void },
    ) => {
      assert.equal(opts.kovoHome, `${HOME}/.kovo`)
      calls.push('artifacts')
      // Chunk-level events: only whole-percent changes reach the job file.
      for (const bytes of [0, 1, 2, 90 * MB, 180 * MB])
        opts.onProgress({
          step: 'download',
          file: 'f',
          bytes,
          totalBytes: 1,
          overallBytes: bytes,
          overallTotalBytes: 180 * MB,
        })
      opts.onProgress({ step: 'ready', overallTotalBytes: 180 * MB })
      return ARTIFACTS
    },
    clientsInstalled: async () => status !== 'absent',
    installClients: async () => {
      calls.push('clients')
    },
    net: () => ({}),
    size: () => ({ cpus: 2, memoryMb: 4096, diskGb: 64 }),
  }
  const host = {
    homedir: HOME,
    exec: async () => assert.fail('no process'),
    fetch: async () => assert.fail('no network'),
    fs: {},
    env: {},
    sleep: async () => {},
    log: () => {},
    interactive: false,
    notice: (event: { kind: string; label: string; step: number; total: number }) => {
      assert.equal(event.kind, 'progress')
      notices.push({ label: event.label, step: event.step, total: event.total })
    },
  }
  return { calls, notices, ports, host }
}

test('first install downloads the VM, installs the client tools, boots it and drives its forwarded socket', async () => {
  const f = fakes('absent')
  const vm = createVmRuntime(f.ports)
  const ready = await vm.install(f.host)
  assert.equal(ready.kind, 'ready')
  assert.equal(ready.engine, VM_ENGINE)
  assert.equal(ready.dockerHost, `unix://${HOME}/.kovo/run/docker.sock`)
  assert.deepEqual(ready.dockerArgv(['info']), [`${HOME}/.kovo/runtime/docker/bin/docker`, 'info'])
  assert.deepEqual(ready.composeArgv(['up']), [
    'env',
    `DOCKER_CONFIG=${HOME}/.kovo/runtime/docker`,
    `${HOME}/.kovo/runtime/docker/cli-plugins/docker-compose`,
    'up',
  ])
  assert.deepEqual(f.calls, ['artifacts', 'clients', 'startVm'])
  assert.deepEqual(
    f.notices.map(n => `${n.step}/${n.total} ${n.label}`),
    [
      '1/3 downloading the Kovo VM',
      '1/3 downloading the Kovo VM (0 of 180 MB)',
      '1/3 downloading the Kovo VM (90 of 180 MB)',
      '1/3 downloading the Kovo VM (180 of 180 MB)',
      '2/3 installing the Docker client tools',
      '3/3 booting and provisioning the Kovo VM (first boot)',
    ],
  )
  assert.deepEqual(await ready.publish({ hostPort: 8000, guestPort: 8000 }), { kind: 'ok' })
  assert.equal(f.calls.at(-1), 'forward:8000->8000')
})

test('a VM that cannot start is blocked with its own fix plus the native Docker alternative', async () => {
  const f = fakes('absent')
  f.ports.startVm = async () => ({
    kind: 'failed',
    reason: 'QEMU did not start: boom',
    remediation: [{ title: 'Retry', command: 'kovo setup --json' }],
  })
  const result = await createVmRuntime(f.ports).install(f.host)
  assert.equal(result.kind, 'blocked')
  assert.equal(result.reason, 'QEMU did not start: boom')
  assert.deepEqual(
    result.remediation.map((r: { command: string }) => r.command),
    ['kovo setup --json', 'kovo setup --runtime native --json'],
  )
  const clientsFail = fakes('absent')
  clientsFail.ports.installClients = async () => {
    throw new Error('download failed: HTTP 503')
  }
  const blocked = await createVmRuntime(clientsFail.ports).install(clientsFail.host)
  assert.equal(blocked.kind, 'blocked')
  assert.match(blocked.reason, /Docker client tools failed: download failed: HTTP 503/)
})

test('after a host reboot ensureRunning boots the stopped VM again; an uninstalled VM asks for setup', async () => {
  const stopped = fakes('stopped')
  const ready = await createVmRuntime(stopped.ports).ensureRunning(stopped.host)
  assert.equal(ready.kind, 'ready')
  assert.deepEqual(stopped.calls, ['artifacts', 'startVm'], 'no client reinstall, one boot')
  const absent = fakes('absent')
  const missing = await createVmRuntime(absent.ports).ensureRunning(absent.host)
  assert.equal(missing.kind, 'missing')
  assert.match(missing.plan, /download QEMU and an Alpine Linux guest/)
  assert.deepEqual(absent.calls, [])
  assert.deepEqual(await createVmRuntime(absent.ports).remove(absent.host), {
    kind: 'removed',
    removed: [],
  })
  assert.deepEqual(await createVmRuntime(absent.ports).stop(absent.host), {
    kind: 'stopped',
    how: 'not_running',
  })
  assert.deepEqual(absent.calls, [], 'nothing to stop or remove')
})

function linuxHome(t: TestContext) {
  const user = mkdtempSync(join(tmpdir(), 'kovo-vm-dispatch-'))
  t.after(() => rmSync(user, { recursive: true, force: true }))
  const runs: string[] = []
  const ctx = {
    platform: 'linux',
    homedir: user,
    cwd: user,
    env: {},
    now: () => 0,
    sleep: async () => {},
    err: () => {},
    runner: async (cmd: string, args: string[]) => {
      runs.push(`${cmd} ${args.join(' ')}`)
      return { code: 1, stdout: '', stderr: 'not mocked' }
    },
  }
  return { user, ctx, runs }
}

test('Linux dispatch follows the recorded selection, and uninstall --purge removes a stopped VM and its files', async t => {
  const { user, ctx, runs } = linuxHome(t)
  const kovo = join(user, '.kovo')
  const selected = setupState.selectRuntime(setupState.initialSetupState(0), 'vm', {
    kind: 'kvm',
  }).state
  setupState.saveSetupState(kovo, selected)
  mkdirSync(join(kovo, 'vm'), { recursive: true })
  writeFileSync(join(kovo, 'vm', 'disk.qcow2'), 'qcow2')
  const detected = await runtimeFor(ctx, false).detect()
  assert.deepEqual(detected, {
    kind: 'missing',
    plan: 'The Kovo VM is stopped; Kovo will start it.',
  })
  const cleaned = await runtimeFor(ctx, false).cleanup({ purge: true })
  assert.equal(cleaned.kind, 'cleaned')
  assert.ok(cleaned.removed.includes(join(kovo, 'vm')))
  assert.equal(existsSync(join(kovo, 'vm')), false)
  assert.ok(!runs.some(r => r.startsWith('ssh')), 'a stopped VM needs no ssh or QMP')
})
