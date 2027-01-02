/**
 * A scripted QEMU for the real clone materializer (`$0`, no Docker, no KVM): a process of its own that daemonizes, serves
 * QMP and the guest agent, and can refuse its first starts the way QEMU does. An aarch64 one has no `vmgenid` device, so
 * its agent reports only the generation id the host sent it, or the one it was captured with.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import type { ForkTarget } from '../../src/server/runtime/lab/lab-fork-coordinator.ts'
import { LabForkRssLedger } from '../../src/server/runtime/lab/lab-fork-memory.ts'
import { RunForkTemplate } from '../../src/server/runtime/lab/lab-fork-snapshot.ts'
import { restoreClone } from '../../src/server/runtime/lab/vm/vm-clone-materializer.ts'
import { openSealedVm } from '../../src/server/runtime/lab/vm/vm-clone-relays.ts'
import type { VmGuestEngine } from '../../src/server/runtime/lab/vm/vm-guest-engine.ts'
import { kvmGuestShape, topologyDigestOf } from '../../src/server/runtime/lab/vm/vm-machine-spec.ts'
import {
  createCaptureRam,
  prepareTemplateDir,
  sealTemplate,
  templateFiles,
} from '../../src/server/runtime/lab/vm/vm-template-store.ts'
import type { VmArch } from '../../src/server/runtime/lab/sandbox-rule-vm.ts'
import { testS0State } from './fork-db-ports.ts'

const launcher = { argv: [], env: {} }
export const VM_HOST = {
  kind: 'kvm_snapshot' as const,
  ...{ qemu: launcher, qemuImg: launcher, socat: launcher },
  ...{ arch: 'x86_64' as const, firmwareDir: '/fw' },
  guestImage: {
    ...{ path: '/guest.qcow2', sha256: 'a'.repeat(64) },
    boot: { kind: 'boot_sector' as const },
  },
}

/** An aarch64 host's guest image, its files under `dir`, and the kernel that boots it. */
function aarch64GuestImage(dir: string) {
  const file = (name: string) => {
    const path = join(dir, name)
    writeFileSync(path, name)
    return { path, sha256: createHash('sha256').update(name).digest('hex') }
  }
  const [disk, kernel, initrd] = [file('guest.qcow2'), file('guest.vmlinuz'), file('guest.initrd')]
  const kernelAppend = 'console=ttyAMA0 root=/dev/vda init=/guest-init'
  const boot = {
    ...{ kind: 'direct_kernel' as const, kernelSha256: kernel.sha256, initrdSha256: initrd.sha256 },
    directKernel: { kernelPath: kernel.path, initrdPath: initrd.path, kernelAppend },
  }
  return { ...disk, boot }
}

export function scratch(t: TestContext, base = tmpdir()): string {
  const dir = mkdtempSync(join(base, 'kml-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** What the scripted QEMU does with the n-th `cont`. */
export type Cont =
  | 'ok'
  | 'drop_untaken'
  | 'drop_taken'
  | 'garbage'
  | 'refuse'
  | 'die'
  | 'drop_and_shut_down'

/**
 * How the scripted machine behaves besides its `cont`s; `mute` takes connections and never writes. One that
 * `refuses_generation` drops the host's id as a guest whose kernel did not reseed does, `ignores_generation` only says ok.
 */
export interface Machine {
  readonly guest:
    | 'answers'
    | 'slow'
    | 'mute'
    | 'mute_after_clock'
    | 'refuses_generation'
    | 'ignores_generation'
  readonly load: 'done' | 'slow' | 'stuck'
  readonly healthTimeoutMs: number
  /** Why the n-th start ends with 1 instead of serving; `<port>` stands for its first `hostfwd` port. */
  readonly refusals: readonly string[]
}
export const HEALTHY: Machine = {
  guest: 'answers',
  load: 'done',
  healthTimeoutMs: 20_000,
  refusals: [],
}

/**
 * `node fake.cjs <plan> <QEMU argv>`: starts itself again detached, as `-daemonize`, and exits once that one serves. That
 * one ends with its plan or its test at the latest: where the product cannot end it (no `/proc`), or its test was killed.
 */
const FAKE_QEMU = `
const fs = require('fs'), net = require('net'), { spawn } = require('child_process')
const { createHmac, randomBytes } = require('crypto')
const [planFile, ...argv] = process.argv.slice(2)
const plan = JSON.parse(fs.readFileSync(planFile, 'utf8'))
const after = flag => argv[argv.indexOf(flag) + 1]
const pidfile = after('-pidfile')
if (!process.env.FAKE_SERVES) {
  const netdev = after('-netdev')
  const starts = plan.log + '.starts'
  const nth = fs.existsSync(starts) ? fs.readFileSync(starts, 'utf8').trim().split('\\n').length : 0
  fs.appendFileSync(starts, JSON.stringify({ argv, netdev, stalePidfile: fs.existsSync(pidfile) }) + '\\n')
  if (nth < plan.refusals.length) {
    const port = /hostfwd=tcp:127\\.0\\.0\\.1:(\\d+)/.exec(netdev)[1]
    fs.writeFileSync(pidfile, '1')
    fs.writeSync(2, 'qemu-system-x86_64: -netdev ' + netdev + ': ' + plan.refusals[nth].replace('<port>', port) + '\\n')
    process.exit(1)
  }
  const child = spawn(process.execPath, process.argv.slice(1), {
    detached: true, stdio: ['ignore', 'ignore', 'ignore', 'ipc'], env: { FAKE_SERVES: '1' },
  })
  child.once('message', () => process.exit(0))
  child.once('exit', () => process.exit(1))
} else {
  setInterval(() => {
    try { fs.accessSync(planFile); process.kill(plan.testPid, 0) } catch { process.exit(0) }
  }, 500)
  let state = argv.includes('-incoming') ? 'inmigrate' : 'running', conts = 0, loaded = plan.load === 'done'
  const device = argv.find(a => a.startsWith('vmgenid,guid='))
  let generation = device ? device.slice(13) : argv.includes('-incoming') ? plan.templateGenId : null
  const log = line => fs.appendFileSync(plan.log, line + '\\n')
  const lines = (socket, onLine) => {
    let buffer = ''
    socket.on('error', () => socket.destroy())
    socket.on('data', chunk => {
      buffer += chunk
      for (let nl; (nl = buffer.indexOf('\\n')) >= 0; ) {
        const line = buffer.slice(0, nl)
        buffer = buffer.slice(nl + 1)
        onLine(JSON.parse(line))
      }
    })
  }
  const qmp = net.createServer(socket => {
    log('connect')
    socket.write('{"QMP":{}}\\n')
    lines(socket, ({ execute, arguments: args, id }) => {
      const reply = value => socket.write(JSON.stringify({ ...value, id }) + '\\n')
      if (execute === 'migrate-incoming') state = 'paused'
      if (execute === 'migrate-incoming' && plan.load === 'slow') setTimeout(() => {
        loaded = true
        const timestamp = { seconds: 1, microseconds: 0 }
        socket.write(JSON.stringify({ event: 'MIGRATION', data: { status: 'completed' }, timestamp }) + '\\n')
      }, 300)
      if (execute === 'stop') state = 'paused'
      if (execute === 'migrate') {
        fs.writeFileSync(args.uri.slice('file:'.length), 'vmstate')
        reply({ return: {} })
        const timestamp = { seconds: 1, microseconds: 0 }
        return socket.write(JSON.stringify({ event: 'MIGRATION', data: { status: 'completed' }, timestamp }) + '\\n')
      }
      if (execute === 'quit') return socket.write(JSON.stringify({ return: {}, id }) + '\\n', () => process.exit(0))
      if (execute === 'query-migrate') return reply({ return: { status: loaded ? 'completed' : 'active' } })
      if (execute === 'query-status') return reply({ return: { status: state } })
      if (execute !== 'cont') return reply({ return: {} })
      const how = plan.conts[conts++]
      log('cont ' + how)
      switch (how) {
        case 'ok': state = 'running'; return reply({ return: {} })
        case 'drop_taken': state = 'running'; return socket.destroy()
        case 'drop_untaken': return socket.destroy()
        case 'drop_and_shut_down': state = 'shutdown'; return socket.destroy()
        case 'garbage': state = 'running'; return socket.write('{"return":\\n')
        case 'refuse': return reply({ error: { class: 'GenericError', desc: 'no' } })
        case 'die': return process.exit(1)
      }
    })
  })
  const agent = net.createServer(socket => {
    if (plan.guest === 'mute') return void log('dialed')
    const challenge = randomBytes(16).toString('hex')
    const send = (...parts) => {
      const length = Buffer.alloc(4), raw = Buffer.concat(parts)
      length.writeUInt32BE(raw.length)
      socket.write(Buffer.concat([length, raw]))
    }
    send(Buffer.from(JSON.stringify({ v: 2, challenge })))
    let held = Buffer.alloc(0)
    socket.on('error', () => socket.destroy())
    socket.on('data', chunk => {
      held = Buffer.concat([held, chunk])
      if (held.length < 4 || held.length < 4 + held.readUInt32BE()) return
      const body = held.toString('utf8', 36, 4 + held.readUInt32BE())
      held = Buffer.alloc(0)
      const { op, nonce, realtimeNs, generationId } = JSON.parse(body)
      log(op + ' ' + state)
      if (plan.guest === 'mute_after_clock' && op !== 'clock_step') return
      if (op === 'generation_reset') {
        if (plan.guest === 'refuses_generation') return socket.destroy()
        if (plan.guest !== 'ignores_generation') generation = generationId
      }
      if (op === 'vmgenid_read' && generation === null) return socket.destroy()
      const facts = {
        clock_step: { realtimeNs },
        clock_read: { realtimeNs: String(Date.now()) + '000000' },
        vmgenid_read: { generationId: generation },
      }
      const answer = JSON.stringify({ ok: true, ...facts[op] })
      const parts = ['kovo-vm-guest/1', 'reply', challenge, nonce, answer]
      const mac = createHmac('sha256', Buffer.from(plan.key, 'hex')).update(JSON.stringify(parts)).digest()
      setTimeout(() => send(mac, Buffer.from(answer)), plan.guest === 'slow' ? 300 : 0)
    })
  })
  const [agentPort] = after('-netdev').split(',').filter(o => o.startsWith('hostfwd='))
  qmp.listen(after('-qmp').slice('unix:'.length).split(',')[0], () =>
    agent.listen(Number(agentPort.split(':')[2].split('-')[0]), '127.0.0.1', () => {
      fs.writeFileSync(pidfile, String(process.pid))
      process.send('serving')
      process.disconnect()
    }))
}
`

/** A sealed template on the scripted QEMU, and what a clone of it leaves on the host. */
export async function scripted(
  t: TestContext,
  machine: Machine,
  conts: readonly Cont[] = ['ok'],
  arch: VmArch = 'x86_64',
) {
  const [base, tools] = [scratch(t, '/var/tmp'), scratch(t, '/var/tmp')]
  const dir = scratch(t, '/var/tmp')
  const signal = AbortSignal.timeout(20_000)
  const key = Buffer.alloc(32, 9)
  const guest = {
    shape: kvmGuestShape(arch, { cpus: 1, memoryMiB: 1 }),
    ...{ agentPort: 7000, appPort: 8080, agentKey: key },
  }
  await prepareTemplateDir(dir, process.env, signal)
  await createCaptureRam(dir, guest.shape.memoryMiB)
  writeFileSync(templateFiles(dir).disk, 'disk')
  writeFileSync(templateFiles(dir).vmstate, 'vmstate')
  const binding = { s0Epoch: 'epoch-1', s0State: testS0State('digest-1') }
  const topologyDigest = topologyDigestOf(guest.shape)
  const ids = { templateId: 't1', templateGenId: randomUUID() }
  const template = await sealTemplate(dir, { ...ids, ...binding, topologyDigest }, guest, signal)

  const [fake, plan, log] = ['fake.cjs', 'plan.json', 'log'].map(f => join(tools, f)) as [
    ...[string, string, string],
  ]
  writeFileSync(fake, FAKE_QEMU)
  const { templateGenId } = ids
  writeFileSync(
    plan,
    JSON.stringify({
      ...{ ...machine, conts, log, key: key.toString('hex'), templateGenId },
      testPid: process.pid,
    }),
  )
  const held = new Set<unknown>()
  const loader = `/opt/lib/ld-musl-${arch}.so.1`
  const image = arch === 'aarch64' ? aarch64GuestImage(tools) : VM_HOST.guestImage
  const input = {
    ...{ template, binding, signal, forkId: 'f1' },
    target: { healthTimeoutMs: machine.healthTimeoutMs },
    ports: {
      ...{ runId: 'run-cont', scratchBaseDir: base, socketBaseDir: base, env: {} },
      host: {
        ...VM_HOST,
        ...{ arch, guestImage: image },
        qemu: { argv: [process.execPath, fake, plan], env: {} },
        qemuImg: { argv: [process.execPath, '-e', ''], env: {} },
        socat: { argv: [loader, '--library-path', '/opt/lib', '/opt/bin/socat'], env: {} },
      },
      custody: {
        claimArtifact: (_run: string, vm: unknown) => void held.add(vm),
        releaseArtifact: (_run: string, vm: unknown) => void held.delete(vm),
      },
      openRelays: (vm: { readonly socketBaseDir: string }) =>
        openSealedVm({ socketBaseDir: vm.socketBaseDir }),
    },
  }
  const running = (): string[] =>
    readdirSync('/proc').filter(pid => {
      try {
        return Number(pid) > 0 && readFileSync(`/proc/${pid}/cmdline`, 'utf8').includes(base)
      } catch {
        return false
      }
    })
  const nothingLeft = (): void => {
    assert.deepEqual(running(), [], 'no process')
    assert.deepEqual(readdirSync(base), [], 'no overlay, no socket')
    assert.equal(held.size, 0, 'no claim')
  }
  const lines = (): string[] => readFileSync(log, 'utf8').trim().split('\n')
  /** The argv and `-netdev` of every start, and whether a pidfile lay in its way. */
  const starts = (): { argv: string[]; netdev: string; stalePidfile: boolean }[] =>
    existsSync(`${log}.starts`)
      ? readFileSync(`${log}.starts`, 'utf8')
          .trim()
          .split('\n')
          .map(line => JSON.parse(line))
      : []
  return { input, signal, running, nothingLeft, starts, log: lines }
}

/** One paused clone of it. */
export async function paused(t: TestContext, machine: Machine, ...conts: Cont[]) {
  const qemu = await scripted(t, machine, conts)
  const restored = await restoreClone(qemu.input)
  assert.ok(restored.kind === 'restored', JSON.stringify(restored))
  const { clone } = restored
  t.after(() => clone.dispose())
  assert.equal(qemu.running().length, 1)
  return { ...qemu, clone }
}

/** The real `RunForkTemplate` of a run whose sealed template is {@link scripted}'s; every clone is the real materializer's. */
export function runOver(input: Awaited<ReturnType<typeof scripted>>['input']) {
  const { ports, template, binding } = input
  const run = new RunForkTemplate({
    ...{ runId: ports.runId, s0EpochOf: () => binding.s0Epoch, s0State: binding.s0State },
    custody: {
      ...{ ...ports.custody, stateDir: '/nonexistent' },
      ownerExtraLabels: () => assert.fail('no container'),
      removeContainerOutcome: () => assert.fail('no container'),
    },
    rss: new LabForkRssLedger(() => {}),
    engine: {
      restore: restoreClone,
      // The template is sealed already: of the capture only the started stack is needed, not its digest.
      capture: async ({ bringUpS0, signal }) => {
        await bringUpS0({} as VmGuestEngine, signal, new Map()).catch(() => undefined)
        return { kind: 'captured', template, dispose: async () => {} }
      },
    },
    eligibility: {
      ...{ kind: 'eligible', key: { id: 'app-a' } },
      plan: {
        ...{ kind: 'kvm_snapshot', relayed: { kind: 'none' }, ...ports },
        pod: {
          ...{ guest: template.guest, backend: 'sqlite_s0', images: [], cachedImages: [] },
          start: async () => ({
            containers: ['guest-app'],
            witness: { kind: 'mounted', netnsPids: [42] },
            sql: {
              kind: 'sql',
              connections: [{ engine: 'sqlite', container: 'guest-app', file: '/db.sqlite' }],
              gaps: [],
            },
            journals: [],
          }),
        },
      },
    },
  })
  const target = {
    originBase: { scheme: 'http', host: '127.0.0.1', bind: '127.0.0.1' },
    healthTimeoutMs: input.target.healthTimeoutMs,
  } as ForkTarget
  return { run, target }
}
