/**
 * A clone whose loopback port another process takes before QEMU binds it (`$0`, no Docker, no KVM: a scripted QEMU):
 * the start is repeated on fresh ports, every other refusal ends it at once with QEMU's own words first, and no process
 * of the VM outlives the sockets it uses, in teardown or in crash recovery.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { Server } from 'node:net'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import { HOSTFWD_BIND_MAX_ATTEMPTS } from '../src/server/run-safety-budgets.ts'
import { restoreClone } from '../src/server/runtime/lab/vm/vm-clone-materializer.ts'
import { openSealedVm } from '../src/server/runtime/lab/vm/vm-clone-relays.ts'
import { launchVm } from '../src/server/runtime/lab/vm/vm-guest-engine.ts'
import type { VmProcessTable } from '../src/server/runtime/sandbox/container-supervisor-contract.ts'
import { reapVms } from '../src/server/runtime/sandbox/container-supervisor-vm-reap.ts'
import { HEALTHY, VM_HOST, scratch, scripted } from './helpers/scripted-qemu.ts'
import { published } from './helpers/vm-host-artifacts.ts'

const RETRIES = 'lab.fork.vm_hostfwd_retry'
const TAKEN = "Could not set up host forwarding rule 'tcp:127.0.0.1:<port>-:7000'"
const BAD_GUESTFWD =
  "Conflicting/invalid host:port in guest forwarding rule 'tcp:10.0.2.100:8089-cmd:socat'"

const hostPorts = (netdev: string): number[] =>
  [...netdev.matchAll(/hostfwd=tcp:127\.0\.0\.1:(\d+)-/g)].map(m => Number(m[1]))

/** The scripted QEMU refusing its first starts, for a clone with one relay; `closing` runs as its relays close. */
async function refusing(t: TestContext, refusals: readonly string[], closing = () => {}) {
  const qemu = await scripted(t, { ...HEALTHY, refusals })
  const openRelays = async (vm: { readonly socketBaseDir: string }) => {
    const sealed = await openSealedVm(vm)
    const socketPath = join(sealed.socketDir, 'egress.sock')
    const close = async (): Promise<void> => {
      closing()
      await sealed.close()
    }
    const guestForwards = [{ guestIp: '10.0.2.100', guestPort: 8089, socketPath }]
    return { ...sealed, guestForwards, close }
  }
  return { ...qemu, input: { ...qemu.input, ports: { ...qemu.input.ports, openRelays } } }
}

describe('a loopback port taken before QEMU binds it', () => {
  it('is replaced: the third start serves the clone on fresh ports', async t => {
    const retried = published(t, RETRIES)
    const { input, starts, nothingLeft } = await refusing(t, [TAKEN, TAKEN])
    const restored = await restoreClone(input)
    assert.ok(restored.kind === 'restored', JSON.stringify(restored))
    t.after(() => restored.clone.dispose())
    assert.deepEqual(retried, [
      { by: 1, attempt: 1 },
      { by: 1, attempt: 2 },
    ])
    const seen = starts()
    assert.equal(seen.length, 3)
    assert.ok(seen.every(({ netdev }) => netdev.includes('guestfwd=tcp:10.0.2.100:8089-cmd:')))
    assert.ok(seen.every(({ stalePidfile }) => !stalePidfile))
    assert.equal(new Set(seen.map(({ netdev }) => netdev)).size, 3, 'every start has its own ports')
    await restored.clone.dispose()
    nothingLeft()
  })

  it('ends the start once every attempt lost a port', async t => {
    const retried = published(t, RETRIES)
    const refusals = Array.from({ length: HOSTFWD_BIND_MAX_ATTEMPTS }, () => TAKEN)
    const { input, starts, nothingLeft } = await refusing(t, refusals)
    const restored = await restoreClone(input)
    assert.ok(restored.kind === 'cold_docker_only', JSON.stringify(restored))
    assert.match(restored.detail, /^VM clone restore: Could not set up host forwarding rule 'tcp:/)
    assert.equal(starts().length, HOSTFWD_BIND_MAX_ATTEMPTS)
    assert.equal(retried.length, HOSTFWD_BIND_MAX_ATTEMPTS - 1)
    nothingLeft()
  })
})

it('any other refusal ends the first start, with its reason ahead of the echoed option', async t => {
  const retried = published(t, RETRIES)
  const { input, starts, nothingLeft } = await refusing(t, [BAD_GUESTFWD])
  const restored = await restoreClone(input)
  assert.ok(restored.kind === 'cold_docker_only', JSON.stringify(restored))
  assert.ok(restored.detail.startsWith(`VM clone restore: ${BAD_GUESTFWD} (`), restored.detail)
  assert.match(restored.detail, /ended with 1: qemu-system-x86_64: -netdev user,/)
  assert.equal(starts().length, 1)
  assert.deepEqual(retried, [])
  nothingLeft()
})

it('no process of a clone outlives the relay sockets it uses', async t => {
  const atClose: number[] = []
  const qemu = await refusing(t, [], () => void atClose.push(qemu.running().length))
  const restored = await restoreClone(qemu.input)
  assert.ok(restored.kind === 'restored', JSON.stringify(restored))
  assert.equal(qemu.running().length, 1)
  await restored.clone.dispose()
  assert.deepEqual(atClose, [0])
  qemu.nothingLeft()
})

describe('ports of starts that are still in flight', () => {
  /** Starts of a QEMU that only notes its `-netdev` in `noted`, then ends once `release` exists. */
  function heldStarts(t: TestContext) {
    const dir = scratch(t, '/var/tmp')
    const [noted, release] = [join(dir, 'noted'), join(dir, 'release')]
    mkdirSync(noted)
    const script = join(dir, 'held.cjs')
    writeFileSync(
      script,
      `const fs = require('fs')
const [noted, release, ...argv] = process.argv.slice(2)
fs.writeFileSync(noted + '/' + process.pid + '.tmp', argv[argv.indexOf('-netdev') + 1])
fs.renameSync(noted + '/' + process.pid + '.tmp', noted + '/' + process.pid)
setInterval(() => fs.existsSync(release) && process.exit(1), 10)
`,
    )
    const [loader, signal] = ['/opt/lib/ld-musl-x86_64.so.1', AbortSignal.timeout(20_000)]
    const start = async (n: number): Promise<void> => {
      await using scope = new RunScope()
      const [overlayDir, socketDir] = [join(dir, `overlay-${n}`), join(dir, `sock-${n}`)]
      const machine = { mode: 'restore', ramWrites: 'private' } as const
      await launchVm(scope, {
        host: {
          ...VM_HOST,
          qemu: { argv: [process.execPath, script, noted, release], env: {} },
          socat: { argv: [loader, '--library-path', '/opt/lib', '/opt/bin/socat'], env: {} },
        },
        vm: { kind: 'vm_clone', vmToken: `token-${n}-${dir}`, scope: 'f', overlayDir, socketDir },
        guest: {
          ...{ shape: { cpus: 1, memoryMiB: 1 }, agentPort: 7000, appPort: 8080 },
          agentKey: Buffer.alloc(32, 9),
        },
        relays: { socketDir, guestForwards: [], endHelpers: async () => {}, close: async () => {} },
        machine: {
          ...{ ...machine, ramFile: join(dir, 'ram'), overlayDisk: join(overlayDir, 'disk') },
          backingDisk: join(dir, 'disk'),
          generationId: '00000000-0000-4000-8000-000000000000',
        },
        signal,
      })
    }
    const inFlight = async (count: number): Promise<number[]> => {
      for (;;) {
        signal.throwIfAborted()
        const files = readdirSync(noted).filter(name => !name.endsWith('.tmp'))
        if (files.length === count)
          return files.flatMap(name => hostPorts(readFileSync(join(noted, name), 'utf8')))
        await new Promise(resolve => setTimeout(resolve, 10))
      }
    }
    return { start, inFlight, end: () => writeFileSync(release, '') }
  }

  it('are distinct across ten concurrent starts', async t => {
    const { start, inFlight, end } = heldStarts(t)
    const all = Promise.allSettled(Array.from({ length: 10 }, (_, n) => start(n)))
    const ports = await inFlight(10)
    end()
    assert.ok((await all).every(({ status }) => status === 'rejected'))
    assert.equal(ports.length, 20)
    assert.equal(new Set(ports).size, 20)
  })

  it('are skipped when the kernel offers them again', async t => {
    const { start, inFlight, end } = heldStarts(t)
    const first = Promise.allSettled([start(0)])
    const leased = await inFlight(1)
    // The held QEMU never binds, so its ports are free: offer them to the next start first.
    const offers = [...leased]
    const listen = Server.prototype.listen as (...args: unknown[]) => Server
    t.mock.method(
      Server.prototype,
      'listen',
      function (this: Server, port: unknown, ...rest: unknown[]) {
        return listen.call(this, port === 0 ? (offers.shift() ?? 0) : port, ...rest)
      },
    )
    const second = Promise.allSettled([start(1)])
    const ports = await inFlight(2)
    end()
    await Promise.all([first, second])
    assert.deepEqual(offers, [], 'both were offered')
    assert.equal(new Set(ports).size, 4)
  })
})

it('crash recovery kills a relay that carries only the socket directory', t => {
  const root = scratch(t)
  const [overlayDir, socketDir] = ['overlay', 'sock'].map(name => {
    const dir = join(root, `kovo-lab-vm-${name}`)
    mkdirSync(dir)
    return dir
  }) as [string, string]
  const cmdlines = new Map([
    [500, `socat - UNIX-CONNECT:${socketDir}/s/egress.sock`],
    [501, 'socat - UNIX-CONNECT:/run/other/egress.sock'],
  ])
  const killed: number[] = []
  const table: VmProcessTable = {
    pids: () => [...cmdlines.keys()],
    cmdline: pid => cmdlines.get(pid) ?? '',
    identity: pid =>
      cmdlines.has(pid) ? { pidNs: 'pid:[7]', startTicks: '5', pgid: pid, exited: false } : null,
    killGroup: pgid => {
      assert.ok(existsSync(socketDir), 'no dir goes before its process')
      killed.push(pgid)
      cmdlines.delete(pgid)
    },
  }
  const clone = { vmToken: 'ab'.repeat(16), overlayDir, socketDir, pidNs: 'pid:[7]' }
  const vms = { vmTemplates: [], vmClones: [clone] }
  const pass = reapVms('run-a', vms, table, 'pid:[7]', Date.now() + 5_000)
  let step = pass.next()
  while (!step.done) step = pass.next()
  assert.deepEqual(killed, [500])
  assert.deepEqual(step.value, { vmTemplates: [], vmClones: [], dirsRemoved: 2 })
})
