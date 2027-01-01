/**
 * Pre-spawn snapshot-VM custody: a clone or template is named in the run's crash record before any pid exists, and every
 * supervisor path (claim, release, boot, stop, exit pass, recovery) either proves its processes gone and removes its dirs
 * or keeps the record. Real detached processes stand in for the VMs; a fake process table drives the pid-reuse races.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { EventEmitter, once } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import type { Server } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import type {
  RunArtifact,
  VmProcessIdentity,
  VmProcessTable,
} from '../src/server/runtime/sandbox/container-supervisor-contract.ts'
import {
  PROC_VM_PROCESSES,
  killVmGroup,
} from '../src/server/runtime/sandbox/container-supervisor-vm-reap.ts'
import {
  ContainerSupervisor,
  labRunRecordPath,
} from '../src/server/runtime/sandbox/container-supervisor.ts'
import type { SupervisedTargetState } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { readLabRunRecord } from './helpers/lab-run-record.ts'

const SUPERVISOR = new URL('../src/server/runtime/sandbox/container-supervisor.ts', import.meta.url)
  .href
const RUN = 'run-vm-a'
const NS = 'pid:[7]'

type Clone = Extract<RunArtifact, { kind: 'vm_clone' }>
type Template = Extract<RunArtifact, { kind: 'vm_template' }>

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-vm-crash-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function vmDir(root: string, name: string): string {
  const dir = join(root, `kovo-lab-vm-${name}`)
  mkdirSync(dir)
  writeFileSync(join(dir, 'disk'), 'x')
  return dir
}

function cloneIn(root: string, name: string, scope = 'fork'): Clone {
  const overlayDir = vmDir(root, `${name}-overlay`)
  const socketDir = vmDir(root, `${name}-sock`)
  const vmToken = randomBytes(16).toString('hex')
  return { kind: 'vm_clone', vmToken, overlayDir, socketDir, scope }
}

const templateIn = (root: string, scope = 'fork'): Template => ({
  kind: 'vm_template',
  templateDir: vmDir(root, 'template'),
  scope,
})

/** A process table of scripted processes; `killed` lists the signalled groups. */
function fakeTable() {
  const procs = new Map<number, VmProcessIdentity & { cmdline: string }>()
  const killed: number[] = []
  const table: VmProcessTable = {
    pids: () => [...procs.keys()],
    cmdline: pid => procs.get(pid)?.cmdline ?? '',
    identity: pid => procs.get(pid) ?? null,
    killGroup: pgid => {
      killed.push(pgid)
      for (const [pid, p] of procs) if (p.pgid === pgid) procs.delete(pid)
    },
  }
  const run = (pid: number, cmdline: string, over: Partial<VmProcessIdentity> = {}) =>
    procs.set(pid, { cmdline, pidNs: NS, startTicks: '50', pgid: pid, exited: false, ...over })
  return { procs, killed, table, run }
}

function harness(t: TestContext) {
  t.mock.method(console, 'warn', () => undefined)
  const root = scratch(t)
  const stateDir = join(root, 'state')
  const fake = fakeTable()
  const supervisor = (ownerPid: number, vmProcesses = fake.table, ownerPidNs = NS) =>
    new ContainerSupervisor({
      docker: async () => '',
      stateDir,
      env: {},
      ownerPid,
      ownerPidNs,
      ownerStartTime: '1',
      isPidAlive: () => false,
      vmProcesses,
      foreignOwnerTtlMs: 0,
    })
  const record = () => readLabRunRecord(stateDir, RUN)
  const crashed = supervisor(11)
  // This process's own exit pass must find nothing claimed.
  t.after(async () => {
    fake.procs.clear()
    await crashed.recover(RUN)
  })
  return { ...fake, root, stateDir, supervisor, record, crashed }
}

function liveState(): SupervisedTargetState {
  const forwarder = new EventEmitter() as unknown as Server
  Object.assign(forwarder, { close: (cb: () => void) => cb() })
  return {
    handle: {
      targetId: `${RUN}:app`,
      runId: RUN,
      networkName: '',
      containerName: '',
      containerNames: [],
      containerIp: '10.0.0.2',
      imageName: '',
      origin: 'http://127.0.0.1:1',
      baseUrls: {},
      hostPort: 1,
      internalPort: 8080,
      healthPath: '/',
      sanitizedRepoDir: '',
      seededPersonas: [],
      startedAt: 1,
      stop: async () => undefined,
    },
    labConfig: {},
    primaryService: { name: 'app' },
    builtImages: [],
    containerNames: [],
    containerIds: [],
    volumes: [],
    forwarder,
    proxyContainerName: '',
    proxyDir: '',
  }
}

const recorded = ({ vmToken, overlayDir, socketDir }: Clone) => ({
  vmToken,
  overlayDir,
  socketDir,
  pidNs: NS,
})
const dirsOf = (clone: Clone) => [clone.overlayDir, clone.socketDir]
const allExist = (dirs: string[]) => dirs.every(d => existsSync(d))
const noneExist = (dirs: string[]) => !dirs.some(d => existsSync(d))

function counted(t: TestContext, name: string): unknown[] {
  const seen: unknown[] = []
  const onMessage = (message: unknown) => void seen.push(message)
  subscribe(name, onMessage)
  t.after(() => unsubscribe(name, onMessage))
  return seen
}

describe('VM custody in the run ledger and record', () => {
  test('a claim is recorded before spawn, and counted once, and its last release drops the record', t => {
    const h = harness(t)
    const claimed = counted(t, 'lab.supervisor.vm_clone_claimed')
    const [a, b, template] = [cloneIn(h.root, 'a'), cloneIn(h.root, 'b'), templateIn(h.root)]
    for (const artifact of [template, a, b, a]) h.crashed.claimArtifact(RUN, artifact)
    assert.equal(claimed.length, 2, 'a repeated claim is not counted again')
    assert.deepEqual(h.record()?.vmTemplates, [{ templateDir: template.templateDir, pidNs: NS }])
    assert.deepEqual(h.record()?.vmClones, [recorded(b), recorded(a)])

    h.crashed.releaseArtifact(RUN, a, 'retained')
    assert.equal(h.record()?.vmClones?.length, 2)
    h.crashed.releaseArtifact(RUN, a, 'removed')
    h.crashed.releaseArtifact(RUN, template, 'removed')
    assert.deepEqual(h.record()?.vmClones, [recorded(b)])
    h.crashed.releaseArtifact(RUN, b, 'removed')
    assert.equal(h.record(), null)
  })

  test('a claim recovery could not identify or delete later is refused and claims nothing', t => {
    const h = harness(t)
    const good = cloneIn(h.root, 'a')
    for (const bad of [
      { ...good, vmToken: '' },
      { ...good, vmToken: '1234' },
      { ...good, overlayDir: h.root },
      { ...good, socketDir: 'kovo-lab-vm-relative' },
      { kind: 'vm_template', templateDir: '/etc', scope: 'fork' } as const,
    ])
      assert.throws(() => h.crashed.claimArtifact(RUN, bad), /must be/)
    assert.ok(!h.crashed.hasOwnedArtifacts(RUN))
    assert.equal(h.record(), null)
  })

  test('a failed boot disowns a base VM; a relaunch folds it in and its stop reaps it', async t => {
    const h = harness(t)
    const [clone, template] = [cloneIn(h.root, 'a', 'base'), templateIn(h.root, 'base')]
    h.crashed.markBooting(RUN)
    h.crashed.claimArtifact(RUN, template)
    h.crashed.claimArtifact(RUN, clone)
    h.crashed.clearBooting(RUN)
    assert.deepEqual([h.record()?.pid, h.record()?.vmClones], [0, [recorded(clone)]])
    await h.crashed.stopRun(RUN)
    assert.ok(h.record(), 'a stray stop keeps the only name of the VM')

    h.run(500, `qemu -name ${clone.vmToken}`)
    const next = h.supervisor(12)
    next.markBooting(RUN)
    next.registerActiveRun(RUN, liveState())
    assert.deepEqual(h.record()?.vmClones, [recorded(clone)], 'the live rewrite keeps it')
    await next.stopRun(RUN)
    assert.deepEqual(h.killed, [500])
    assert.ok(noneExist([...dirsOf(clone), template.templateDir]))
    assert.equal(h.record(), null)
  })

  test('a malformed VM entry refuses the record, which recovery leaves on disk', async t => {
    const h = harness(t)
    const clone = cloneIn(h.root, 'a')
    h.crashed.claimArtifact(RUN, clone)
    const path = labRunRecordPath(h.stateDir, RUN)
    writeFileSync(path, readFileSync(path, 'utf8').replace(clone.vmToken, ''), { mode: 0o600 })
    h.run(500, 'unrelated')
    await h.supervisor(12).recoverAll()
    assert.ok(existsSync(path) && allExist(dirsOf(clone)))
    assert.deepEqual(h.killed, [])
    rmSync(path)
  })
})

describe('recovery signals only a verified carrier of the token', () => {
  test('a crash before the spawn leaves only dirs, and recovery removes them', async t => {
    const h = harness(t)
    const reaped = counted(t, 'lab.supervisor.vm_clone_reaped')
    const [clone, template] = [cloneIn(h.root, 'a'), templateIn(h.root)]
    h.crashed.claimArtifact(RUN, template)
    h.crashed.claimArtifact(RUN, clone)
    h.run(500, 'qemu -name other')
    const [result] = await h.supervisor(12).recoverAll()
    assert.deepEqual([result?.tempDirsRemoved, result?.residual], [3, null])
    assert.ok(noneExist([...dirsOf(clone), template.templateDir]))
    assert.deepEqual(h.killed, [])
    assert.equal(reaped.length, 1)
    assert.equal(h.record(), null)
  })

  test('a pid recycled between the match and the kill is spared', async t => {
    const h = harness(t)
    const clone = cloneIn(h.root, 'a')
    h.crashed.claimArtifact(RUN, clone)
    h.run(500, `qemu -name ${clone.vmToken}`)
    let reads = 0
    let queueRecycle: (() => void) | undefined
    const table: VmProcessTable = {
      ...h.table,
      identity: pid => {
        const seen = h.table.identity(pid)
        // The VM exits after its first identity read, and an unrelated process takes the pid.
        if (pid === 500 && (reads += 1) === 1)
          queueRecycle = () => h.run(500, 'editor', { startTicks: '99' })
        return seen
      },
      cmdline: pid => {
        const seen = h.table.cmdline(pid)
        if (pid === 500) queueRecycle?.()
        return seen
      },
    }
    await h.supervisor(12, table).recoverAll()
    assert.ok(reads >= 2, 'the identity was read again before any signal')
    assert.deepEqual(h.killed, [])
    assert.ok(h.procs.has(500))
    assert.ok(noneExist(dirsOf(clone)), 'the VM itself is gone')
  })

  for (const [why, over] of [
    ['another pid namespace', { pidNs: 'pid:[8]' }],
    ['an unreadable pid namespace', { pidNs: null }],
    ['unreadable start ticks', { startTicks: null }],
    ['the group of init', { pgid: 1 }],
    ['the process group of the supervisor', { pgid: 77 }],
  ] as const)
    test(`a carrier in ${why} is spared and everything stays recorded`, async t => {
      const h = harness(t)
      const [clone, template] = [cloneIn(h.root, 'a'), templateIn(h.root)]
      h.crashed.claimArtifact(RUN, template)
      h.crashed.claimArtifact(RUN, clone)
      h.run(process.pid, 'server', { pgid: 77 })
      h.run(500, `qemu -name ${clone.vmToken}`, over)
      const recovering = h.supervisor(12)
      const [first] = await recovering.recoverAll()
      assert.deepEqual(first?.residual, {
        status: 'cleanup_pending',
        containers: 0,
        networks: 0,
        volumes: 0,
        images: 0,
        vmTemplates: 1,
        vmClones: 1,
      })
      assert.deepEqual(h.killed, [])
      assert.ok(allExist([...dirsOf(clone), template.templateDir]))
      assert.deepEqual([h.record()?.pid, h.record()?.vmClones], [0, [recorded(clone)]])

      h.procs.clear()
      const [second] = await recovering.recoverAll()
      assert.equal(second?.residual, null)
      assert.ok(noneExist([...dirsOf(clone), template.templateDir]))
      assert.equal(h.record(), null)
    })

  test('a record from another pid namespace proves nothing gone', async t => {
    const h = harness(t)
    const clone = cloneIn(h.root, 'a')
    h.crashed.claimArtifact(RUN, clone)
    await h.supervisor(12, h.table, 'pid:[8]').recoverAll()
    assert.ok(allExist(dirsOf(clone)))
    assert.deepEqual(h.record()?.vmClones, [recorded(clone)])
  })

  test('dirs wait for the whole group, and a template for every process naming it', async t => {
    const h = harness(t)
    const [clone, template] = [cloneIn(h.root, 'a'), templateIn(h.root)]
    h.crashed.claimArtifact(RUN, template)
    h.crashed.claimArtifact(RUN, clone)
    h.run(500, `qemu -name ${clone.vmToken}`)
    h.run(501, 'helper', { pgid: 500 })
    h.run(600, `qemu -drive ${template.templateDir}/disk`)
    let lingering = 3
    const table: VmProcessTable = {
      ...h.table,
      killGroup: pgid => {
        h.killed.push(pgid)
        h.procs.delete(500)
      },
      pids: () => {
        assert.ok(!h.procs.has(501) || allExist(dirsOf(clone)), 'no dir goes before the group')
        if (!h.procs.has(500) && (lingering -= 1) === 0) h.procs.delete(501)
        return h.table.pids()
      },
    }
    const [result] = await h.supervisor(12, table).recoverAll()
    assert.deepEqual(h.killed, [500])
    assert.ok(noneExist(dirsOf(clone)))
    assert.ok(existsSync(template.templateDir))
    assert.equal(result?.residual?.vmTemplates, 1)
    assert.equal(h.record()?.vmClones, undefined)
  })
})

/** Ends once its parent is gone, so a test killed at its time limit leaves none behind. */
const STAND_IN_VM =
  "const p = process.ppid; setInterval(() => process.ppid === p || process.exit(), 500); console.log('up')"

/** A detached stand-in VM whose command line carries `marker`. */
async function spawnVm(teardown: AsyncDisposableStack, marker: string) {
  const { child } = spawnDisposable(teardown, process.execPath, ['-e', STAND_IN_VM, marker], {
    stdio: ['ignore', 'pipe', 'ignore'],
  })
  assert.ok(child.stdout)
  const closed = once(child, 'close')
  await once(child.stdout, 'data')
  return { child, closed }
}

describe('killVmGroup', () => {
  const token = 'ab'.repeat(16)

  test('signals the group of a verified carrier and spares a process without the token', () => {
    const { run, killed, table } = fakeTable()
    run(70, `vm ${token}`, { pgid: 69 })
    run(80, 'vm other')
    assert.equal(killVmGroup(table, 80, token, NS), null)
    assert.equal(killVmGroup(table, 90, token, NS), null)
    assert.deepEqual(killed, [])
    assert.equal(killVmGroup(table, 70, token, NS), 69)
    assert.deepEqual(killed, [69])
  })

  test('throws, and signals nothing, for a carrier it may not signal', () => {
    const { run, killed, table } = fakeTable()
    run(process.pid, 'server', { pgid: 60 })
    run(70, `vm ${token}`, { pidNs: 'pid:[8]' })
    run(71, `vm ${token}`, { startTicks: null })
    run(72, `vm ${token}`, { pgid: 1 })
    run(73, `vm ${token}`, { pgid: 60 })
    for (const pid of [70, 71]) assert.throws(() => killVmGroup(table, pid, token, NS), /identity/)
    for (const pid of [72, 73])
      assert.throws(() => killVmGroup(table, pid, token, NS), /shares process group/)
    assert.deepEqual(killed, [])
  })

  test('the host table reads this process', () => {
    assert.ok(PROC_VM_PROCESSES.pids().includes(process.pid))
    assert.ok(PROC_VM_PROCESSES.cmdline(process.pid).includes(process.execPath))
    const self = PROC_VM_PROCESSES.identity(process.pid)
    assert.equal(self?.exited, false)
    assert.ok(self.startTicks !== null && self.pgid > 0)
  })
})

describe('real processes', () => {
  /** A server that claims `artifacts` before anything is spawned, ended by `signal`. */
  async function endServer(
    teardown: AsyncDisposableStack,
    h: { root: string; stateDir: string },
    artifacts: RunArtifact[],
    signal: NodeJS.Signals,
    beforeSignal: () => Promise<void>,
  ) {
    const script = join(h.root, 'server.mjs')
    writeFileSync(
      script,
      `import { ContainerSupervisor } from ${JSON.stringify(SUPERVISOR)}
const supervisor = new ContainerSupervisor({ stateDir: ${JSON.stringify(h.stateDir)} })
for (const a of ${JSON.stringify(artifacts)}) supervisor.claimArtifact(${JSON.stringify(RUN)}, a)
setInterval(() => {}, 1000)
console.log('ready')
`,
    )
    writeFileSync(join(h.root, 'docker'), '#!/bin/sh\nexit 0\n', { mode: 0o755 })
    const { child } = spawnDisposable(teardown, process.execPath, [script], {
      env: { ...process.env, PATH: h.root, DOCKER_HOST: 'unix:///run/kovo-test/docker.sock' },
      stdio: ['ignore', 'pipe', 'ignore'],
    })
    assert.ok(child.stdout)
    const closed = once(child, 'close')
    await once(child.stdout, 'data')
    await beforeSignal()
    child.kill(signal)
    await closed
  }

  test('after a server SIGKILL, startup recovery kills its VM and spares a sibling', async t => {
    const h = harness(t)
    await using teardown = new AsyncDisposableStack()
    const [clone, template] = [cloneIn(h.root, 'a'), templateIn(h.root)]
    const sibling = await spawnVm(teardown, randomBytes(16).toString('hex'))
    let vm: Awaited<ReturnType<typeof spawnVm>> | undefined
    await endServer(teardown, h, [template, clone], 'SIGKILL', async () => {
      vm = await spawnVm(teardown, `id=${clone.vmToken}`)
    })
    assert.ok(vm)
    assert.equal(vm.child.exitCode ?? vm.child.signalCode, null, 'the VM outlived its server')
    assert.equal(h.record()?.vmClones?.[0]?.vmToken, clone.vmToken)

    const recovering = new ContainerSupervisor({
      docker: async () => '',
      stateDir: h.stateDir,
      env: {},
    })
    const [result] = await recovering.recoverAll()
    await vm.closed
    assert.equal(vm.child.signalCode, 'SIGKILL')
    assert.equal(result?.residual, null)
    assert.ok(noneExist([...dirsOf(clone), template.templateDir]))
    assert.equal(h.record(), null)
    assert.equal(sibling.child.exitCode ?? sibling.child.signalCode, null)
  })

  test('a SIGTERM exit pass reaps the VM synchronously', async t => {
    const h = harness(t)
    await using teardown = new AsyncDisposableStack()
    const [clone, template] = [cloneIn(h.root, 'a'), templateIn(h.root)]
    let vm: Awaited<ReturnType<typeof spawnVm>> | undefined
    await endServer(teardown, h, [template, clone], 'SIGTERM', async () => {
      vm = await spawnVm(teardown, clone.vmToken)
    })
    await vm?.closed
    assert.equal(vm?.child.signalCode, 'SIGKILL')
    assert.ok(noneExist([...dirsOf(clone), template.templateDir]))
    assert.equal(h.record(), null)
  })
})
