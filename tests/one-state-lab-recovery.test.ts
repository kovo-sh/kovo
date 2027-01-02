/**
 * The recovery of a lab after a restart, and the clean-up of a boot that failed: a start waits for a recovery, a live server
 * whose owner could not be read loses nothing, and no step of a clean-up keeps the later ones from running.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { Server } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import type { LabRunId } from '../src/server/runtime/lab/lab-run-id.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { bootedLabEngine } from './helpers/booted-lab-engine.ts'
import { readLabRunRecord } from './helpers/lab-run-record.ts'
import { withEnv } from './helpers/with-env.ts'

const runId = 'run-recovery-a'

function labOf(t: TestContext) {
  const workspace = mkdtempSync('/tmp/klr-')
  const [scratch, repoDir] = [join(workspace, 't'), join(workspace, 'repo')]
  for (const dir of [scratch, repoDir]) mkdirSync(dir)
  writeFileSync(join(repoDir, 'server.js'), '')
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_TMPDIR: scratch, TMPDIR: scratch })
  const engine = bootedLabEngine(t)
  const calls: string[] = []
  /** Runs before the engine answers; it may wait or throw. */
  let before: (call: string) => Promise<void> | void = () => {}
  const docker: DockerRunner = async (args, signal, role) => {
    const call = args.join(' ')
    calls.push(call)
    await before(call)
    return engine.docker(args, signal, role)
  }
  const runner = new LabRunner({
    ...{ docker, listSqliteFiles: engine.listSqliteFiles, stateDir: join(workspace, 'state') },
  })
  t.after(async () => {
    before = () => {}
    await runner.stopAll()
    env[Symbol.dispose]()
    rmSync(workspace, { recursive: true, force: true })
  })
  const start = () =>
    runner.startLabTarget({
      ...{ runId, environment: 'local-lab', repoDir },
      labConfig: {
        ...{ enabled: true, image: 'node:24-bookworm-slim', startCommand: 'node /app/server.js' },
        ...{ internalPort: 8080, healthPath: '/health' },
      },
    })
  const on = (hook: typeof before): void => void (before = hook)
  /** The first call that matches waits for `go`. */
  const hold = (matches: (call: string) => boolean) => {
    const reached = Promise.withResolvers<void>()
    const gate = Promise.withResolvers<void>()
    let isHeld = false
    on(async call => {
      if (isHeld || !matches(call)) return
      isHeld = true
      reached.resolve()
      await gate.promise
    })
    return { reached: reached.promise, go: gate.resolve }
  }
  return { runner, calls, start, on, hold, stateDir: join(workspace, 'state') }
}

describe('a start while the lab is being recovered', () => {
  test('waits, and keeps its record and everything it makes', async t => {
    const lab = labOf(t)
    const { supervisor } = lab.runner
    const listing = lab.hold(call => call.startsWith('network ls'))
    const recovered = supervisor.recover(runId)
    await listing.reached
    const starting = lab.start()
    await new Promise(resolve => setTimeout(resolve, 20))
    assert.equal(
      lab.calls.some(call => call.startsWith('network create')),
      false,
      'nothing is made while the recovery removes',
    )
    listing.go()
    await recovered
    const { networkName } = await starting
    assert.equal(readLabRunRecord(lab.stateDir, runId)?.networkName, networkName)
    assert.equal(supervisor.hasActiveRun(runId as LabRunId), true)
  })

  test('a stop takes the waiting start back, and a second recovery waits for the first', async t => {
    const lab = labOf(t)
    const { supervisor } = lab.runner
    const listing = lab.hold(call => call.startsWith('network ls'))
    const recovered = supervisor.recover(runId)
    await listing.reached
    const starting = assert.rejects(lab.start(), /cancelled by a stop request/)
    const stopped = lab.runner.stopLabTarget(runId)
    listing.go()
    await Promise.all([recovered, starting, stopped])
    const again = lab.hold(call => call.startsWith('network ls'))
    const both = [supervisor.recover(runId), supervisor.recover(runId)]
    await again.reached
    const listed = () => lab.calls.filter(call => call.startsWith('network ls')).length
    const before = listed()
    await new Promise(resolve => setTimeout(resolve, 20))
    assert.equal(listed(), before)
    again.go()
    await Promise.all(both)
    assert.equal(supervisor.labs.read(runId).kind, 'NotRunning')
  })
})

describe('a boot that fails', () => {
  test('gives everything back though one step throws, and says why it failed', async t => {
    const lab = labOf(t)
    const { supervisor } = lab.runner
    lab.on(call => {
      if (!call.startsWith('run ') || !call.includes('dev.kovo.role=proxy')) return
      // The first step closes the port of the lab: that step throws, once.
      const close = t.mock.method(Server.prototype, 'close', function (this: Server) {
        close.mock.restore()
        this.close()
        throw new Error('the port did not close')
      })
      throw new Error('the proxy did not start')
    })
    await assert.rejects(lab.start(), (error: unknown) => {
      assert.match(String(error), /the proxy did not start/)
      assert.match(String(error), /the port did not close/)
      return true
    })
    const made = lab.calls
      .find(call => call.startsWith('network create'))
      ?.split(' ')
      .at(-1)
    assert.ok(lab.calls.includes(`network rm ${made}`), 'the later steps ran')
    assert.equal(supervisor.isBooting(runId), false)
  })
})

describe('the lab of another live server', () => {
  const OTHER = 'run-of-another-server'
  const NET = 'kovo-lab-other-net'

  /** An engine with the lab of another live server, whose labels cannot be read while `fails` matches. */
  function otherLab(t: TestContext, fails: (call: string) => boolean) {
    t.mock.method(console, 'warn', () => undefined)
    const stateDir = mkdtempSync(join(tmpdir(), 'kovo-other-owner-'))
    t.after(() => rmSync(stateDir, { recursive: true, force: true }))
    const removed: string[] = []
    const old = new Date(Date.now() - 24 * 3_600_000).toISOString()
    const docker = async (args: string[]): Promise<string> => {
      const call = args.join(' ')
      if (fails(call)) throw new Error('Error response from daemon: try again')
      if (args.includes('rm')) return (removed.push(args.at(-1) ?? ''), '')
      if (args[0] === 'ps') return 'aaaaaaaaaaaa\n'
      if (args[0] === 'inspect') return `${OTHER}\t4001\t\t\t${old}\t\n`
      if (call.startsWith('network ls')) return `${NET}\n`
      if (call.startsWith('network inspect')) return `${OTHER}\t${old}\n`
      return ''
    }
    const supervisor = new ContainerSupervisor({
      ...{ docker, stateDir, env: {}, ownerPid: 4_002, ownerPidNs: null },
      isPidAlive: pid => pid === 4_001,
      readPidStartTime: () => null,
    })
    return { supervisor, removed }
  }

  const scan = (call: string) => call === 'ps -aq --filter label=dev.kovo.lab=1'
  for (const [what, fails] of [
    ['is read', () => false],
    ['could not be listed', scan],
    ['could not be read', (call: string) => call.startsWith('inspect -f')],
  ] as const)
    test(`keeps everything when its owner ${what}`, async t => {
      const { supervisor, removed } = otherLab(t, fails)
      assert.deepEqual(await supervisor.recoverAll(), [])
      assert.deepEqual(
        await supervisor.recoverAll(undefined, {
          persistedContainers: [{ runId: OTHER, containerName: 'kovo-lab-other' }],
        }),
        [],
      )
      assert.deepEqual(removed, [])
    })

  test('goes when every lab is to go, whoever owns it', async t => {
    const { supervisor, removed } = otherLab(t, scan)
    await supervisor.recoverAll(undefined, { includeLiveOwners: true })
    assert.ok(removed.includes(NET))
  })
})
