/**
 * A fork container that exits says why, wherever it is noticed: while its clone is waited for
 * (`lab-fork-opaque-readiness.ts`), at the hand-over of its fork (`lab-fork-lifetime.ts`), or as the cause of a failed
 * standby launch (`lab-fork-pool.ts`). `$0`: only the engine's CLI is scripted.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import { hostForkIo, stopForkIsolation } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { ForkLedger } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { mirroredBridges } from '../src/server/runtime/lab/lab-fork-cloned-server-contracts.ts'
import { openForkLifetime, readForkVitality } from '../src/server/runtime/lab/lab-fork-lifetime.ts'
import { startOpaqueSiblingClones } from '../src/server/runtime/lab/lab-fork-opaque-clone.ts'
import type { OpaqueSiblingS0 } from '../src/server/runtime/lab/lab-fork-opaque-sibling.ts'
import { LabForkPool } from '../src/server/runtime/lab/lab-fork-pool.ts'
import type {
  ForkTemplateKey,
  PooledUniverse,
  StartedUniverse,
} from '../src/server/runtime/lab/lab-fork-pool-types.ts'
import type { LiveNetworkId } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { FRESH_STATE, OWN_BOOT, testForkSizing } from './helpers/fork-db-ports.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { POOL_RUN, scriptedForkPool, settle } from './helpers/lab-fork-pool-harness.ts'

const SECRET = 'q7Zk2mXv9LpR4tWs'
const never = (): AbortSignal => new AbortController().signal

/** An engine whose every container answers as `running` until `exits` says it exited 1, out of memory. */
function engine(exits: () => boolean) {
  const calls: string[][] = []
  const docker: DockerRunner = async args => {
    assertSandboxRuleArgv(args, 'lab')
    calls.push([...args])
    const Status = exits() ? 'exited' : 'running'
    if (args[0] === 'logs') return `worker: cannot log in with ${SECRET}\n`
    if (args[0] !== 'inspect') return ''
    const format = args[args.indexOf('--format') + 1]
    switch (format) {
      case '{{.State.Status}}':
        return `${Status}\n`
      case '{{.Name}}\t{{.State.Status}}':
        return args
          .slice(args.indexOf('--format') + 2)
          .map(name => `/${name}\t${Status}\n`)
          .join('')
      case '{{json .Config.Env}}':
        return JSON.stringify([`QUEUE_PASSWORD=${SECRET}`])
      case '{{json .State}}':
        return JSON.stringify({ Status, ExitCode: exits() ? 1 : 0, OOMKilled: exits() })
      default:
        throw new Error(`unscripted inspect ${format}`)
    }
  }
  return { docker, calls }
}

function assertExitExplained(message: string): void {
  assert.match(message, /status=exited exitCode=1 oomKilled=true/)
  assert.match(message, /worker: cannot log in with/)
  assert.ok(!message.includes(SECRET), 'the env value in its log is redacted')
}

test('a fork whose container died before its hand-over says how it exited', async t => {
  const container = 'kovo-lab-opaque-0011aabbccdd'
  const { docker } = engine(() => true)
  const pool = new LabForkPool<StartedUniverse, ForkTemplateKey, PooledUniverse>({
    ...{ label: 'lab fork', now: () => 0, s0: new S0Ledger() },
    exec: {
      listSqliteFiles: noSqliteSearch,
      run: argv => Promise.reject(new Error(`no engine to run ${argv.join(' ')}`)),
    },
    ...{ originOf: () => 'http://127.0.0.1:3000', keyOf: () => ({ id: 'template-a' }) },
    ...{ gradeOf: () => 'independent_boot', sizing: testForkSizing() },
    survey: async () => ({ kind: 'forkable', volatileSiblings: [] }),
    start: async () => ({ kind: 'ready' }),
    dropStarted: async () => {},
    launch: async () => ({
      kind: 'launched',
      lease: {
        universe: { forkId: labForkIds.of('fork-a'), entropy: OWN_BOOT },
        lifetime: openForkLifetime(labForkIds.of('fork-a'), async () => ({
          kind: 'gone',
          faults: [],
        })),
        readmit: async () => ({ kind: 'admitted' }),
        vitality: signal => readForkVitality(docker, [container], signal),
      },
    }),
  })
  t.after(() => pool.disposeAll())
  await assert.rejects(pool.fork(POOL_RUN, never(), FRESH_STATE), (err: Error) => {
    assert.ok(err.message.includes(`${container} died before its hand-over: container is exited`))
    assertExitExplained(err.message)
    return true
  })
})

test('an abort while a dead container is diagnosed rejects with that abort', async () => {
  const caller = new AbortController()
  const { docker } = engine(() => true)
  const aborting: DockerRunner = async (args, signal) => {
    if (args[0] === 'logs') caller.abort(new Error('run ended'))
    signal?.throwIfAborted()
    return docker(args, signal)
  }
  await assert.rejects(readForkVitality(aborting, ['kovo-lab-fork-a'], caller.signal), /run ended/)
})

test('a failed standby launch names its cause in its own message, and keeps it', async t => {
  const h = scriptedForkPool(t)
  const failed = assert.rejects(h.pool.prewarm(POOL_RUN, never()), (err: Error) => {
    assert.equal(
      err.message,
      `lab fork: standby launch for run ${POOL_RUN} failed: worker exited with code 1`,
    )
    assert.ok(err.cause instanceof Error)
    assert.equal(err.cause.message, 'worker exited with code 1')
    return true
  })
  await settle()
  await h.fail(1, 'worker exited with code 1')
  await failed
})

test('a checkout whose standbys and cold retry all failed names every cause', async t => {
  const h = scriptedForkPool(t)
  await h.prewarm(1)
  await h.fork()
  const failed = assert.rejects(h.fork(), /both failed: boot 2 broke; boot 3 broke; boot 4 broke$/)
  await settle()
  for (let [at] = h.booting; at !== undefined; [at] = h.booting)
    await h.fail(at, `boot ${at} broke`)
  await failed
})

const NET = 'net-app-a' as LiveNetworkId
const UNLIMITED = { kind: 'unlimited' } as const
/** A worker that serves no port and has no health check. */
const WORKER: OpaqueSiblingS0 = {
  ...{ live: { id: 'c'.repeat(64), name: 'worker' }, image: 'worker:1', user: '1000:1000' },
  ...{ mounts: [], inheritedLabels: [], readiness: { kind: 'process_up' } },
  volatility: { kind: 'on_disk' },
  launch: {
    ...{ env: {}, entrypoint: { kind: 'none' }, cmd: [], workdir: '', tmpfs: [] },
    quotas: { memoryBytes: UNLIMITED, cpus: UNLIMITED, pids: UNLIMITED },
  },
  netnsOwner: {
    ...{ kind: 'own', endpoints: [{ network: NET, aliases: ['worker'] }] },
    hostIdentity: { hostname: 'worker-1', domainname: '' },
  },
}

function startWorker(t: TestContext, docker: DockerRunner) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kexd-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const io = hostForkIo({
    ...{
      docker,
      exec: {
        run: argv => docker([...argv]),
        listSqliteFiles: noSqliteSearch,
        readSession: HERMETIC_READS,
      },
    },
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
  })
  const ledger: ForkLedger = { runId: POOL_RUN, created: [] }
  t.after(() => stopForkIsolation(io, ledger))
  const bridges = mirroredBridges([{ networkName: NET, bridge: 'kovo-lab-fork-net-a' }])
  const input = { siblings: [WORKER], bridges, sources: new Map(), helperImage: 'relay:1', env: {} }
  return startOpaqueSiblingClones(io, { ...input, readyTimeoutMs: 2_000, signal: t.signal }, ledger)
}

test('a clone nobody dials that exits right after it ran is refused with its exit diagnostics', async t => {
  let seenRunning = false
  const { docker } = engine(() => seenRunning)
  const dying: DockerRunner = async (args, signal) => {
    const out = await docker(args, signal)
    if (args.includes('{{.State.Status}}')) seenRunning = true
    return out
  }
  await assert.rejects(startWorker(t, dying), (err: Error) => {
    assert.match(err.message, /kovo-lab-opaque-[0-9a-f]+ stopped before it was ready/)
    assertExitExplained(err.message)
    return true
  })
})

test('clean twin: a clone nobody dials that keeps running is ready, and no log of it is read', async t => {
  const { docker, calls } = engine(() => false)
  const { clones } = await startWorker(t, docker)
  assert.deepEqual(
    clones.map(({ live }) => live.name),
    ['worker'],
  )
  assert.equal(
    calls.some(([verb]) => verb === 'logs'),
    false,
  )
})
