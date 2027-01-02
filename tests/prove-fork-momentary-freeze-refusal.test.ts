/**
 * A freeze of `S_0` refused because a live container moved meanwhile is asked for once more; one this host can never
 * make is not (`<5s`, `$0`, no Docker). The real stack closure, freeze, pool, run binding and prove checkout run here;
 * only the container engine's answers and the fork launch are scripted.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { LaunchedForkUniverse } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { LabForkPool } from '../src/server/runtime/lab/lab-fork-pool.ts'
import { LOCAL_CONTAINER_HOST } from '../src/server/runtime/lab/lab-container-processes.ts'
import { freezeOpaqueS0 } from '../src/server/runtime/lab/lab-fork-run-s0.ts'
import { closeStack } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { checkoutFork } from '../src/server/verify/coding-prove/prove-fork-checkout.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  boundForkUniverse,
  pooledLaunch,
  testForkSizing,
  testForkSql,
} from './helpers/fork-db-ports.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { freezableEngine } from './helpers/whole-inspect.ts'

const RUN = 'run-momentary-freeze'
const ORIGIN = 'http://127.0.0.1:3000'
const WEB = { name: 'app-a-web-1', id: 'a'.repeat(64) }
const WORKER = { name: 'app-a-worker-1', id: 'b'.repeat(64) }
const DATA = { kind: 'volume', name: 'app-a_data', target: '/data', readOnly: false } as const

type State = Readonly<Record<string, unknown>>
type Engine = ReturnType<typeof engineOf>

/**
 * `web`, which writes a volume, and `worker` beside it, both without a pid when asked for just that. `onCopy` runs as the
 * engine is asked to copy the volume, `onPid` as it is asked for a pid.
 */
function engineOf(
  onCopy: (engine: DockerRunner) => Promise<void> = async () => {},
  onPid: () => void = () => {},
) {
  const states = new Map<string, State>([
    [WEB.id, {}],
    [WORKER.id, { Running: false, Pid: 0, Status: 'exited' }],
  ])
  const documentOf = (id: string) => ({
    ...{ Id: id, Name: `/${id === WEB.id ? WEB.name : WORKER.name}`, State: states.get(id) },
    Config: { Labels: {}, Image: 'app-a:local', User: '1000:1000' },
    Image: `sha256:${'c'.repeat(64)}`,
    Mounts:
      id === WEB.id
        ? [{ Type: 'volume', Name: DATA.name, Destination: DATA.target, RW: true }]
        : [],
    NetworkSettings: { Networks: { 'app-a_default': { Aliases: ['app'], DNSNames: [] } } },
  })
  const docker: DockerRunner = freezableEngine(async (argv, signal) => {
    if (argv[0] === 'ps') return [...states.keys()].join('\n')
    if (argv.includes('{{.State.Pid}}')) {
      onPid()
      return '0'
    }
    if (argv[0] === 'inspect') {
      const ids = argv.filter(arg => states.has(arg))
      const docs = ids.map(documentOf)
      return JSON.stringify(argv.includes('--format') ? docs[0] : docs)
    }
    if (argv[0] === 'volume' && argv[1] === 'inspect')
      return JSON.stringify({ Driver: 'local', Mountpoint: `/engine/${argv.at(-1)}/_data` })
    if (argv[0] === 'run' && argv.some(arg => arg.includes(DATA.name)))
      await onCopy((args, s) => docker(args, s ?? signal))
    return ''
  })
  return { docker, states }
}

/** Proof checkouts of `web`; `onClosed` runs between the closure of its stack and the freeze. */
function labOf(t: TestContext, { docker }: Engine, onClosed: () => void = () => {}) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-momentary-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const exec = {
    run: (argv: readonly string[], signal: AbortSignal) => docker([...argv], signal),
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  const io = hostForkIo({
    ...{ docker, exec },
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
  })
  const count = { freezes: 0, asked: 0, retried: 0 }
  const pool = new LabForkPool<
    { readonly kind: 'ready' },
    { readonly id: string },
    LaunchedForkUniverse
  >({
    ...{ label: 'lab fork', now: () => 0, s0: new S0Ledger(), exec },
    originOf: () => ORIGIN,
    keyOf: () => ({ id: 'template-a' }),
    gradeOf: () => 'independent_boot',
    sizing: testForkSizing(),
    survey: async () => ({ kind: 'forkable', volatileSiblings: [] }),
    start: async (runId, signal) => {
      count.freezes += 1
      const of = {
        ...{ runId, signal, hostOwnedMounts: [], mountCache: new LabForkMountCache() },
        externalBridgePeerIds: new Set<string>(),
      }
      const closure = await closeStack(exec, { ...of, primary: WEB, serverIds: new Set() })
      if (closure.kind === 'unsettled') return closure
      onClosed()
      const s0 = await freezeOpaqueS0(io, {
        ...{ ...of, stack: closure.stack, databases: [], mounts: [DATA] },
        ...{ primaryUser: { kind: 'non_root', user: '1000:1000' }, helperImage: 'relay:local' },
        host: LOCAL_CONTAINER_HOST,
      })
      if (s0.kind === 'refused') throw new Error(`no database here: ${s0.detail}`)
      return s0.kind === 'frozen' ? { kind: 'ready' } : s0
    },
    dropStarted: async () => {},
    launch: async () =>
      pooledLaunch(
        {
          ...{
            forkId: labForkIds.of('kovo_fork_1'),
            backend: 'opaque_s0',
            origin: 'http://127.0.0.1:4999',
          },
          containerName: 'kovo-lab-fork-1',
          sql: testForkSql({ engine: 'sqlite', container: 'app-a', file: ':memory:' }),
          fsSentinel: { kind: 'not_armed' },
        },
        async () => {},
      ),
  })
  t.after(() => pool.disposeAll())
  const forkUniverse = boundForkUniverse({
    forkability: signal => pool.forkability(RUN, signal),
    fork: (signal, need) => {
      count.asked += 1
      return pool.fork(RUN, signal, need)
    },
    prewarm: signal => pool.prewarm(RUN, signal),
  })
  const onCounter = (name: string) => {
    if (name === 'coding_prove.fork.checkout_retried') count.retried += 1
  }
  const checkout = () =>
    checkoutFork(
      { forkUniverse, targetOrigin: ORIGIN, onCounter },
      {
        ...{ signal: t.signal, clock: new ProveRoundClock(liveHostRuntime), explore: false },
        ...{ round: 1, mints: new Map(), oobMints: [], fork: newSharedRoundForkLedger() },
      },
    )
  return { count, checkout }
}

/** What else than Kovo may do to `web` while its volume is copied. */
const MOVES: Readonly<Record<string, (e: Engine, docker: DockerRunner) => Promise<unknown>>> = {
  unpaused: (_e, docker) => docker(['unpause', WEB.id]),
  restarted: async ({ states }) => states.set(WEB.id, { Pid: 5151 }),
}

describe('a freeze something else broke', () => {
  for (const [move, disturb] of Object.entries(MOVES)) {
    it(`${move} while it was copied, then still: the round gets its fork`, async t => {
      let moves = 0
      const engine: Engine = engineOf(async docker => {
        if (moves++ === 0) await disturb(engine, docker)
      })
      const lab = labOf(t, engine)
      const out = await lab.checkout()
      assert.equal(out.kind, 'forked', JSON.stringify(out))
      assert.deepEqual([lab.count.asked, lab.count.retried], [2, 1])
    })
  }

  it('a sibling stopped since the stack was closed: the round gets its fork', async t => {
    const engine = engineOf()
    const stopped = engine.states.get(WORKER.id) ?? {}
    engine.states.set(WORKER.id, {})
    const lab = labOf(t, engine, () => void engine.states.set(WORKER.id, stopped))
    const out = await lab.checkout()
    assert.equal(out.kind, 'forked', JSON.stringify(out))
    assert.deepEqual([lab.count.asked, lab.count.retried], [2, 1])
  })

  it('a sibling stopped before its pid was read: the round gets its fork', async t => {
    const engine: Engine = engineOf(undefined, () => engine.states.set(WORKER.id, stopped))
    const stopped = engine.states.get(WORKER.id) ?? {}
    engine.states.set(WORKER.id, {})
    const lab = labOf(t, engine)
    const out = await lab.checkout()
    assert.equal(out.kind, 'forked', JSON.stringify(out))
    assert.deepEqual([lab.count.asked, lab.count.retried], [2, 1])
  })

  it('broken at every freeze: asked twice, then refused, never unforkable', async t => {
    const lab = labOf(
      t,
      engineOf(async docker => void (await docker(['unpause', WEB.id]))),
    )
    const out = await lab.checkout()
    assert.ok(out.kind === 'failed' && out.failure.kind === 'refused', JSON.stringify(out))
    assert.equal(out.failure.refusal, 's0_quiesce_broken')
    assert.match(out.failure.detail ?? '', /^app-a-web-1 was unpaused by something else/)
    assert.deepEqual([lab.count.asked, lab.count.retried], [2, 1])
  })
})

it('a running sibling whose processes this host cannot see: refused at once, never retried', async t => {
  const engine = engineOf()
  engine.states.set(WORKER.id, {})
  const lab = labOf(t, engine)
  const out = await lab.checkout()
  assert.ok(out.kind === 'failed' && out.failure.kind === 'refused', JSON.stringify(out))
  assert.equal(out.failure.refusal, 's0_freeze_refused')
  assert.match(out.failure.detail ?? '', /^s0_quiesce_unsupported: app-a-worker-1/)
  assert.deepEqual([lab.count.asked, lab.count.retried], [1, 0])
})
