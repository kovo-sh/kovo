/**
 * An auto-forked explore round never reads two universes, and one failed fork checkout never wedges the run (`<5s`,
 * `$0`, no Docker). Real prove host, universe pool, fork run state and mount attestation; only the target transport,
 * the browser runtime and the container engine CLI (SQLite execs run on real files) are scripted edges.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it, type TestContext } from 'node:test'
import { recordingForkUniverse } from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import type { DbConnection, DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { otherContainerMounts } from '../src/server/runtime/lab/lab-fork-pg-mounts.ts'
import type { LaunchedForkUniverse } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { LabForkPool } from '../src/server/runtime/lab/lab-fork-pool.ts'
import type {
  ForkTemplateKey,
  StartedUniverse,
} from '../src/server/runtime/lab/lab-fork-pool-types.ts'
import { checkoutFaultOf, S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { createLabUniversePort } from '../src/server/runtime/lab/lab-universe-pool.ts'
import type { ProveBrowserBinding } from '../src/server/verify/coding-prove/prove-host-port-seams.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { LoginUniverse } from '../src/server/broker-session-isolation.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'
import { forkableAtS0, refusedAtS0 } from './helpers/forkable-at-s0.ts'
import {
  testStandbyDepth,
  FORK_ALIVE,
  NO_FORK_DB,
  NO_WARM_RESET,
  pooledLaunch,
} from './helpers/fork-db-ports.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const SIGNAL = (): AbortSignal => AbortSignal.timeout(4_000)

type QuiesceOf = Parameters<Extract<ProveBrowserBinding, { kind: 'bound' }>['forRound']>[0]

/** An explore host whose fork checkout is `forkable` or refused; `admissions` name the universe each plane opened in. */
function exploreLab(forkable: boolean) {
  const admissions: string[] = []
  const sent: string[] = []
  const universeOf = (u: LoginUniverse): string => (u.kind === 'fork' ? u.dial.forkId : 'live')
  /** One page opened on `where`: what its first hop's admission stamps. */
  const openedOn = async (where: string, quiesceOf: QuiesceOf): Promise<never> => {
    admissions.push(`${where}:${(await quiesceOf(ORIGIN)).hopCustody}`)
    throw new Error('page opened')
  }
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkable ? forkableAtS0 : refusedAtS0('no_lab_db'),
      fork: async () => {
        await Promise.resolve()
        if (!forkable) return { kind: 'unavailable', reason: 'no_lab_db' }
        return {
          kind: 'forked',
          fork: {
            forkId: 'fork-1',
            origin: 'http://127.0.0.1:41001',
            fsSentinel: { kind: 'not_mounted' },
            warmReset: NO_WARM_RESET,
            isAlive: FORK_ALIVE,
            dbSnapshots: NO_FORK_DB,
            dispose: async () => {},
          },
        }
      },
    },
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    forkUniverse,
    runId: 'link4-split',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([
      testProvePersona('alice', 'tenant-a'),
      testProvePersona('bob', 'tenant-b'),
      { ...testProvePersona('carol', 'tenant-c'), custody: 'prove_lane' },
    ]),
    browserPort: {
      kind: 'bound',
      forRound: (quiesceOf, universe) => {
        const open = (plane: string) => () =>
          openedOn(`${plane}@${universeOf(universe)}`, quiesceOf)
        return { visitPage: open('visit'), runSession: open('visit'), openLivePage: open('page') }
      },
      crossOriginRead: { kind: 'unavailable', reason: 'test' } as never,
      crossSite: {
        kind: 'bound',
        open: async req => {
          admissions.push(`crossSite@${universeOf(req.universe)}`)
          return { kind: 'unavailable', reason: 'page opened' }
        },
      },
    },
    sendWebsocket: {
      kind: 'bound',
      send: async (_persona, _req, _quiesce, _id, _round, forkDial) => {
        admissions.push(`ws@${forkDial?.forkId ?? 'live'}`)
        throw new Error('socket opened')
      },
    },
    send: async (_persona, req) => {
      sent.push(req.forkDial?.forkId ?? 'live')
      return { status: 200, headers: {}, body: '{}' }
    },
  })
  return { host, admissions, sent }
}

/** Every plane once, each expected to reach its (scripted) edge; `first` is what the round opens with. */
const planes = (first: string) => `
  const reach = async fn => { try { await fn() } catch {} }
  ${first}
  await reach(() => kovo.ws('alice', '/socket'))
  await reach(() => kovo.browser.visit('alice', '/a'))
  await reach(() => kovo.user('alice').newPage())
  await reach(() => kovo.crossSite())
  await reach(() =>
    kovo.users.anon.loginAs({ label: 'idp', steps: [{ request: { method: 'POST', url: '/login' } }] }))
  return (await kovo.http('alice', '/b')).status`

const HTTP_FIRST = `await kovo.http('alice', '/a')`
const planesOn = (universe: string, custody: string) => [
  `ws@${universe}`,
  `visit@${universe}:${custody}`,
  `page@${universe}:${custody}`,
  `crossSite@${universe}`,
]

describe('every plane of an explore round reads the one universe of the round', () => {
  for (const [name, first, hops] of [
    ['after an HTTP hop', HTTP_FIRST, 3],
    ['before any HTTP hop', '', 2],
  ] as const) {
    it(`${name}: ws, browser, live page, cross-site and loginAs all open on the fork`, async () => {
      const lab = exploreLab(true)
      const out = await lab.host.runExploreScript({ script: planes(first), timeoutMs: 4_000 })
      assert.equal(out.returnValue, 200, JSON.stringify(out.error))
      assert.deepEqual(lab.sent, Array(hops).fill('fork-1'))
      assert.deepEqual(lab.admissions, planesOn('fork-1', 'isolated_fork_explore'))
    })

    it(`${name}, clean twin: a refused checkout leaves every plane on the live target`, async () => {
      const lab = exploreLab(false)
      const out = await lab.host.runExploreScript({ script: planes(first), timeoutMs: 4_000 })
      assert.equal(out.returnValue, 200, JSON.stringify(out.error))
      assert.deepEqual(lab.sent, Array(hops).fill('live'))
      assert.deepEqual(lab.admissions, planesOn('live', 'shared_explore'))
    })
  }
})

describe('a persona reserved for proof rounds opens pages on a fork alone', () => {
  const RESERVED = `
    const code = async fn => { try { await fn(); return 'opened' } catch (e) { return e.reasonCode ?? e.message } }
    return [
      await code(() => kovo.browser.visit('carol', '/a')),
      await code(() => kovo.user('carol').newPage()),
    ]`
  for (const [forkable, answer, universe] of [
    [true, 'page opened', ['visit', 'page'].map(p => `${p}@fork-1:isolated_fork_explore`)],
    [false, 'persona_reserved_for_prove', []],
  ] as const)
    it(`${forkable ? 'a forkable lab opens both' : 'the shared live target refuses both'}`, async () => {
      const lab = exploreLab(forkable)
      const out = await lab.host.runExploreScript({ script: RESERVED, timeoutMs: 4_000 })
      assert.deepEqual(out.returnValue, [answer, answer], JSON.stringify(out.error))
      assert.deepEqual(lab.admissions, universe)
    })
})

const RUN = 'run-a'

/** A live SQLite DB and its engine edge; `failMints` makes that many next fork mints (never the freeze) fail. */
function sqliteLab(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-link4-'))
  const file = join(dir, 'app.db')
  const db = new DatabaseSync(file)
  db.exec('CREATE TABLE notes (id INTEGER PRIMARY KEY); INSERT INTO notes VALUES (1)')
  db.close()
  const live: DbConnection = { engine: 'sqlite', container: 'app-a', file }
  const engine = { failMints: 0, mints: 0 }
  const exec: DbPlantExecutor = {
    run: async argv => {
      if (argv[2] === 'rm') {
        for (const path of argv.slice(5)) rmSync(path, { force: true })
        return ''
      }
      const [source, sql] = argv.slice(-2) as [string, string]
      if (source !== file) {
        engine.mints++
        if (engine.failMints > 0) {
          engine.failMints--
          throw new Error('engine: disk I/O error')
        }
      }
      const from = new DatabaseSync(source, { readOnly: true })
      try {
        from.exec(sql)
      } finally {
        from.close()
      }
      return ''
    },
    readSession: HERMETIC_READS,
  }
  const universe = createLabUniversePort({ standby: 1 })
  t.after(async () => {
    await universe.disposeAll()
    rmSync(dir, { recursive: true, force: true })
  })
  return { live, exec, engine, universe }
}

const settle = (): Promise<void> => new Promise(resolve => setTimeout(resolve, 10))

describe('lab universe pool: a failed refill never latches the pool shut', () => {
  it('the drained checkout rejects once with the engine cause, then the cold re-mint serves the next one', async t => {
    const { live, exec, engine, universe } = sqliteLab(t)
    await universe.start(RUN, [live], exec, SIGNAL())
    engine.failMints = 1
    assert.equal(universe.checkout(RUN).kind, 'forked')
    await settle()
    const settled = engine.mints
    await settle()
    assert.equal(engine.mints, settled, 'nothing retries without a checkout')
    assert.throws(
      () => universe.checkout(RUN),
      (err: Error) => /disk I\/O error/.test(String(err.cause)),
    )
    await settle()
    const next = universe.checkout(RUN)
    assert.equal(next.kind, 'forked', JSON.stringify(next))
    if (next.kind !== 'forked') return
    const [conn] = next.handle.connections
    assert.ok(conn.engine === 'sqlite' && existsSync(conn.file))
  })
})

describe('lab fork pool: a claimed standby launch that fails is retried cold and refill unlatches', () => {
  /** The real run state over the real pool; `launch` checks a pool fork out, failing its first `failures` calls. */
  function runState(t: TestContext, failures: number) {
    const { live, exec, universe } = sqliteLab(t)
    const gate = Promise.withResolvers<void>()
    const count = { launches: 0 }
    const state = new LabForkPool<StartedUniverse, ForkTemplateKey, LaunchedForkUniverse>({
      s0: new S0Ledger(),
      originOf: () => 'http://127.0.0.1:3000',
      primaryIdOf: () => undefined,
      label: 'lab fork',
      now: () => performance.now(),
      start: async (runId, signal) => {
        await universe.start(runId, [live], exec, signal)
        return { kind: 'ready' }
      },
      exec,
      survey: async () => ({ kind: 'forkable' }),
      keyOf: () => ({ id: 'template' }),
      standbyDepth: testStandbyDepth(),
      launch: async runId => {
        const at = ++count.launches
        if (at === 1) await gate.promise
        if (at <= failures) throw new Error(`launch ${at}: container start failed`)
        await settle() // the pool refills behind the previous checkout
        const out = universe.checkout(runId)
        if (out.kind === 'unsupported')
          return { kind: 'unavailable', reason: checkoutFaultOf(out.reason) }
        const { handle } = out
        const { forkId, backend, connections } = handle
        return pooledLaunch(
          {
            ...{ forkId, backend, connections, origin: ORIGIN, containerName: `c-${at}` },
            fsSentinel: { kind: 'not_mounted' },
          },
          () => handle.dispose(),
        )
      },
      dropStarted: runId => universe.disposeRun(runId),
    })
    t.after(() => state.disposeAll())
    return { state, gate, count }
  }

  const claimWarming = async (h: ReturnType<typeof runState>) => {
    const prewarmed = h.state.prewarm(RUN, new AbortController().signal).catch(() => 'failed')
    while (h.count.launches === 0) await settle()
    const claimed = h.state.fork(RUN, SIGNAL())
    await settle()
    assert.equal(h.count.launches, 1, 'the caller claimed the warming standby')
    h.gate.resolve()
    return { prewarmed, claimed }
  }

  it('the claimant gets a cold fork and the standby is maintained again', async t => {
    const h = runState(t, 1)
    const { claimed, prewarmed } = await claimWarming(h)
    assert.equal((await claimed).kind, 'forked')
    await prewarmed
    assert.equal(h.count.launches, 3, 'failed standby, cold retry, re-enabled refill')
    assert.deepEqual(await h.state.prewarm(RUN, new AbortController().signal), { kind: 'ready' })
  })

  it('a failing cold retry rejects with both causes and never spins', async t => {
    const h = runState(t, Number.POSITIVE_INFINITY)
    const { claimed } = await claimWarming(h)
    await assert.rejects(claimed, (err: unknown) => {
      assert.ok(err instanceof AggregateError)
      assert.deepEqual(
        err.errors.map(e => (e as Error).message),
        ['launch 1: container start failed', 'launch 2: container start failed'],
      )
      return true
    })
    await settle()
    assert.equal(h.count.launches, 2)
  })
})

describe('fork checkout failure: the whole cause chain is persisted, redacted', () => {
  it('a drained pool names the engine error, not only its wrapper', async t => {
    const warn = t.mock.method(console, 'warn', () => {})
    const persisted: string[] = []
    const looped = new Error('connect postgres://app:dsn-pw-1@db:5432/x refused')
    looped.cause = looped
    const bound: ProveForkUniversePort = {
      kind: 'bound',
      port: {
        forkability: forkableAtS0,
        fork: async () => {
          throw new Error('standby refill failed', { cause: looped })
        },
      },
    }
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      forkUniverse: recordingForkUniverse(bound, reason => void persisted.push(reason)),
      runId: 'link4-cause',
      targetOrigin: ORIGIN,
      personas: attestedPersonas([testProvePersona('alice', 'tenant-a')]),
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
    })
    await host.runExploreScript({ script: `await kovo.http('alice', '/a')` })
    // The checkout is re-issued once: each attempt persists its own cause.
    assert.equal(persisted.length, 2)
    assert.equal(persisted[1], persisted[0])
    assert.match(
      persisted[0]!,
      /^checkout failed: standby refill failed \(cause: connect .*@db:5432\/x refused\)$/,
    )
    assert.doesNotMatch(persisted[0]!, /dsn-pw-1/)
    assert.ok(warn.mock.calls.some(c => String(c.arguments[0]).includes('(cause: connect ')))
  })
})

describe('otherContainerMounts: this run’s own cloned fork servers never refuse a sibling fork', () => {
  const PRIMARY = { name: 'app-a', id: 'a'.repeat(64) }
  const CLONE = 'b'.repeat(64)
  /** One listed clone whose mount is not attestable yet (booting beside this admission). */
  const mountsFor = (labels: Record<string, string>) =>
    otherContainerMounts(
      {
        run: async argv =>
          argv[0] === 'ps'
            ? `${PRIMARY.id}\n${CLONE}\n`
            : JSON.stringify([
                {
                  ...{ Id: CLONE, Name: '/clone-pg', Config: { Labels: labels } },
                  Mounts: [{ Type: 'volume', Name: '', Destination: '/data', RW: true }],
                },
              ]),
        readSession: HERMETIC_READS,
      },
      {
        ...{ runId: RUN, primary: PRIMARY, ownForkRoles: new Set(['fork-pg']) },
        ...{ protectedIds: new Set([PRIMARY.id]), signal: SIGNAL() },
        ...{ mountCache: new LabForkMountCache(), read: 'cached' },
      },
    )
  const own = { 'dev.kovo.lab': '1', 'dev.kovo.run': RUN, 'dev.kovo.role': 'fork-pg' }

  it('skips the run’s own fork-pg clone', async () => {
    assert.deepEqual(await mountsFor(own), {
      kind: 'attested',
      mounts: [],
      services: 'attested',
    })
  })

  it('another run’s clone, another role and an unstamped container stay unattested', async () => {
    for (const labels of [
      { ...own, 'dev.kovo.run': 'run-b' },
      { ...own, 'dev.kovo.role': 'db-tap' },
      { 'dev.kovo.role': 'fork-pg' },
    ])
      assert.equal((await mountsFor(labels)).kind, 'unattested', JSON.stringify(labels))
  })
})
