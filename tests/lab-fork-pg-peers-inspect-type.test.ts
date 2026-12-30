/**
 * Live-network peers a fork's admission inspects while they come and go (hermetic, < 2s, no Docker; the engine CLI is the
 * wire boundary):
 *
 *   - every container inspect passes `--type container` (SANDBOX-RULE admits it): an engine that resolves an untyped
 *     64-hex id as an image answers `invalid repository` for the run's own live relay and refuses every fork;
 *   - a peer that vanished between the listing and its inspect is skipped after ONE fresh listing without it; a peer
 *     still listed (by id, or replaced under its name), any other inspect failure and a vanished live server refuse;
 *   - a fork's relay is detached from the fork bridge before its container and then the bridge are removed, also when
 *     its `network connect` never landed.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { exposeFork } from '../src/server/runtime/lab/lab-fork-ingress-proxy.ts'
import { openForkLifetime } from '../src/server/runtime/lab/lab-fork-lifetime.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import {
  freezeServerS0,
  inspectClonedServerSpec,
  type ForkLedger,
  startForkIsolation,
  stopForkIsolation,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { attestPgForkPeers } from '../src/server/runtime/lab/lab-fork-pg-peers.ts'
import { PG_ADAPTER, type PgLiveConnection } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { idOf, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { inspectedMeta } from './helpers/inspected-meta.ts'
import { NO_SIBLINGS } from './helpers/fork-db-ports.ts'

const RUN_ID = 'run-pit'
const LIVE_NET = 'app-a_default'
const LIVE: PgLiveConnection = {
  engine: 'postgres',
  container: 'app-a-db-1',
  user: 'app',
  database: 'app',
  auth: { kind: 'password_env', password: 'pw' },
}
const PRIMARY = { name: 'app-a-web-1', id: idOf('app-a-web-1') }
const RELAY = 'kovo-lab-attachproxy-0011aabbccdd'
const RELAY_ID = idOf(RELAY)
const signal = (): AbortSignal => AbortSignal.timeout(5_000)

type Answer = (argv: readonly string[]) => string | undefined

const listsLiveNet = (argv: readonly string[]): boolean =>
  argv[0] === 'network' && argv[1] === 'inspect' && argv.at(-1) === LIVE_NET
const inspects =
  (id: string) =>
  (argv: readonly string[]): boolean =>
    argv[0] === 'inspect' && argv.at(-1) === id
const noSuch = (id: string): never => {
  throw new Error(`Docker command failed (inspect): Error: no such container ${id}`)
}

/** One live server and this run's own relay on the live network, with the server's frozen `S_0`. */
async function stack(t: TestContext) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kpit-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const engine = pgForkEngine({
    network: LIVE_NET,
    servers: [{ container: LIVE.container, aliases: ['db'] }],
    primary: { ...PRIMARY, mountArgs: [] },
    peers: [
      {
        container: RELAY,
        aliases: [],
        labels: { 'dev.kovo.lab': '1', 'dev.kovo.run': RUN_ID, 'dev.kovo.role': 'attach-proxy' },
      },
    ],
  })
  const calls: string[][] = []
  const over: { answer: Answer } = { answer: () => undefined }
  const docker: DockerRunner = async args => {
    calls.push([...args])
    return over.answer(args) ?? engine.answer(args) ?? ''
  }
  const exec = {
    run: async (argv: readonly string[]) => {
      calls.push([...argv])
      return over.answer(argv) ?? engine.answer(argv) ?? assert.fail(argv.join(' '))
    },
    readSession: HERMETIC_READS,
  }
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  const io = hostForkIo({ docker, exec, supervisor })
  const spec = await inspectClonedServerSpec(PG_ADAPTER, exec, {
    live: LIVE,
    networkNames: [LIVE_NET],
    fronts: () => [],
    signal: signal(),
  })
  const s0 = await freezeServerS0(PG_ADAPTER, io, {
    runId: RUN_ID,
    spec,
    identities: [LIVE],
    signal: signal(),
  })
  const attest = (answer: Answer) => {
    calls.length = 0
    over.answer = answer
    return attestPgForkPeers(exec, {
      runId: RUN_ID,
      networkName: LIVE_NET,
      primary: PRIMARY,
      servers: [s0],
      siblings: new Set<string>(),
      externalBridgePeerIds: new Set(),
      mountCache: new LabForkMountCache(),
      signal: signal(),
    })
  }
  return { io, engine, calls, over, s0, attest }
}

/** The live network's member map: the full stack on the first listing, `then` on every later one. */
function relisting(then: Record<string, unknown>): Answer {
  let listings = 0
  return argv => (listsLiveNet(argv) && ++listings > 1 ? JSON.stringify(then) : undefined)
}

const NO_PEERS = { bridgeable: [], freezable: [], unreachable: [], unattested: [] }

test('container inspects are typed, so an engine resolving a bare id as an image still attests the relay', async t => {
  const s = await stack(t)
  /** Podman's Docker-compatible API: an untyped inspect of a 64-hex id falls through to an image lookup. */
  const podman: Answer = argv => {
    if (argv[0] === 'inspect' && argv[argv.indexOf('--type') + 1] !== 'container')
      throw new Error(`normalizing image: normalizing name "${argv.at(-1)}": invalid repository`)
    return undefined
  }
  assert.deepEqual(await s.attest(podman), NO_PEERS)
  const inspected = s.calls.filter(a => a[0] === 'inspect')
  assert.deepEqual(inspected, [
    ['inspect', '--type', 'container', '--format', '{{json .}}', RELAY_ID],
  ])
  for (const argv of s.calls) assertSandboxRuleArgv(argv, 'lab')
  assert.equal(s.calls.filter(listsLiveNet).length, 1, 'no re-list while every member inspects')
})

test('the database anchor reads container facts through a typed inspect', async () => {
  const calls: string[][] = []
  const run = async (argv: readonly string[]) => {
    calls.push([...argv])
    return JSON.stringify(['/app-a-web-1', [], '/srv', [], {}])
  }
  assert.ok(await inspectedMeta({ run, readSession: HERMETIC_READS }, PRIMARY.id, signal()))
  const [argv = []] = calls
  assert.equal(calls.length, 1)
  assert.deepEqual(argv.slice(0, 3), ['inspect', '--type', 'container'])
  assertSandboxRuleArgv(argv, 'lab')
})

test('a vanished peer is skipped after one fresh listing without it', async t => {
  const s = await stack(t)
  const relist = relisting({ [idOf(LIVE.container)]: { Name: LIVE.container } })
  const attested = await s.attest(argv =>
    inspects(RELAY_ID)(argv) ? noSuch(RELAY_ID) : relist(argv),
  )
  assert.deepEqual(attested, NO_PEERS)
  assert.equal(s.calls.filter(listsLiveNet).length, 2)
})

test('a peer still listed, replaced under its name, or failing otherwise stays unattested', async t => {
  const s = await stack(t)
  const uninspectable = new RegExp(`^${RELAY} \\(uninspectable: `)
  const gone: readonly Record<string, unknown>[] = [
    { [RELAY_ID]: { Name: RELAY } },
    { [RELAY_ID]: {} },
    { [idOf('replacement')]: { Name: RELAY } },
  ]
  for (const listing of gone) {
    const relist = relisting(listing)
    const { unattested } = await s.attest(argv =>
      inspects(RELAY_ID)(argv) ? noSuch(RELAY_ID) : relist(argv),
    )
    assert.equal(unattested.length, 1, JSON.stringify(listing))
    assert.match(unattested[0] ?? '', uninspectable)
    assert.equal(s.calls.filter(listsLiveNet).length, 2, 'exactly one re-list')
  }
  // Any other failure never counts as gone, even when a fresh listing would no longer hold the peer.
  const relist = relisting({})
  const { unattested } = await s.attest(argv => {
    if (inspects(RELAY_ID)(argv)) throw new Error('Cannot connect to the Docker daemon')
    return relist(argv)
  })
  assert.match(unattested[0] ?? '', uninspectable)
  assert.equal(s.calls.filter(listsLiveNet).length, 1, 'no re-list')
  // A re-list the codec cannot read rejects the attestation.
  let listings = 0
  await assert.rejects(
    s.attest(argv => {
      if (inspects(RELAY_ID)(argv)) return noSuch(RELAY_ID)
      return listsLiveNet(argv) && ++listings > 1 ? '[]' : undefined
    }),
    /no container map/,
  )
})

test('a listed peer whose inspect names no endpoint on the network stays unattested', async t => {
  const s = await stack(t)
  const attested = await s.attest(argv =>
    inspects(RELAY_ID)(argv)
      ? JSON.stringify({ Id: RELAY_ID, Name: `/${RELAY}`, NetworkSettings: { Networks: {} } })
      : undefined,
  )
  assert.deepEqual(attested, {
    ...NO_PEERS,
    unattested: [`${RELAY} (no endpoint on ${LIVE_NET})`],
  })
})

test('a vanished live server the engine lists without a name is never skipped', async t => {
  const s = await stack(t)
  const dbId = idOf(LIVE.container)
  let listings = 0
  const { unattested } = await s.attest(argv => {
    if (inspects(dbId)(argv)) return noSuch(dbId)
    if (listsLiveNet(argv)) return JSON.stringify(++listings > 1 ? {} : { [dbId]: {} })
    return undefined
  })
  assert.equal(unattested.length, 1)
  assert.match(unattested[0] ?? '', /uninspectable: .*no such container/)
})

for (const connected of [true, false])
  test(`fork teardown detaches the run proxy, then removes the bridge (connect ${connected ? 'landed' : 'failed'})`, async t => {
    const s = await stack(t)
    const proxyDir = mkdtempSync(join(tmpdir(), 'kpid-'))
    t.after(() => rmSync(proxyDir, { recursive: true, force: true }))
    const ledger: ForkLedger = { runId: RUN_ID, created: [] }
    const iso = await startForkIsolation(
      s.io,
      {
        ...{ runId: RUN_ID, servers: [s.s0], peers: [], resolver: { kind: 'engine_internal' } },
        ...{ ...NO_SIBLINGS, readyTimeoutMs: 2_000, signal: signal() },
      },
      ledger,
    )
    const container = 'kovo-lab-fork-0011aabbccdd'
    await s.io.pod.docker(['run', '-d', '--name', container, '--network', iso.network], signal())
    s.over.answer = argv => {
      if (connected || argv[0] !== 'network') return undefined
      if (argv[1] === 'connect') throw new Error('network connect failed')
      if (argv[1] === 'disconnect') throw new Error('container is not connected to the network')
      return argv[1] === 'inspect' ? '{}' : undefined
    }
    const lifetime = openForkLifetime('kovo_fork_a', async () => ({ kind: 'gone', faults: [] }))
    t.after(() => lifetime.close())
    const proxyContainer = 'kovo-lab-proxy-0011aabb'
    const exposed = exposeFork(
      s.io,
      {
        ...{ runId: RUN_ID, forkId: 'kovo_fork_a', container, forkNetwork: iso.network },
        ...{ peers: [], port: 3000, signal: signal() },
        binding: { kind: 'booted_run_proxy', proxyDir, proxyContainer },
        originBase: { scheme: 'http', host: '127.0.0.1', bind: '127.0.0.1' },
      },
      ledger,
      lifetime,
    )
    if (connected) await exposed
    else await assert.rejects(exposed, /network connect failed/)
    s.calls.length = 0
    await stopForkIsolation(s.io, ledger)
    assert.deepEqual(ledger.created, [])
    const detached = s.calls.findIndex(
      a => a.join(' ') === `network disconnect --force ${iso.network} ${proxyContainer}`,
    )
    const bridge = s.calls.findIndex(a => a.join(' ') === `network rm ${iso.network}`)
    assert.ok(0 <= detached && detached < bridge, JSON.stringify(s.calls))
    assert.ok(!s.calls.some(a => a[1] === 'rm' && a.includes(proxyContainer)), 'the proxy stays')
  })

test('a proxy that fails to detach while the engine still lists it by name pins the bridge for a retry', async t => {
  const s = await stack(t)
  const network = 'kovo-lab-forknet-0011aabbccdd'
  const ledger: ForkLedger = {
    runId: RUN_ID,
    created: [
      { kind: 'network', name: network },
      { kind: 'attachment', network, container: RELAY },
    ],
  }
  s.over.answer = argv => {
    if (argv[1] === 'disconnect') throw new Error('engine: disconnect failed')
    return argv[1] === 'inspect' ? JSON.stringify({ [RELAY_ID]: { Name: RELAY } }) : undefined
  }
  s.calls.length = 0
  await assert.rejects(stopForkIsolation(s.io, ledger))
  assert.equal(ledger.created.length, 2)
  assert.ok(!s.calls.some(a => a[0] === 'network' && a[1] === 'rm'))
})
