/**
 * Concurrent multi-run isolation (TEST-SUPERPOWERS-WAVE-4): two runs A and B started with `Promise.all` on ONE shared
 * host — one `Store`, one `RequestBroker`, one `CanaryBroker`, one `127.0.0.1` loopback target, one container engine —
 * stay strictly partitioned by `runId`:
 *
 *   1. cookie / session custody: the target never sees one run's cookie on the other run's request, and
 *      `RequestBroker.disposeRun(A)` racing B's in-flight hops leaves B's cookies, requests and fact log intact;
 *   2. host facts + events: each run owns its own `HostFactLog` (only its own exchanges, actors and tags) and its own
 *      persisted `events` rows;
 *   3. workspace + DB fork: disjoint per-run scratch roots and staged repo copies, and a distinct Postgres fork bridge,
 *      clone volume and S_0 volume per run (stopping A's fork reaps only A's resources);
 *   4. containers: distinct `kovo-lab-*` names carrying their own `dev.kovo.run=<runId>` label; reaping A's failed
 *      boot leaves every B container in place.
 *
 * Only the outer edges are faked: the loopback HTTP target and the Docker exec boundary (`pgForkEngine` + a stateful
 * label-filtering daemon). Everything else is the production spine.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { isAbsolute, join, relative } from 'node:path'
import { after, before, test } from 'node:test'
import type { TestContext } from 'node:test'
import {
  createInProcessExecutionSeam,
  type InProcessExecutionSeam,
  type InProcessPersonaConfig,
} from '../src/server/app/in-process-execution-seam.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import {
  buildCodingSwarmRuntimeFromSeam,
  type SeamRuntimeBridge,
} from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor, LabRunner } from '../src/server/lab-runner.ts'
import {
  freezeServerS0,
  inspectClonedServerSpec,
  type ForkLedger,
  startForkIsolation,
  stopForkIsolation,
  hostForkIo,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { PG_ADAPTER, type PgLiveConnection } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { resolveRunScratchRoot } from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import { Store } from '../src/server/store.ts'
import { pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import { withEnv } from './helpers/with-env.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { noSiblings } from './helpers/fork-db-ports.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'
import { clonedOrThrow } from './helpers/volume-clone-results.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
process.env.KOVO_SCA_TRIVY = 'off'
for (const key of [
  'KOVO_CANARY_PUBLIC_URL',
  'KOVO_CANARY_BASE_URL',
  'KOVO_CANARY_PORT',
  'KOVO_CANARY_DNS_HOST',
  'KOVO_CANARY_DNS_PORT',
])
  delete process.env[key]

const INERT_PROFILE = {
  name: 'Multirun-Isolation-Inert',
  endpoint: 'http://127.0.0.1:9/v1',
  model: 'kovo-multirun-isolation-inert',
  protocol: 'responses' as const,
  key: `sk-cell-${randomUUID().replace(/-/g, '')}`,
  priority: 100,
  enabled: true,
  contextWindow: 128_000,
  maxTokens: 4096,
  thinkingLevel: 'medium' as const,
  roleAffinity: 'tactical' as const,
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
}

type Tag = 'A' | 'B'
const TAGS: readonly Tag[] = ['A', 'B']
/** Per-run session secret: the same persona id in both runs, a different credential per run. */
const SID: Readonly<Record<Tag, string>> = {
  A: `sid-A-${randomUUID()}`,
  B: `sid-B-${randomUUID()}`,
}

/** Every request the shared target saw: the run tag the caller put in the query, and the `Cookie` it carried. */
const received: Array<{ readonly tag: string; readonly path: string; readonly cookie: string }> = []
let target: Server
let origin = ''
const dirs: string[] = []

before(async () => {
  target = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    const tag = url.searchParams.get('run') ?? 'none'
    const cookie = req.headers.cookie ?? ''
    received.push({ tag, path: url.pathname, cookie })
    const headers: Record<string, string> = { 'content-type': 'application/json' }
    // A target-minted session cookie: the broker's per-run jar must carry it back only on that run's hops.
    if (url.pathname === '/login') headers['set-cookie'] = `jar=jar-${tag}-${randomUUID()}; Path=/`
    res.writeHead(200, headers)
    res.end(JSON.stringify({ tag, cookie }))
  })
  await new Promise<void>(r => target.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
})

after(async () => {
  target.closeAllConnections()
  await new Promise<void>(r => target.close(() => r()))
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(dir)
  return dir
}

const persona = (tag: Tag): InProcessPersonaConfig => ({
  id: 'member',
  tenantId: `tenant-${tag}`,
  role: 'member',
  privilegeTier: 'mid',
  authKind: 'cookie',
  secret: `sid=${SID[tag]}`,
})

type OpenRun = {
  readonly tag: Tag
  readonly cell: InProcessExecutionSeam
  readonly bridge: SeamRuntimeBridge
}

/** One shared host: Store + RequestBroker + CanaryBroker; every run is a production in-process seam cell on it. */
async function sharedHost(t: TestContext) {
  const dir = tempDir('kovo-multirun-host-')
  const storage = new Store(dir)
  await saveModelProfile(INERT_PROFILE, storage, { skipConnectionCheck: true })
  const canaryBroker = new CanaryBroker({ storage })
  await canaryBroker.startListener({ host: '127.0.0.1', port: 0 })
  const broker = new RequestBroker({
    storage,
    canaryBroker,
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
  })
  const services = { broker, personaAuth: new PersonaAuthManager(), canaryBroker }
  const opened: OpenRun[] = []
  t.after(async () => {
    for (const r of opened) {
      await r.bridge.close()
      await r.cell.dispose()
    }
    await canaryBroker.stopListener()
    storage.close()
  })
  const open = async (tag: Tag): Promise<OpenRun> => {
    const cell = await createInProcessExecutionSeam({
      storage,
      repo: { kind: 'whitebox', repoDir: SOURCE_REPO_DIR },
      services,
      target: origin,
      environment: 'local-lab',
      capabilityTier: 2,
      goal: `concurrent isolation run ${tag}`,
      personas: [persona(tag)],
      budgetUsd: 1,
      maxDurationMs: 30_000,
      signal: new AbortController().signal,
    })
    const run = {
      tag,
      cell,
      bridge: buildCodingSwarmRuntimeFromSeam(cell.seam, { id: cell.run.id }),
    }
    opened.push(run)
    return run
  }
  return { dir, storage, broker, open }
}

const send = (r: OpenRun, path: string) =>
  r.bridge.runtime.broker.send('member', {
    method: 'GET',
    url: `${origin}${path}?run=${r.tag}`,
    round: { kind: 'no_round', reason: 'test' },
  })

/** The exchange id the broker stamped on a response (its key in the run's `HostFactLog`). */
function exchangeId(res: { readonly headers: Readonly<Record<string, string>> }): string {
  const id = res.headers['x-kovo-exchange-id']
  assert.ok(id, 'every broker hop is stamped with its fact-log exchange id')
  return id
}

function factLog(r: OpenRun) {
  const log = r.cell.seam.swarmRuntime?.factLog
  assert.ok(log, `run ${r.tag} exposes its host fact log`)
  return log
}

const other = (tag: Tag): Tag => (tag === 'A' ? 'B' : 'A')

/** The target-side requests one run made (tagged in the query) — every one must carry only that run's secrets. */
function assertNoCookieBleed(tag: Tag, jars: Readonly<Record<Tag, Set<string>>>): number {
  const mine = received.filter(r => r.tag === tag)
  for (const r of mine) {
    assert.ok(r.cookie.includes(SID[tag]), `run ${tag} ${r.path} carries its own session cookie`)
    assert.ok(
      !r.cookie.includes(SID[other(tag)]),
      `run ${tag} ${r.path} never carries the other run's sid`,
    )
    for (const jar of jars[other(tag)])
      assert.ok(
        !r.cookie.includes(jar),
        `run ${tag} ${r.path} never carries the other run's jar cookie`,
      )
    assert.ok(
      !r.cookie.includes(`jar-${other(tag)}-`),
      `run ${tag} ${r.path} carries no foreign jar`,
    )
  }
  return mine.length
}

test('cookie custody: concurrent runs never bleed cookies; disposeRun(A) leaves B custody, hops and facts intact', async t => {
  received.length = 0
  const host = await sharedHost(t)
  const [A, B] = await Promise.all([host.open('A'), host.open('B')])
  assert.notEqual(A.cell.run.id, B.cell.run.id)

  // Interleaved concurrent sessions: each run logs in (target mints a jar cookie) and reads, all at once.
  const runs: readonly OpenRun[] = [A, B]
  const first = await Promise.all(runs.map(r => send(r, '/login')))
  const reads = await Promise.all(runs.flatMap(r => [send(r, '/me'), send(r, '/items')]))
  for (const res of [...first, ...reads]) assert.equal(res.status, 200)

  const jars: Record<Tag, Set<string>> = { A: new Set(), B: new Set() }
  for (const r of received) {
    const minted = /jar=(jar-[AB]-[0-9a-f-]+)/.exec(r.cookie)?.[1]
    if (minted && (r.tag === 'A' || r.tag === 'B')) jars[r.tag].add(minted)
  }
  for (const tag of TAGS) {
    assert.equal(jars[tag].size, 1, `run ${tag}'s jar replays exactly its own target-minted cookie`)
    assert.equal(assertNoCookieBleed(tag, jars), 3)
  }
  const [jarB] = jars.B

  // disposeRun(A) races B's in-flight hops on the SAME broker: B's custody must not be touched.
  const bBefore = factLog(B).size
  const [, ...bInFlight] = await Promise.all([
    Promise.resolve().then(() => host.broker.disposeRun(A.cell.run.id)),
    send(B, '/me'),
    send(B, '/items'),
  ])
  const bAfter = [...bInFlight, await send(B, '/me')]
  for (const res of bAfter) {
    assert.equal(res.status, 200, 'run B keeps sending after run A is disposed')
    const fact = factLog(B).getExchange(exchangeId(res))
    assert.ok(fact, 'run B exchange recorded in its own fact log')
    assert.equal(fact.actor, 'member')
  }
  assert.equal(factLog(B).size, bBefore + 3, 'run B fact log grew only by its own hops')
  for (const tag of TAGS) assertNoCookieBleed(tag, jars)
  const lastB = received.filter(r => r.tag === 'B').at(-1)
  assert.ok(
    lastB?.cookie.includes(SID.B),
    'run B still presents its own session after disposeRun(A)',
  )
  assert.ok(jarB && lastB?.cookie.includes(jarB), 'run B jar survives disposeRun(A)')
  const bAfterDispose = received.filter(r => r.tag === 'B').slice(-3)
  assert.ok(bAfterDispose.every(r => jarB && r.cookie.includes(jarB) && r.cookie.includes(SID.B)))
  // Every jar cookie the target ever saw came back only on its own run's hops.
  for (const tag of TAGS)
    for (const jar of jars[tag])
      assert.ok(received.every(r => !r.cookie.includes(jar) || r.tag === tag))
})

test('host facts + events: each run owns its fact log and events rows with zero cross-run visibility', async t => {
  received.length = 0
  const host = await sharedHost(t)
  const [A, B] = await Promise.all([host.open('A'), host.open('B')])
  assert.notStrictEqual(factLog(A), factLog(B), 'one HostFactLog per run, never a shared log')

  const marker: Record<Tag, string> = {
    A: `marker-A-${randomUUID()}`,
    B: `marker-B-${randomUUID()}`,
  }
  const ids: Record<Tag, string[]> = { A: [], B: [] }
  await Promise.all(
    [A, B].map(async r => {
      for (const path of ['/me', '/items', '/orders'])
        ids[r.tag].push(exchangeId(await send(r, path)))
      r.bridge.runtime.telemetry.recordEvent('test.multirun.marker', `marker for ${r.tag}`, {
        marker: marker[r.tag],
      })
    }),
  )

  for (const r of [A, B]) {
    const peer = r === A ? B : A
    const log = factLog(r)
    const ordered = log.orderedExchanges()
    assert.deepEqual(
      new Set(ordered.map(e => e.exchangeId)),
      new Set(ids[r.tag]),
      `run ${r.tag} sees only its hops`,
    )
    assert.ok(
      ordered.every(e => e.pathAndQuery.endsWith(`?run=${r.tag}`)),
      `run ${r.tag} facts carry only its tag`,
    )
    assert.ok(
      ordered.every(e => e.actorTenant === `tenant-${r.tag.toLowerCase()}`),
      `run ${r.tag} facts carry only its tenant`,
    )
    for (const foreign of ids[peer.tag])
      assert.equal(
        log.getExchange(foreign),
        undefined,
        `run ${r.tag} cannot read run ${peer.tag}'s exchange`,
      )
    assert.equal(r.bridge.runtime.broker.factLogCount(), ids[r.tag].length)

    const events = host.storage.eventsAfter(r.cell.run.id, 0)
    const markers = events.filter(e => e.kind === 'test.multirun.marker')
    assert.deepEqual(
      markers.map(e => (e.detail as Record<string, unknown>)['marker']),
      [marker[r.tag]],
      `run ${r.tag} events hold exactly its own marker`,
    )
    const serialized = JSON.stringify(events)
    assert.ok(
      !serialized.includes(marker[peer.tag]),
      `run ${r.tag} events never mention run ${peer.tag}'s marker`,
    )
    assert.ok(
      !serialized.includes(peer.cell.run.id),
      `run ${r.tag} events never name run ${peer.tag}`,
    )
  }
})

const LIVE_NET = 'app-a_default'
const LIVE: PgLiveConnection = {
  engine: 'postgres',
  container: 'app-a-db-1',
  user: 'app',
  database: 'app',
  auth: { kind: 'password_env', password: 'pw' },
}
const ENGINE = { kind: 'engine_internal' } as const
const flagValues = (argv: readonly string[], flag: string): string[] =>
  argv.flatMap((a, i) => (argv[i - 1] === flag ? [a] : []))

test('workspace + DB fork: disjoint scratch roots and a distinct fork bridge / volumes per run; stop(A) spares B', async t => {
  const host = await sharedHost(t)
  const [A, B] = await Promise.all([host.open('A'), host.open('B')])

  // Per-run scratch roots on the shared data dir, as the live seam resolves them.
  const scratch = [A, B].map(r => {
    const seamDir = r.cell.seam.swarmRuntime?.runScratchDir
    assert.equal(seamDir, resolveRunScratchRoot(host.dir, r.cell.run.id, {}))
    assert.ok(seamDir)
    return seamDir
  })
  const [sa, sb] = scratch as [string, string]
  for (const [x, y] of [
    [sa, sb],
    [sb, sa],
  ] as const) {
    const rel = relative(x, y)
    assert.ok(rel.startsWith('..') || isAbsolute(rel), `${y} is neither equal to nor inside ${x}`)
  }

  // One shared container engine + supervisor; both runs fork the same live Postgres at once.
  const stateDir = tempDir('kovo-multirun-pgfork-')
  const engine = pgForkEngine({
    network: LIVE_NET,
    servers: [{ container: LIVE.container, aliases: ['db', 'postgres'] }],
  })
  const docker: DockerRunner = async args => engine.answer(args) ?? ''
  const exec = {
    run: async (argv: readonly string[]) => engine.answer(argv) ?? assert.fail(argv.join(' ')),
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  const io = hostForkIo({
    docker,
    exec,
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
  })
  const ledgers: Record<Tag, ForkLedger> = {
    A: { runId: A.cell.run.id, created: [] },
    B: { runId: B.cell.run.id, created: [] },
  }
  t.after(async () => {
    for (const tag of TAGS) await stopForkIsolation(io, ledgers[tag])
  })
  const fork = async (tag: Tag) => {
    const runId = ledgers[tag].runId
    const signal = AbortSignal.timeout(5_000)
    const spec = await inspectClonedServerSpec(PG_ADAPTER, exec, {
      live: LIVE,
      networkNames: [LIVE_NET],
      fronts: () => [],
      signal,
    })
    const s0 = clonedOrThrow(
      await freezeServerS0(PG_ADAPTER, io, { runId, spec, identities: [LIVE], signal }),
    )
    const iso = clonedOrThrow(
      await startForkIsolation(
        io,
        {
          runId,
          servers: [s0],
          peers: [],
          resolver: ENGINE,
          ...noSiblings(LIVE_NET),
          readyTimeoutMs: 2_000,
          signal,
        },
        ledgers[tag],
      ),
    )
    return { s0, iso }
  }
  const [fa, fb] = await Promise.all([fork('A'), fork('B')])

  assert.notEqual(fa.iso.network, fb.iso.network, 'distinct fork bridges')
  assert.notEqual(fa.s0.volume, fb.s0.volume, 'distinct S_0 volumes')
  const names = (tag: Tag, kind: 'network' | 'volume' | 'container') =>
    ledgers[tag].created.flatMap(r =>
      (r.kind === 'network' || r.kind === 'volume' || r.kind === 'container') && r.kind === kind
        ? [r.name]
        : [],
    )
  for (const kind of ['network', 'volume', 'container'] as const) {
    const a = names('A', kind)
    const b = names('B', kind)
    assert.equal(a.length, 1)
    assert.equal(b.length, 1)
    assert.ok(!a.some(n => b.includes(n)), `disjoint fork ${kind}s`)
  }
  assert.ok(engine.networks.includes(fa.iso.network) && engine.networks.includes(fb.iso.network))
  for (const [tag, f] of [
    ['A', fa],
    ['B', fb],
  ] as const) {
    const clone = engine.clones.find(c => flagValues(c, '--name')[0] === f.iso.clones[0]?.container)
    assert.ok(clone, `run ${tag} clone launched`)
    assert.deepEqual(
      flagValues(clone, '--network'),
      [f.iso.network],
      `run ${tag} clone sits on its own bridge`,
    )
    assert.ok(flagValues(clone, '--label').includes(`dev.kovo.run=${ledgers[tag].runId}`))
  }

  // Stopping A's fork reaps A's bridge + clone volume only; B's stay live.
  await stopForkIsolation(io, ledgers.A)
  assert.deepEqual(engine.removedNetworks, [fa.iso.network])
  assert.ok(!engine.removedNetworks.includes(fb.iso.network))
  assert.ok(!engine.removedVolumes.some(v => [fb.s0.volume, ...names('B', 'volume')].includes(v)))
  assert.equal(ledgers.B.created.length, 3, 'run B fork ledger untouched')
})

const LAB_CONFIG = {
  enabled: true,
  image: 'node:24-bookworm-slim',
  startCommand: 'node /app/server.js',
  internalPort: 8080,
  healthPath: '/health',
}
const labelsOf = (argv: readonly string[]): Record<string, string> =>
  Object.fromEntries(
    flagValues(argv, '--label').map(l => {
      const at = l.indexOf('=')
      return [l.slice(0, at), l.slice(at + 1)]
    }),
  )

test('containers: concurrent boots get distinct kovo-lab-* names + run labels; reaping A leaves B untouched', async t => {
  // Short names on purpose: the lab binds AF_UNIX sockets under this TMPDIR, and Linux `sun_path` is 108 bytes.
  const ws = tempDir('kml-')
  const scratch = join(ws, 't')
  const repoDir = join(ws, 'repo')
  mkdirSync(scratch)
  mkdirSync(repoDir)
  writeFileSync(join(repoDir, 'server.js'), 'module.exports = {}\n')
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', TMPDIR: scratch })
  t.after(() => env[Symbol.dispose]())

  const RUN: Record<Tag, string> = {
    A: `run-iso-a-${randomUUID()}`,
    B: `run-iso-b-${randomUUID()}`,
  }
  // Stateful fake daemon: name -> labels; `ps` honours the `dev.kovo.run` label filter like the engine does.
  const containers = new Map<string, Record<string, string>>()
  const launched: Array<{
    readonly name: string
    readonly labels: Record<string, string>
    readonly argv: string[]
  }> = []
  const removed: string[] = []
  /** Per-run `docker build` contexts / image tags and `network create` names, keyed by their `dev.kovo.run` label. */
  const builds: Array<{ readonly run: string; readonly context: string; readonly tag: string }> = []
  const networks: Array<{ readonly run: string; readonly name: string }> = []
  const removedOther: string[] = []
  const primaries = new Set<string>()
  const bothPrimariesUp = Promise.withResolvers<void>()
  const releaseB = Promise.withResolvers<void>()
  let ids = 0
  const docker: DockerRunner = async args => {
    if (args.includes('{{json .Config.OnBuild}}')) return 'null\n'
    if (args.includes('build')) {
      const run = labelsOf(args)['dev.kovo.run'] ?? ''
      builds.push({ run, context: args.at(-1) ?? '', tag: flagValues(args, '-t')[0] ?? '' })
      return ''
    }
    const [verb, sub] = args
    if (verb === 'run') {
      const name = flagValues(args, '--name')[0]
      assert.ok(name, 'every lab container is named')
      const labels = labelsOf(args)
      containers.set(name, labels)
      launched.push({ name, labels, argv: args })
      const runId = labels['dev.kovo.run'] ?? ''
      if (labels['dev.kovo.role'] === 'proxy') {
        // Both stacks are mid-boot before either fails: A fails first; B holds until A is fully reaped.
        await bothPrimariesUp.promise
        if (runId === RUN.B) await releaseB.promise
        throw new Error(`fake proxy failure ${runId}`)
      }
      if (labels['dev.kovo.role'] === undefined) {
        primaries.add(runId)
        if (primaries.size === 2) bothPrimariesUp.resolve()
      }
      return ''
    }
    if (verb === 'inspect' && args.includes('{{.Id}}')) {
      const name = args.at(-1) ?? ''
      if (!containers.has(name)) throw new Error(`Error: No such container: ${name}`)
      ids += 1
      return `${ids.toString(16).padStart(64, '0')}\n`
    }
    if (verb === 'inspect' && args.some(a => a.includes('.IPAddress'))) return '10.88.0.5\n'
    if (verb === 'ps') {
      const filter = args.find(a => a.startsWith('label=dev.kovo.run='))
      const runId = filter?.slice('label=dev.kovo.run='.length)
      return [...containers]
        .filter(([, l]) => runId === undefined || l['dev.kovo.run'] === runId)
        .map(([n]) => n)
        .join('\n')
    }
    if (verb === 'network' && sub === 'create')
      networks.push({ run: labelsOf(args)['dev.kovo.run'] ?? '', name: args.at(-1) ?? '' })
    if ((verb === 'network' || verb === 'image') && sub === 'rm')
      removedOther.push(...args.slice(2))
    if (verb === 'container' && sub === 'rm')
      for (const a of args.slice(2))
        if (!a.startsWith('--')) {
          removed.push(a)
          containers.delete(a)
        }
    return ''
  }
  const runner = new LabRunner({
    listSqliteFiles: noSqliteSearch,
    docker,
    stateDir: join(ws, 'state'),
  })
  const boot = (tag: Tag) =>
    runner.startLabTarget({
      runId: RUN[tag],
      environment: 'local-lab',
      repoDir,
      labConfig: LAB_CONFIG,
    })
  const a = boot('A')
  const b = boot('B')
  // A failed assertion must never strand run B's boot (and its pre-bound forwarder) on the gate.
  t.after(async () => {
    releaseB.resolve()
    await b.catch(() => undefined)
  })
  await assert.rejects(a, /fake proxy failure run-iso-a/)

  const byRun = (tag: Tag) => launched.filter(l => l.labels['dev.kovo.run'] === RUN[tag])
  const namesOf = (tag: Tag) => byRun(tag).map(l => l.name)
  for (const tag of TAGS) {
    assert.ok(byRun(tag).length >= 3, `run ${tag} launched sinkhole + primary + proxy`)
    for (const l of byRun(tag)) {
      assert.match(l.name, /^kovo-lab-[a-z0-9_-]+$/, 'kovo-lab-* container name')
      assert.equal(l.labels['dev.kovo.lab'], '1')
    }
  }
  assert.ok(
    !namesOf('A').some(n => namesOf('B').includes(n)),
    'container names never collide across runs',
  )
  assert.ok(
    launched.every(l => l.labels['dev.kovo.run'] === RUN.A || l.labels['dev.kovo.run'] === RUN.B),
  )

  // Run A's failed boot reaped every A container and nothing of B's.
  assert.ok(
    namesOf('A').every(n => !containers.has(n)),
    'run A fully reaped',
  )
  assert.ok(
    namesOf('B').every(n => containers.has(n)),
    'run B containers untouched while A is reaped',
  )
  assert.ok(!removed.some(n => namesOf('B').includes(n)), 'no rm argv ever named a run B container')
  // Per-run bridges and images: A's reap removed only A's network / image, never B's.
  const netOf = (tag: Tag) => networks.filter(n => n.run === RUN[tag]).map(n => n.name)
  const buildOf = (tag: Tag) => {
    const [only, ...extra] = builds.filter(x => x.run === RUN[tag])
    assert.ok(only && extra.length === 0, `run ${tag} builds exactly one image`)
    return only
  }
  assert.equal(netOf('A').length, 1)
  assert.equal(netOf('B').length, 1)
  assert.notEqual(netOf('A')[0], netOf('B')[0], 'distinct per-run lab bridges')
  assert.ok(removedOther.includes(netOf('A')[0] ?? ''), 'run A bridge reaped')
  assert.ok(!removedOther.includes(netOf('B')[0] ?? ''), 'run B bridge untouched')
  assert.notEqual(buildOf('A').tag, buildOf('B').tag, 'distinct per-run image tags')
  assert.ok(!removedOther.includes(buildOf('B').tag), 'run B image untouched')
  // Disjoint staged repo workspaces: each run builds from its own sanitized copy, neither inside the other.
  const [ctxA, ctxB] = [buildOf('A').context, buildOf('B').context]
  for (const [x, y] of [
    [ctxA, ctxB],
    [ctxB, ctxA],
  ] as const) {
    const rel = relative(x, y)
    assert.ok(rel.startsWith('..') || isAbsolute(rel), `staged repo ${y} is disjoint from ${x}`)
  }

  releaseB.resolve()
  await assert.rejects(b, /fake proxy failure run-iso-b/)
  assert.ok(
    namesOf('B').every(n => !containers.has(n)),
    'run B reaps its own stack on its own failure',
  )
})
