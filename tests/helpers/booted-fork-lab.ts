/**
 * A booted lab over a scripted container engine (test helper, no Docker), and a prove host bound to its forks the way a run
 * binds them.
 *
 * Real: the booted fork router, its launch pipeline and every port it binds, the run's fork binding, the prove host, broker,
 * canary broker and kernel. Scripted: the container engine's CLI, one 127.0.0.1 app per fork container, which knows only
 * what the engine was told at `docker run` (its own id, mounts and network), never what the fork's ports say, and the
 * statement log each fork's cloned database server writes for the app on its network.
 */
import { randomBytes } from 'node:crypto'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { labEgressPreambleHeaderLine } from '../../src/server/boundary/transport/canary-broker-egress-capture.ts'
import { CanaryBroker } from '../../src/server/boundary/transport/canary-broker.ts'
import type { ForkNeed } from '../../src/server/core/ports/fork-entropy.ts'
import type { DockerRunner } from '../../src/server/lab-proxy.ts'
import { ContainerSupervisor, writeLabRunRecord } from '../../src/server/lab-runner.ts'
import { LOCAL_CONTAINER_HOST } from '../../src/server/runtime/lab/lab-container-processes.ts'
import type { LabForkTemplate } from '../../src/server/runtime/lab/lab-fork-adapter-booted.ts'
import type {
  LabForkCoordinatorDeps,
  LabForkOutcome,
  LabForkPort,
  LaunchedForkUniverse,
} from '../../src/server/runtime/lab/lab-fork-coordinator.ts'
import { LAB_LABELS, LAB_RELAY_ROLES } from '../../src/server/runtime/lab/lab-proxy-spec.ts'
import { S0Ledger } from '../../src/server/runtime/lab/lab-s0-forkability.ts'
import { LabTapStatementLog } from '../../src/server/runtime/lab/lab-tap-statement-log.ts'
import {
  buildLabFsSentinelMountArgs,
  mintLabFsSentinel,
} from '../../src/server/runtime/lab/oss-onboarder.ts'
import '../../src/server/storage/oob-relay.ts'
import { bindBrokerOobCustody } from '../../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { LabPhysicalSensorJournal } from '../../src/server/runtime/lab/physical-sensor-envelope.ts'
import { processHostOrderClock } from '../../src/server/runtime/lab/physical-sensor-envelope.ts'
import { labFsSentinelPortOf } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import type { ProvePlaneCapturePort } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import type { ProveStatementJournal } from '../../src/server/verify/coding-prove/prove-statement-probe.ts'
import { fromTest, listenDisposable } from './disposable.ts'
import { boundForkUniverse, hostBootedForks } from './fork-db-ports.ts'
import { CANNED_OK, loopbackApp, serveForkSocket, withForkIngress } from './fork-ingress-engine.ts'
import { HERMETIC_READS, noSqliteSearch } from './hermetic-db-reads.ts'
import { flagValues, idOf, pgForkEngine } from './pg-fork-server-engine.ts'
import type { PgForkEngineHost } from './pg-fork-server-engine.ts'
import { type AppSql, clonedServerLogs, interpolatedSearch } from './pg-journal-cli.ts'
import { SCRIPTED_HOST, freezableEngine } from './whole-inspect.ts'
import {
  FIXTURE_SESSION_COOKIE,
  LOOPBACK_RUN_ID as RUN,
  loopbackProveHost,
  type LoopbackPersona,
} from './universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const NETWORK = 'kovo-lab-sensormatrix-0011aabb'
const PRIMARY = { name: 'kovo-lab-app-aabbccdd00', id: idOf('kovo-lab-app-aabbccdd00') }
const DATABASE = 'kovo-lab-db-0011aabbcc'
/** The run's own lab proxy: its `kovo-egress` alias is the sink that names a fork's senders. */
const PROXY: PgForkEngineHost = {
  container: 'kovo-lab-proxy-0011aabb',
  aliases: ['kovo-egress'],
  labels: {
    [LAB_LABELS.lab]: '1',
    [LAB_LABELS.run]: RUN,
    [LAB_LABELS.role]: LAB_RELAY_ROLES.proxy,
  },
}
const PERSONAS: readonly LoopbackPersona[] = ['alice', 'bob'].map(handle => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member', signIn: 'cookie' },
  token: `sess-${handle}-7d20a4c911`,
}))

// ---------------------------------------------------------------------------------------------------------------------
// One app container per fork, behind a scripted engine CLI
// ---------------------------------------------------------------------------------------------------------------------

/** What the engine knows of an app container: what it was launched with, and its current process. */
interface AppContainer {
  readonly id: string
  /** Host source of every bind mount, by its path in the container. */
  readonly binds: ReadonlyMap<string, string>
  /** Sessions signed out since the process started: kept in its memory alone. */
  readonly ended: Set<string>
  /** Searches the database server on its network. */
  readonly search: (text: string) => void
  boots: number
}

const appContainer = (
  id: string,
  mountValues: readonly string[],
  search: AppContainer['search'],
): AppContainer => ({
  ...{ id, search },
  binds: new Map(
    mountValues.flatMap((value): [string, string][] => {
      const fields = new Map(value.split(',').map(f => f.split('=') as [string, string]))
      const [source, target] = [fields.get('source'), fields.get('target')]
      return source === undefined || target === undefined ? [] : [[target, source]]
    }),
  ),
  ended: new Set(),
  boots: 1,
})

/** Fetch `url` as container `id` reaches the canary broker through the lab's egress sink. */
async function callBackAs(id: string, url: string): Promise<void> {
  const attribution = { runId: RUN, containerId: id, connId: randomBytes(8).toString('hex') }
  const [name = '', value = ''] = labEgressPreambleHeaderLine(attribution).trim().split(': ')
  const res = await fetch(url, { headers: { [name]: value }, signal: AbortSignal.timeout(2_000) })
  await res.text()
}

/** The app every container of the stack runs; `hops` gets each request a persona or script sent. */
async function serveApp(t: TestContext, container: AppContainer, hops: string[] = []) {
  const { origin, port } = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      void (async () => {
        const { pathname, searchParams } = new URL(req.url ?? '/', 'http://localhost')
        const session = new RegExp(`${FIXTURE_SESSION_COOKIE}=([^;]+)`).exec(
          req.headers.cookie ?? '',
        )
        const token = session?.[1] ?? ''
        const who = PERSONAS.find(p => p.token === token)?.handle
        const reply = (status: number, body: unknown) =>
          res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
        if (pathname === '/health') return reply(200, { status: 'ok' })
        hops.push(pathname)
        const raw = Buffer.concat(chunks).toString('utf8')
        const json = (raw === '' ? {} : JSON.parse(raw)) as Record<string, string>
        switch (pathname) {
          case '/import':
            await callBackAs(container.id, json.url ?? '')
            return reply(202, { queued: true })
          case '/upload': {
            const dest = json.dest ?? ''
            for (const [target, source] of container.binds)
              if (dest.startsWith(`${target}/`))
                writeFileSync(join(source, dest.slice(target.length)), json.content ?? '')
            return reply(201, { saved: true })
          }
          case '/file': {
            const path = searchParams.get('path') ?? ''
            const source = container.binds.get(path)
            return source === undefined
              ? reply(200, { text: 'no such file' })
              : reply(200, { text: readFileSync(source, 'utf8') })
          }
          case '/notes':
            container.search(searchParams.get('q') ?? '')
            return reply(200, { ok: true })
          default:
        }
        if (who === undefined || container.ended.has(token))
          return reply(401, { error: 'signed out' })
        if (pathname === '/logout') {
          container.ended.add(token)
          return void res.writeHead(204).end()
        }
        if (pathname === '/api/settings') return reply(200, { theme: 'dark', owner: who })
        return reply(200, { id: `u-${who}`, email: `${who}.private@fixture-a.test` })
      })().catch((err: unknown) => res.writeHead(500).end(String(err)))
    })
  })
  return { origin, port }
}

export type Swap = (fork: LaunchedForkUniverse) => Partial<LaunchedForkUniverse>

/** The run's sensors: who watches its forks, and where their records and the drain fence are. */
export interface LabSensors {
  readonly watchForkSensors: LabForkCoordinatorDeps['watchForkSensors']
  readonly journal: LabPhysicalSensorJournal
  readonly execObserver: Extract<ProvePlaneCapturePort, { kind: 'bound' }>['port']['execObserver']
}

/** A sensor daemon that watches every fork, drains at once and sees nothing. */
const QUIET_SENSORS = (): LabSensors => ({
  watchForkSensors: async () => ({ kind: 'watched', release: async () => undefined }),
  journal: new LabPhysicalSensorJournal(1 << 20, Date.now, processHostOrderClock()),
  execObserver: {
    status: () => assert.fail('no round asks the observer for its status'),
    fence: async () => ({ kind: 'drained' }),
  },
})

/** A round that reads mail, sink or IdP records here is no round of this lab. */
const unread = (): never => assert.fail('the lab binds its sensors alone')
const planesOf = ({ journal, execObserver }: LabSensors): ProvePlaneCapturePort => ({
  kind: 'bound',
  port: {
    smtp: { list: () => [], get: unread, extractLinks: () => [], telemetry: unread },
    http: { exchanges: () => [], exchange: unread, telemetry: unread },
    oidc: { signedSnapshot: unread, read: unread },
    ...{ sensors: journal, execObserver },
  },
})

interface BootedForkLabOptions {
  /** Default: the live app holds the run's read and write binds. `pre_planted`: a read-only file no live mount shows. */
  readonly sentinel?: 'pair' | 'read_bind_only' | 'pre_planted'
  /** Default: no live container beside the app is the stack's own. */
  readonly worker?: PgForkEngineHost
  /** Default: every fork is watched, and the sensors see nothing. */
  readonly sensors?: LabSensors
  /** The ports each fork carries in place of its own (default: none). */
  readonly swap?: Swap
  /** How the app builds its SQL (default: it puts the input into the text). */
  readonly app?: AppSql
  /** `shows_input`: the live lab's journal holds each search text inside its SQL, whatever the copies log. Default: none. */
  readonly liveJournal?: 'empty' | 'shows_input'
  /** `unreadable`: the engine fails every read of a copy's log. */
  readonly logs?: 'readable' | 'unreadable'
  /** The test makes a sensor fail on purpose, so a degraded one does not fail it. */
  readonly sensorFaults?: 'injected' | undefined
}

/** A booted lab over the scripted engine, and a prove host bound to its forks. */
export async function bootedForkLab(t: TestContext, options: BootedForkLabOptions = {}) {
  const { swap = () => ({}), app: appSql = 'interpolated', liveJournal = 'empty' } = options
  const { logs: logState = 'readable', sensorFaults, sentinel: armed = 'pair' } = options
  const sensors = options.sensors ?? QUIET_SENSORS()
  const scratch = (): string => {
    const dir = mkdtempSync(join(tmpdir(), 'kfsm-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }
  const [stateDir, proxyDir] = [scratch(), scratch()]
  const minted = mintLabFsSentinel({ baseDir: scratch() })
  const sentinel = armed === 'pre_planted' ? { ...minted, writeDir: '', readOnly: true } : minted
  const pair = buildLabFsSentinelMountArgs(minted)
  const mountArgs = { pair, read_bind_only: pair.slice(0, 2), pre_planted: [] }[armed]
  const liveHops: string[] = []
  const live = await serveApp(
    t,
    appContainer(PRIMARY.id, flagValues(mountArgs, '--mount'), () => undefined),
    liveHops,
  )

  const peers = options.worker === undefined ? [PROXY] : [PROXY, options.worker]
  const engine = pgForkEngine({
    ...{ network: NETWORK, servers: [{ container: DATABASE, aliases: ['db'] }], peers },
    primary: { ...PRIMARY, mountArgs },
  })
  const networksOf = (name: string): Record<string, { IPAddress: string }> =>
    JSON.parse(
      engine.answer([
        ...['inspect', '--type', 'container', '--format'],
        ...['{{json .NetworkSettings.Networks}}', name],
      ]) ?? '{}',
    )
  const apps = new Map<string, AppContainer & { readonly name: string }>()
  const portAt = new Map<string, number>()
  const liveLog = new LabTapStatementLog('postgres', async () => ({ kind: 'drained' }))
  const liveJournals: readonly ProveStatementJournal[] =
    liveJournal === 'empty' ? [] : [{ kind: 'wire_tap', log: liveLog }]
  const logs = clonedServerLogs(t, scratch())
  /** A search of the app on `network` reaches the cloned server there, which logs it. */
  const searchOn =
    (network: string): AppContainer['search'] =>
    text => {
      const clone = engine.clones.find(c => flagValues(c, '--network')[0] === network)
      const server = flagValues(clone ?? [], '--name')[0]
      if (server === undefined) throw new Error(`no database server on ${network}`)
      if (logState === 'readable') logs.search(server, appSql, text)
      liveLog.observe({
        event: { protocol: 'postgres', message: 'query', sql: interpolatedSearch(text) },
        connectionId: 'conn-1',
        peer: { kind: 'attested', containerId: PRIMARY.id, containerName: PRIMARY.name },
      })
    }
  const cli: DockerRunner = async argv => {
    const [verb] = argv
    const target = argv.at(-1) ?? ''
    const app = [...apps.values()].find(a => a.id === target || a.name === target)
    if (app !== undefined) {
      if (verb === 'stop') return ''
      if (verb === 'start') {
        app.ended.clear()
        app.boots += 1
        return ''
      }
      if (argv[4] === '{{.State.Health.Status}}') return 'healthy'
      if (argv[4] === '{{json .State}}')
        return JSON.stringify({ Running: true, Status: 'running', ExitCode: 0, OOMKilled: false })
      if (argv[4]?.includes('.State.Pid'))
        return JSON.stringify([
          ...[app.id, `2026-01-01T00:00:0${app.boots - 1}Z`, 100 + app.boots, true],
          networksOf(app.name),
        ])
    }
    // The worker's image has a health check, so its clone is ready once the engine calls it healthy.
    if (options.worker !== undefined && verb === 'image' && argv.includes('{{json .Config}}'))
      return JSON.stringify({ Healthcheck: { Test: ['CMD', 'true'] } })
    const launched = engine.forkApps.length
    const answered = engine.answer(argv) ?? ''
    if (engine.forkApps.length > launched) {
      const name = flagValues(argv, '--name')[0] ?? ''
      const search = searchOn(flagValues(argv, '--network')[0] ?? '')
      const container = { ...appContainer(idOf(name), flagValues(argv, '--mount'), search), name }
      apps.set(name, container)
      const { port } = await serveApp(t, container)
      for (const { IPAddress } of Object.values(networksOf(name))) portAt.set(IPAddress, port)
    }
    return answered
  }
  // Only a stack with a worker has a container to freeze.
  if (options.worker !== undefined)
    for (const read of ['resolveCgroup', 'processes'] as const)
      t.mock.method(LOCAL_CONTAINER_HOST, read, SCRIPTED_HOST[read])
  const engineCli = options.worker === undefined ? cli : freezableEngine(cli)
  const { docker } = withForkIngress(fromTest(t), engineCli, CANNED_OK)
  await serveForkSocket(fromTest(t), proxyDir, target => {
    const port = portAt.get(target.split(':')[0] ?? '')
    return port === undefined ? undefined : loopbackApp(port)
  })
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  const now = Date.now()
  writeLabRunRecord(stateDir, {
    ...{ version: 1, runId: RUN, networkName: NETWORK, containerNames: [PRIMARY.name] },
    ...{ containerIds: [PRIMARY.id], volumes: [], startedAt: now, updatedAt: now },
    pid: process.pid,
  })
  const template: LabForkTemplate = {
    runArgs: {
      ...{ containerName: PRIMARY.name, networkName: NETWORK, runId: RUN, serviceName: 'app' },
      ...{ imageName: 'kovo-lab-img-app:local', cmd: ['node', 'server.js'], internalPort: 3000 },
      ...{ env: { DATABASE_URL: 'postgres://app:pw@db:5432/appdb' }, extraEnv: {}, mountArgs },
      ...{ memoryLimit: '512m', cpus: '1.0', pidsLimit: 128, user: '10001:10001' },
      ...{ networkAliases: ['app'], extraLabels: { 'dev.kovo.owner-pid': '4242' } },
      resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
      networkIdentity: { kind: 'service_aliases' },
    },
    ...{ primaryContainer: PRIMARY, proxyContainer: PROXY.container, proxyDir },
    ...{ liveOrigin: live.origin, internalPort: 3000 },
    ...{ healthPath: '/health', healthTimeoutMs: 3_000 },
  }
  const router = hostBootedForks({
    ...{ docker, supervisor, s0: new S0Ledger(), relayImage: { kind: 'lab_proxy_default' } },
    exec: {
      run: (argv, signal) => docker([...argv], signal),
      ...{ listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS },
    },
    discover: async () => ({
      kind: 'discovered',
      conns: [
        {
          ...{ engine: 'postgres', container: DATABASE, user: 'app', database: 'appdb' },
          auth: { kind: 'container_local' },
        },
      ],
    }),
    templateFor: () => template,
    dbFronts: () => () => [],
    forkResolverFor: () => ({ kind: 'engine_internal' }),
    fsSentinelFor: () => sentinel,
    watchForkSensors: sensors.watchForkSensors,
  })
  t.after(() => router.disposeAll())

  /** Each checked-out fork exactly as the lab launched it. */
  const forks: LaunchedForkUniverse[] = []
  const launched = router.portFor(RUN)
  const port: LabForkPort = {
    forkability: signal => launched.forkability(signal),
    prewarm: signal => launched.prewarm(signal),
    fork: async <N extends ForkNeed>(signal: AbortSignal, need: N) => {
      const out = await launched.fork(signal, need)
      if (out.kind !== 'forked') return out
      forks.push(out.fork)
      return { kind: 'forked', fork: { ...out.fork, ...swap(out.fork) } } as LabForkOutcome<N>
    },
  }
  const canary = new CanaryBroker()
  await canary.startListener({ host: '127.0.0.1', port: 0 })
  t.after(async () => {
    await canary.stopListener()
    canary.closeOob()
  })
  const { host, counters } = loopbackProveHost(t, live.origin, PERSONAS, {
    forkUniverse: boundForkUniverse(port),
    fsSentinels: labFsSentinelPortOf(sentinel, 'unused'),
    planeCaptures: planesOf(sensors),
    statementJournal: { kind: 'bound', journals: () => liveJournals },
    oobCustody: bindBrokerOobCustody(canary, RUN, live.origin, {
      ...{ kind: 'lab', origins: new Set([live.origin]), relay: 'bound' },
      targetContainers: () => new Set([PRIMARY.id]),
    }),
    ...(sensorFaults && { sensorFaults }),
  })
  const count = (name: string): number => counters.get(name) ?? 0
  const { forkApps } = engine
  return { host, count, forks, liveHops, sentinel, port: launched, router, forkApps }
}
export type BootedForkLab = Awaited<ReturnType<typeof bootedForkLab>>
