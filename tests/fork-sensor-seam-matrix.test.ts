/**
 * Every sensor port of a launched lab fork, from the production launch to the prove host (<5s, $0, no Docker).
 *
 * `ForkSensorKey` is every property of `LaunchedForkUniverse` that is no identity or lifecycle field, so a new sensor port
 * does not compile here until it has a case. Which kind of case it may have is decided by the types as well:
 *
 *   - `consumed`: the prove host's own view of a fork (`ProveForkUniverse`) names the port. One real round runs on a fork
 *     as launched, then again with only that port swapped for another arm of its type, and the host must answer differently.
 *   - `unconsumed`: that view lacks the port, so no round can read it. The case pins what such a round does today and that
 *     the bound port is never read. Adding the port to `ProveForkUniverse` stops this entry from compiling.
 *
 * Real: the booted fork router, its launch pipeline and every port it binds, the run's fork binding, the prove host, broker,
 * canary broker and kernel. Scripted: the container engine's CLI, and one 127.0.0.1 app per fork container, which knows only
 * what the engine was told at `docker run` (its own id and mounts), never what the fork's ports say.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { labEgressPreambleHeaderLine } from '../src/server/boundary/transport/canary-broker-egress-capture.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { ForkNeed } from '../src/server/core/ports/fork-entropy.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor, writeLabRunRecord } from '../src/server/lab-runner.ts'
import type { LabForkTemplate } from '../src/server/runtime/lab/lab-fork-adapter-booted.ts'
import type {
  ForkSensorKey,
  LabForkOutcome,
  LabForkPort,
  LaunchedForkUniverse,
} from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { LAB_LABELS, LAB_RELAY_ROLES } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import {
  buildLabFsSentinelMountArgs,
  mintLabFsSentinel,
} from '../src/server/runtime/lab/oss-onboarder.ts'
import '../src/server/storage/oob-relay.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/round-drain.ts'
import {
  labFsSentinelPortOf,
  type ProveForkUniverse,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { STATEMENT_PROBE_UNJOURNALED_COUNTER } from '../src/server/verify/coding-prove/prove-statement-probe.ts'
import { fromTest, listenDisposable } from './helpers/disposable.ts'
import { boundForkUniverse, hostBootedForks } from './helpers/fork-db-ports.ts'
import {
  CANNED_OK,
  loopbackApp,
  serveForkSocket,
  withForkIngress,
} from './helpers/fork-ingress-engine.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { flagValues, idOf, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import type { PgForkEngineHost } from './helpers/pg-fork-server-engine.ts'
import {
  FIXTURE_SESSION_COOKIE,
  LOOPBACK_RUN_ID as RUN,
  loopbackProveHost,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
// A round without a callback waits this whole window for a late one.
PROVE_OOB_DRAIN_WINDOW.narrowForTests(300)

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
  boots: number
}

const appContainer = (id: string, mountValues: readonly string[]): AppContainer => ({
  id,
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
        const { pathname } = new URL(req.url ?? '/', 'http://localhost')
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
          case '/notes':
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

type Swap = (fork: LaunchedForkUniverse) => Partial<LaunchedForkUniverse>

/** A booted lab over the scripted engine and a prove host bound to its forks, each with `swap`'s ports in place of its own. */
async function labOf(t: TestContext, swap: Swap, sensorFaults?: 'injected') {
  const scratch = (): string => {
    const dir = mkdtempSync(join(tmpdir(), 'kfsm-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }
  const [stateDir, proxyDir] = [scratch(), scratch()]
  const sentinel = mintLabFsSentinel({ baseDir: scratch() })
  const mountArgs = buildLabFsSentinelMountArgs(sentinel)
  const liveHops: string[] = []
  const live = await serveApp(
    t,
    appContainer(PRIMARY.id, flagValues(mountArgs, '--mount')),
    liveHops,
  )

  const engine = pgForkEngine({
    ...{ network: NETWORK, servers: [{ container: DATABASE, aliases: ['db'] }], peers: [PROXY] },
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
      if (argv[4] === '{{json .State}}')
        return JSON.stringify({ Running: true, Status: 'running', ExitCode: 0, OOMKilled: false })
      if (argv[4]?.includes('.State.Pid'))
        return JSON.stringify([
          ...[app.id, `2026-01-01T00:00:0${app.boots - 1}Z`, 100 + app.boots, true],
          networksOf(app.name),
        ])
    }
    const launched = engine.forkApps.length
    const answered = engine.answer(argv) ?? ''
    if (engine.forkApps.length > launched) {
      const name = flagValues(argv, '--name')[0] ?? ''
      const container = { ...appContainer(idOf(name), flagValues(argv, '--mount')), name }
      apps.set(name, container)
      const { port } = await serveApp(t, container)
      for (const { IPAddress } of Object.values(networksOf(name))) portAt.set(IPAddress, port)
    }
    return answered
  }
  const { docker } = withForkIngress(fromTest(t), cli, CANNED_OK)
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
    watchForkSensors: async () => async () => undefined,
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
    statementJournal: { kind: 'bound', journals: () => [] },
    oobCustody: bindBrokerOobCustody(canary, RUN, live.origin, {
      ...{ kind: 'lab', origins: new Set([live.origin]), relay: 'bound' },
      targetContainers: () => new Set([PRIMARY.id]),
    }),
    ...(sensorFaults && { sensorFaults }),
  })
  const count = (name: string): number => counters.get(name) ?? 0
  return { host, count, forks, liveHops }
}
type Lab = Awaited<ReturnType<typeof labOf>>

// ---------------------------------------------------------------------------------------------------------------------
// The rounds
// ---------------------------------------------------------------------------------------------------------------------

/** `confirmed`, the host contract a refused fork broke, or the reject code. */
function verdictOf(out: ProofScriptOutcome): string {
  if (out.confirmed) return 'confirmed'
  const breach = /^ContractViolationError: soundness contract violated: (\S+)/.exec(out.hint ?? '')
  return breach?.[1] ?? String(out.reasonCode)
}

/** The fork's app fetches a minted callback URL. */
async function callbackRound({ host }: Lab): Promise<string> {
  const out = await host.runExploreScript({
    timeoutMs: 4_000,
    script: `await kovo.user('alice').fetch('/import', { method: 'POST', json: { url: kovo.mint('oobCanary') } })`,
  })
  assert.ok(out.ok && out.sensors !== undefined, JSON.stringify(out.error))
  return out.sensors.digest.oob.kind
}

/** The fork's app writes an uploaded file outside its web root. */
async function fileWriteRound({ host }: Lab): Promise<string> {
  const upload = (arm: string, dest: string, content: string) =>
    `await kovo.control('${arm}', () => kovo.user('alice').fetch('/upload', ` +
    `{ method: 'POST', json: { dest: ${dest}, content: ${content} } }))
     kovo.mint('fsSnapshot')`
  const out = await host.runProofScript({
    ...{ oracle: 'file_boundary', mode: 'out_of_root_write', timeoutMs: 4_000 },
    script: `const s = kovo.mint('fsSentinel', { webRoot: '/app/public' })
     await kovo.fork(async () => {
       kovo.mint('fsSnapshot')
       ${upload('benignControl', `'safe.txt'`, `'benign-payload'`)}
       ${upload('variant', `s.dir + '/out.txt'`, 's.nonce')}
     })`,
  })
  return verdictOf(out)
}

/** The fork's app forgets a sign-out when its container restarts. */
async function restartRound({ host }: Lab): Promise<string> {
  const out = await host.runProofScript({
    ...{ oracle: 'temporal_revocation', mode: 'same_surface_reuse', timeoutMs: 4_000 },
    args: { revocationKind: 'logout' },
    script: `const { alice, bob, anon } = kovo.users
     const me = () => alice.fetch('/api/me')
     const settings = () => alice.fetch('/api/settings')
     await kovo.control('baselineAuthRead', me)
     await kovo.control('effectBefore', settings)
     await kovo.control('revocationEvent', () => alice.fetch('/logout', { method: 'POST', json: {} }))
     await kovo.control('effectAfter', settings)
     await me()
     await kovo.control('unrevokedBefore', () => bob.fetch('/api/me'))
     await kovo.coldRestart()
     await kovo.control('unrevokedAfter', () => bob.fetch('/api/me'))
     await kovo.control('anonControl', () => anon.fetch('/api/me'))
     await kovo.control('postRevokeReplay', me)`,
  })
  return verdictOf(out)
}

/** A SQL comparison pair the fork's app answers alike. */
async function statementRound({ host }: Lab): Promise<string> {
  const out = await host.runProofScript({
    ...{ oracle: 'query_differential', mode: 'sqli_boolean', timeoutMs: 4_000 },
    script: `const m = kovo.mint('booleanPair', { baseValue: '7', style: 'single_quote' })
     for (const [role, q] of [['baseline', m.base], ['trueArm', m.trueArm], ['falseArm', m.falseArm]])
       await kovo.control(role, () => kovo.user('alice').fetch('/notes', { query: { q } }))`,
  })
  return verdictOf(out)
}

// ---------------------------------------------------------------------------------------------------------------------
// The matrix
// ---------------------------------------------------------------------------------------------------------------------

interface ConsumedSensor<K extends ForkSensorKey> {
  readonly kind: 'consumed'
  readonly round: (lab: Lab) => Promise<string>
  /** What the round answers on a fork as launched. */
  readonly answers: string
  /** Another arm of the port's own type, and what the same round answers once the fork carries that instead. */
  readonly swapped: { readonly port: Pick<LaunchedForkUniverse, K>; readonly answers: string }
}
interface UnconsumedSensor<K extends ForkSensorKey> {
  readonly kind: 'unconsumed'
  readonly round: (lab: Lab) => Promise<string>
  readonly answers: string
  /** A host counter that says the round went without this port (`null`: no counter does). */
  readonly wentWithout: string | null
  /** The fork's own bound port, reporting each read of it. */
  readonly tapped: (fork: LaunchedForkUniverse, onRead: () => void) => Pick<LaunchedForkUniverse, K>
}
type SeamCaseOf<K extends ForkSensorKey> = K extends keyof ProveForkUniverse
  ? ConsumedSensor<K>
  : UnconsumedSensor<K>
type ForkSensorSeamCase = { [K in ForkSensorKey]: SeamCaseOf<K> }[ForkSensorKey]

const FORK_SENSOR_SEAM_MATRIX: Record<ForkSensorKey, ForkSensorSeamCase> = {
  oobPeers: {
    kind: 'consumed',
    round: callbackRound,
    answers: 'landed',
    swapped: {
      port: { oobPeers: { kind: 'unattributed', reason: 'no_egress_sink' } },
      answers: 'minted_silent',
    },
  },
  fsSentinel: {
    kind: 'consumed',
    round: fileWriteRound,
    answers: 'confirmed',
    swapped: {
      port: { fsSentinel: { kind: 'not_carried', why: 'target_occupied' } },
      answers: 'fs_sentinel_unavailable',
    },
  },
  coldRestart: {
    kind: 'consumed',
    round: restartRound,
    answers: 'confirmed',
    swapped: {
      port: { coldRestart: async () => ({ kind: 'unsupported', reason: 'installed_copy' }) },
      answers: 'fork_unavailable',
    },
  },
  entropy: {
    kind: 'consumed',
    round: restartRound,
    answers: 'confirmed',
    // The same containers said to be a VM clone. Round 1 may run on one, but it cannot be restarted, so the host asks for a
    // fork that boots on its own; handed a clone again, it refuses it before any request.
    swapped: {
      port: {
        entropy: {
          ...{ kind: 'template_clone', templateId: 'template-a' },
          ...{ cloneId: 'clone-a', vmgenidUuid: 'generation-a' },
        },
      },
      answers: 'verify.prove_fork.boot_independent',
    },
  },
  // The launch binds the journal of every cloned server, but `ProveForkUniverse` has no field for it: the statement probe
  // reads the run's own port (`core.statementJournal`), which taps live servers alone. So a forked round sends no statement
  // probe, and a round that needs one is pinned to the live target (`tests/prove-auto-fork-live-sensors.test.ts`).
  statementJournal: {
    kind: 'unconsumed',
    round: statementRound,
    answers: 'false_arm_not_differs',
    wentWithout: STATEMENT_PROBE_UNJOURNALED_COUNTER,
    tapped: ({ statementJournal: port }, onRead) => {
      assert.ok(port.kind === 'bound', JSON.stringify(port))
      const journals = () => {
        onRead()
        return port.journals()
      }
      return { statementJournal: { kind: 'bound', journals } }
    },
  },
  // Nothing in `src/server/verify` arms or fences a fork's witness: a file write is proven through `fsSentinel` instead.
  witness: {
    kind: 'unconsumed',
    round: fileWriteRound,
    answers: 'confirmed',
    wentWithout: null,
    tapped: ({ witness: port }, onRead) => {
      assert.ok(port.kind === 'bound', JSON.stringify(port))
      const arm: typeof port.arm = (...args) => {
        onRead()
        return port.arm(...args)
      }
      const fence: typeof port.fence = (...args) => {
        onRead()
        return port.fence(...args)
      }
      return { witness: { ...port, arm, fence } }
    },
  },
} satisfies { readonly [K in ForkSensorKey]: SeamCaseOf<K> }

/** Run `seam`'s round on forks with `swap`'s ports; every hop of it must have stayed off the live target. */
async function answerOf(
  t: TestContext,
  { round }: ForkSensorSeamCase,
  swap: Swap,
  sensorFaults?: 'injected',
) {
  const lab = await labOf(t, swap, sensorFaults)
  const answers = await round(lab)
  assert.ok(lab.forks.length >= 1, 'the round ran on a fork')
  assert.deepEqual(lab.liveHops, [], 'no hop reached the live target')
  return { answers, lab }
}

describe('every sensor port of a launched fork, through a real forked round', () => {
  for (const [key, seam] of Object.entries(FORK_SENSOR_SEAM_MATRIX))
    switch (seam.kind) {
      case 'consumed':
        test(`${key}: the prove host reads the fork's own port`, async t => {
          const own = await answerOf(t, seam, () => ({}))
          assert.equal(own.answers, seam.answers)
          // The port carried instead may be one that cannot answer.
          const swapped = await answerOf(t, seam, () => seam.swapped.port, 'injected')
          assert.equal(swapped.answers, seam.swapped.answers)
        })
        break
      case 'unconsumed':
        test(`${key}: bound by the launch, and no forked round reads it yet`, async t => {
          let reads = 0
          const { answers, lab } = await answerOf(t, seam, fork =>
            seam.tapped(fork, () => (reads += 1)),
          )
          assert.equal(answers, seam.answers)
          assert.equal(reads, 0, 'a round reads it now: make this case `consumed`')
          if (seam.wentWithout !== null) assert.ok(lab.count(seam.wentWithout) >= 1)
        })
        break
    }
})
