/**
 * What a booted lab hands a run session, with both ends real (`<5s`, no Docker): the process's shared `LabRunner` boots the
 * lab, `runRunSession` opens over it, and the engine's own seam and prover run on that session. Scripted are the container
 * engine with the app (`helpers/booted-lab-engine.ts`, reached through a `docker` on `PATH`) and the kernel's sensor daemon.
 *
 *   - Statements: what the sensor daemon saw SQLite prepare decides a query proof.
 *   - Callbacks: one from the target's container counts, one from another container of the lab or from another lab does
 *     not. A name that the target looks up is recorded for the run, and tagged with the watched secret it carries.
 *   - Copies: a run that adopted the lab records their launches, and the sensors watch each before the run gets it.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { connect, type Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, test, type TestContext } from 'node:test'
import { labRunIds } from '../src/server/core/ids/lab-ids.ts'
import {
  labEgressPreambleHeaderLine,
  registerWatchedRunSecret,
} from '../src/server/boundary/transport/canary-broker-egress-capture.ts'
import { dnsQnameForms } from '../src/server/boundary/transport/canary-broker-dns.ts'
import { bridgeLabDnsQuery } from '../src/server/boundary/transport/canary-broker-lab-dns.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import { buildV9LiveSeam } from '../src/server/engine/live-adapters.ts'
import { getSharedLabRunner } from '../src/server/lab-runner.ts'
import { runRunSession, type RunSession } from '../src/server/orchestration/run-session.ts'
import { sessionSeamRunFields } from '../src/server/orchestration/run-session-turn-sources.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { labExtServicesBinding } from '../src/server/runtime/lab/lab-ext-binding.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { SINKHOLE_SOCKET_FILE } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/round-drain.ts'
import {
  bootedLabEngine,
  startWebLab,
  type BootedLabEngine,
  type Launched,
} from './helpers/booted-lab-engine.ts'
import { fromTest } from './helpers/disposable.ts'
import { dockerOnPath } from './helpers/docker-on-path.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'
import { loopbackSensorDaemon, sensorFrame } from './helpers/kovo-sensor-bpf-loopback.ts'
import { dnsQueryMessage } from './helpers/lab-dns-sinkhole.ts'
import { realGrant } from './helpers/real-grant.ts'
import { realRunStore, type RealRunStore } from './helpers/real-run-store.ts'
import { mountSourceRepo, sourceDirOf } from './helpers/source-repo.ts'
import { withEnv } from './helpers/with-env.ts'

type Hook = Pick<TestContext, 'after'>

/** The run the lab is booted under, as the app does it; another one adopts the lab, as the CLI does it. */
const OWNER = randomUUID()
/** An adopter: `kovo scan` boots its lab under an id of its own and scans under another. */
const ADOPTER = randomUUID()
/** The sensors tell containers apart by their Linux control groups. */
const skip = process.platform !== 'linux'
const SESSION_HEADER = 'X-App-Session'
let engine: BootedLabEngine
let origin = ''
/** Where the lab stores its own events, each under the id it was booted under. */
let labStore: RealRunStore
/** Where the callback listener of the run is; a relay outside Kovo forwards to it what the lab's egress listener lets out. */
let callbackPort = 0
/** What the app does with a request, and what it answers with in `said`; each test sets its own. */
let onRequest: (url: URL, body: string, self: Launched) => Promise<unknown> = async () => {}

/** Ends what the file holds, the newest first. */
const ends: (() => unknown)[] = []
const ofFile: Hook = { after: end => void ends.unshift(end as () => unknown) }
after(async () => {
  for (const end of ends) await end()
})

before(async () => {
  const dir = mkdtempSync(join(tmpdir(), 'seam-lab-'))
  engine = bootedLabEngine(ofFile, {
    pid: process.pid, // the sensors look up the control group of a live process
    app: self => (req, res) => {
      let body = ''
      req.on('data', chunk => (body += String(chunk)))
      req.on('end', () => {
        onRequest(new URL(req.url ?? '/', 'http://app'), body, self).then(
          said =>
            void res
              .writeHead(200, { 'content-type': 'application/json' })
              .end(JSON.stringify({ ok: true, said })),
          (error: unknown) => void res.writeHead(500).end(String(error)),
        )
      })
    },
  })
  const path = await dockerOnPath(ofFile, dir, engine.docker)
  const relaySocketPath = join(dir, 'relay.sock')
  const forward = (client: Socket): void => {
    const listener = connect(callbackPort, '127.0.0.1')
    for (const end of [client, listener]) end.on('error', () => end.destroy())
    client.pipe(listener).pipe(client)
  }
  await listenDisposableStream(fromTest(ofFile), forward, { socketPath: relaySocketPath })
  const env = withEnv({
    ...{ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_LAB_STATE_DIR: join(dir, 'state') },
    ...{ KOVO_CANARY_RELAY_SOCKET: relaySocketPath, PATH: path },
    DOCKER_HOST: 'unix:///run/kovo-test/docker.sock',
    HOME: dir, // no VM snapshots here: a copy boots its own container
  })
  const runner = getSharedLabRunner()
  ofFile.after(async () => {
    await runner.stopAll()
    env[Symbol.dispose]()
    rmSync(dir, { recursive: true, force: true })
  })
  labStore = realRunStore(end => ofFile.after(end), { runs: [OWNER] })
  origin = (await startWebLab(runner, dir, { runId: OWNER, storage: labStore.store })).origin
})

/** Drives the session of `runId` on the lab, its sensors and services bound as a scan binds them. */
async function scan<R>(
  t: Hook,
  { runId, kind }: { readonly runId: string; readonly kind: 'llm' | 'null' },
  drive: (at: Awaited<ReturnType<typeof boundSession>>) => Promise<R>,
) {
  const alice = { handle: 'alice', authKind: 'header', headerName: SESSION_HEADER } as const
  const personas = [{ ...alice, secret: 'sess-alice-77aa10bc' }]
  const { graph, run, stored } = realGrant(t, { runId, origins: [origin], personas })
  mountSourceRepo(stored.store.directory, stored.projectId)
  const runner = getSharedLabRunner()
  if (runId !== OWNER) runner.adoptLabTarget(runId, labRunIds.of(OWNER))
  const socketDir = mkdtempSync(join(tmpdir(), 'seam-ext-'))
  t.after(() => rmSync(socketDir, { recursive: true, force: true }))
  const host = await LabExternalServicesHost.create(
    { issuer: 'http://mock-idp:8080', tokenLifetimeSec: 300, captureBudgetBytes: 1 << 20 },
    { statePath: join(socketDir, 'ext.json'), socketDir, loopback: 'enabled', nowMs: Date.now },
  )
  const endpoints = await host.start()
  const { signal } = graph
  const binding = labExtServicesBinding({ host, endpoints, signal, close: () => host.close() })
  const daemon = await loopbackSensorDaemon(t)
  const sensorJournal = { ...binding.sensorJournal, socketPath: daemon.socketPath }
  await runner.bindExternalServices(runId, { ...binding, sensorJournal }, { kind: 'lab' }, signal)
  try {
    const out = await runRunSession(
      graph,
      run,
      {
        ...{ kind, worker: { title: 'Scan', objective: 'Scan the lab' }, prepare: () => run },
        drive: async session => {
          const at = boundSession(session, daemon)
          return drive(at).finally(() => at.bridge.close())
        },
      },
      sourceDirOf(graph.storage, run.id),
    )
    return { out, events: stored.events() }
  } finally {
    await runner.releaseExternalServices(runId)
  }
}

/** Looks `name` up the way the app in `from` does: the lab's sinkhole relays the query with the address it saw. */
const lookUp = (from: Launched, name: string): Promise<void> =>
  new Promise((done, failed) => {
    const [endpoint] = from.endpoints.values()
    const query = dnsQueryMessage(name)
    const head = Buffer.alloc(11)
    head.set([1, ...(endpoint?.ip ?? '').split('.').map(Number)])
    for (const [i, n] of [40_000, 53, query.length].entries()) head.writeUInt16BE(n, 5 + 2 * i)
    const { Source: dir } = engine.relayOf('net-sinkhole').mounts[0] ?? {}
    const socket = connect(join(String(dir), SINKHOLE_SOCKET_FILE))
    socket.on('connect', () => socket.write(Buffer.concat([head, query])))
    socket.on('data', () => socket.end()).on('error', failed)
    socket.on('close', () => done())
  })

/** A container with the same id in the lab booted under `labRunId`: that lab's listener signs what it sends. */
const inLab = (self: Launched, labRunId: string): Launched => ({
  ...self,
  fetchOut: async url => {
    const line = labEgressPreambleHeaderLine({ runId: labRunId, containerId: self.id, connId: 'c' })
    const [name = '', value = ''] = line.trim().split(': ')
    const { pathname } = new URL(url)
    const answer = await fetch(`http://127.0.0.1:${callbackPort}${pathname}`, {
      headers: { [name]: value },
    })
    return `HTTP/1.1 ${answer.status}\r\n\r\n${await answer.text()}`
  },
})

/** The runtime an engine gets for `session`. */
function boundSession(
  session: RunSession,
  daemon: Awaited<ReturnType<typeof loopbackSensorDaemon>>,
) {
  const seam = {
    ...buildV9LiveSeam(session, { kind: 'disabled_no_llm' }),
    ...sessionSeamRunFields(session, undefined),
  }
  return { session, daemon, bridge: buildCodingSwarmRuntimeFromSeam(seam, session.run) }
}

const proofsOnTheLabBy = (runId: string) => () => {
  /** One session shows the sensor's log; the callbacks are signed for a run, so each proves its own. */
  const isCallbacksOnly = skip || runId !== OWNER
  let at: ReturnType<typeof boundSession>
  let finish: () => void = () => {}
  let scanned: Promise<unknown>

  before(async () => {
    await new Promise<void>((opened, failed) => {
      scanned = scan(ofFile, { runId, kind: 'null' }, async now => {
        at = now
        const { canaryBroker } = now.session.graph
        const { port } = await canaryBroker.startListener({ host: '127.0.0.1', port: 0 })
        callbackPort = port ?? assert.fail('the run has no callback listener')
        ofFile.after(() => canaryBroker.stopListener())
        opened()
        return new Promise<void>(end => (finish = end))
      })
      scanned.catch(failed)
    })
  })
  after(async () => {
    finish()
    await scanned
  })
  const prove = (input: { oracle: string; mode?: string; script: string }) =>
    at.bridge.runtime.kernel.runProofScript(input)

  /** Proves the search of an app that runs `statementOf` what it was asked for. */
  const search = async (
    t: TestContext,
    statementOf: (q: string) => { readonly sql: string; readonly bind: readonly string[] },
  ) => {
    const db = new DatabaseSync(':memory:')
    t.after(() => db.close())
    db.exec("CREATE TABLE items (id INTEGER, title TEXT); INSERT INTO items VALUES (7, 'x')")
    const { socket, watchAdd } = await at.daemon.client
    onRequest = async ({ searchParams }) => {
      const q = searchParams.get('q')
      if (q === null) return
      const { sql, bind } = statementOf(q)
      const statement = { sql: Buffer.from(sql).toString('base64'), truncated: false }
      const cgroupId = watchAdd.cgroupIds[0]
      socket.write(sensorFrame({ type: 'sqlite_prepare', cgroupId, ...statement }))
      db.prepare(sql).all(...bind)
    }
    // A proof reads the sensor's log only once the target prepared a statement: its own traffic before the scan.
    await (await fetch(`${origin}/items?q=7`)).text()
    await new Promise(resolve => setTimeout(resolve, 50))
    return prove({
      ...{ oracle: 'query_differential', mode: 'sqli_boolean' },
      script: `const m = kovo.mint('booleanPair', { baseValue: '7', style: 'single_quote' })
        for (const [role, q] of [['baseline', m.base], ['trueArm', m.trueArm], ['falseArm', m.falseArm]])
          await kovo.control(role, () => kovo.user('alice').fetch('/items', { query: { q } }))`,
    })
  }

  test(
    'a statement that the sensor saw the input break out of confirms',
    { skip: isCallbacksOnly },
    async t => {
      const sqlOf = (q: string) => `SELECT id FROM items WHERE title = '${q}'`
      const out = await search(t, q => ({ sql: sqlOf(q), bind: [] }))
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.match(JSON.stringify(out.receipt), /statement_journal/)
    },
  )

  test('clean twin: a bound statement does not', { skip: isCallbacksOnly }, async t => {
    const out = await search(t, q => ({ sql: 'SELECT id FROM items WHERE title = ?', bind: [q] }))
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })

  /** Proves a preview whose URLs `caller` fetches. */
  const preview = async (caller: (self: Launched) => Launched) => {
    using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(300)
    let isFetched = false
    // The kernel orders a callback strictly inside its request, on millisecond clocks.
    const pause = () => new Promise(resolve => setTimeout(resolve, 5))
    onRequest = async ({ pathname }, body, self) => {
      if (pathname !== '/preview') return
      const { url } = JSON.parse(body) as { url: string }
      if (!url.startsWith('http://')) return
      await pause()
      const answer = await caller(self).fetchOut(url)
      isFetched ||= answer.startsWith('HTTP/1.1 200')
      await pause()
      return answer.slice(answer.indexOf('\r\n\r\n') + 4)
    }
    const ask = (url: string) =>
      `kovo.user('alice').fetch('/preview', { method: 'POST', json: { url: ${url} } })`
    const out = await prove({
      oracle: 'oob_custody',
      script: `const live = kovo.mint('oobCanary')
        const inert = kovo.mint('oobCanary', { carrier: 'inert' })
        await kovo.control(() => ${ask('inert')})
        await kovo.probe(() => ${ask('live')})`,
    })
    assert.ok(isFetched, 'the callback reached the host')
    return out
  }

  test('TP twin: a callback from the container of the target confirms', async () => {
    const out = await preview(self => self)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  test('clean twin: a callback from another container of the lab does not', async () => {
    const out = await preview(() => engine.relayOf('proxy'))
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'oob_self_hit')
  })

  test('clean twin: a callback that another lab signed does not', async () => {
    const out = await preview(self => inLab(self, randomUUID()))
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'oob_self_hit')

    const { canaryBroker } = at.session.graph
    const { token, httpUrl } = canaryBroker.mintCanary(runId, 'another lab')
    await inLab(engine.containerOf('web'), randomUUID()).fetchOut(httpUrl)
    const peers = canaryBroker.checkCanary(token, { runId }).hits.map(hit => hit.peerAttestation)
    assert.deepEqual(peers, [{ kind: 'unattested', reason: 'foreign_run' }])
  })

  test('a name that the target looks up is a callback of the run, unless another lab saw it', async () => {
    const { canaryBroker } = at.session.graph
    const { token } = canaryBroker.mintCanary(runId, 'lookup')
    const hits = () => canaryBroker.checkCanary(token, { runId }).hits
    const web = engine.containerOf('web')
    const name = `${token}.callback.example`
    const peer = { runId: randomUUID(), containerId: web.id, connId: 'c' }
    bridgeLabDnsQuery({ ...dnsQnameForms(name), peer, peerIp: '10.88.0.9', qtype: 1 })
    assert.deepEqual(hits(), [], 'another lab')

    await lookUp(web, name)
    const [hit, ...more] = hits()
    assert.deepEqual(more, [])
    assert.equal(hit?.protocol, 'dns')
    assert.ok(hit.peerAttestation?.kind === 'attested', JSON.stringify(hit))
    assert.equal(hit.peerAttestation.runId, OWNER)
    assert.equal(hit.peerAttestation.containerId, web.id)
  })

  test('a looked-up name that carries a secret the run watches is tagged, and the secret cut out', async t => {
    const secretOf = (owner: string) => {
      const value = `s${randomUUID().replaceAll('-', '')}`
      t.after(registerWatchedRunSecret(owner, { secretKind: 'fs_sentinel', value }))
      return value
    }
    const [mine, others] = [secretOf(runId), secretOf(randomUUID())]
    const seen = labStore.events('lab.net_sinkhole.witness').length
    await lookUp(engine.containerOf('web'), `${mine}.${others}.example`)
    const [witness, ...more] = labStore.events('lab.net_sinkhole.witness').slice(seen)
    assert.deepEqual(more, [])
    const secretSha256 = createHash('sha256').update(mine).digest('hex')
    assert.deepEqual(witness?.detail.watchedSecrets, [{ secretKind: 'fs_sentinel', secretSha256 }])
    assert.equal(witness.detail.runId, OWNER)
    const stored = JSON.stringify(witness)
    assert.ok(!stored.includes(mine) && !stored.includes(others), stored)
  })
}
describe('a proof on the lab itself', proofsOnTheLabBy(OWNER))
describe('a proof on a lab the run adopted', proofsOnTheLabBy(ADOPTER))

test('the copies of an adopted lab are watched before the run gets them, and their launches recorded', async t => {
  onRequest = async () => {}
  const scanRun = { runId: randomUUID(), kind: 'llm' } as const
  const { out, events } = await scan(t, scanRun, async ({ session, daemon }) => {
    const { forkUniverse } = session
    assert.ok(forkUniverse.kind === 'bound', forkUniverse.kind)
    const checkout = await forkUniverse.port.fork(t.signal, 'explore', FRESH_STATE)
    const watched = daemon.requests.filter(({ op }) => op === 'watch_add').length
    return { checkout, watched }
  })
  assert.ok(out.checkout.kind === 'forked', JSON.stringify(out.checkout))
  const { forkId } = out.checkout.fork
  const launches = events.filter(e => e.kind === 'fork_launch.settled').map(e => e.detail)
  const launched = launches.filter(({ outcome }) => outcome === 'launched')
  assert.ok(
    launched.some(launch => launch.forkId === forkId),
    JSON.stringify(launches),
  )
  if (!skip) assert.ok(out.watched > 1, 'the lab, then the copy')
})
