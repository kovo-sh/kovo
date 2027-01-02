/**
 * What a private copy of a lab brings to a proof, with both ends real (`<5s`, no Docker): `LabRunner` boots the lab and
 * copies it, `runForkUniverseBinding` hands the copies to the prove host, and the kernel judges. Only the container engine
 * and the app are scripted (`helpers/booted-lab-engine.ts`): each container runs a process of the app of its own.
 *
 *   - Restart: an app that keeps ended sessions in memory serves them again after the engine restarted its copy.
 *   - Files: a write outside the upload folder is found in the folder that the copy itself mounts.
 *   - Callbacks: a URL fetched by the copy is credited to it, through the egress listener the lab bound at its boot.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, RequestListener } from 'node:http'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { renderExploreRun } from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import {
  labForkDbSnapshots,
  runForkUniverseBinding,
} from '../src/server/orchestration/run-fork-prewarm.ts'
import { runOobTargetScope } from '../src/server/orchestration/run-session.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/round-drain.ts'
import { labFsSentinelPortOf } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { mintLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import '../src/server/storage/oob-relay.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import {
  bootedLabEngine,
  startWebLab,
  type LabApp,
  type Launched,
} from './helpers/booted-lab-engine.ts'
import {
  LOOPBACK_RUN_ID,
  loopbackProveHost,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import { withEnv } from './helpers/with-env.ts'

const PERSONAS: readonly LoopbackPersona[] = ['alice', 'bob'].map(handle => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-7d20a4c911` },
}))

/** A booted lab of `app`, and the prove host of a run on it. */
async function labRun(t: TestContext, app: LabApp) {
  const dir = mkdtempSync(join(tmpdir(), 'seam-copy-'))
  const relaySocketPath = join(dir, 'relay.sock')
  // No VM snapshots in this home: a copy boots its own container.
  const env = withEnv({
    ...{ KOVO_ALLOW_LOCAL_LAB: '1', HOME: dir, KOVO_CANARY_RELAY_SOCKET: relaySocketPath },
  })
  const canary = new CanaryBroker()
  await canary.startListener({ host: '127.0.0.1', port: 0, relaySocketPath })
  const engine = bootedLabEngine(t, { app })
  const { docker, listSqliteFiles } = engine
  const runner = new LabRunner({ docker, listSqliteFiles, stateDir: join(dir, 'state') })
  t.after(async () => {
    await runner.stopAll()
    await canary.stopListener()
    canary.closeOob()
    env[Symbol.dispose]()
    rmSync(dir, { recursive: true, force: true })
  })
  const fsSentinelMount = mintLabFsSentinel({ baseDir: dir })
  const { origin } = await startWebLab(runner, dir, { runId: LOOPBACK_RUN_ID, fsSentinelMount })
  const scope = runOobTargetScope(runner.oobPeerTopologyFor(LOOPBACK_RUN_ID))
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS, {
    forkUniverse: runForkUniverseBinding(
      ...([runner, LOOPBACK_RUN_ID, { kind: 'lab' }, labForkDbSnapshots] as const),
    ),
    fsSentinels: labFsSentinelPortOf(fsSentinelMount, 'no lab'),
    oobCustody: bindBrokerOobCustody(canary, LOOPBACK_RUN_ID, origin, scope),
  })
  return { host, counters, live: engine.containerOf('web'), fsSentinelMount }
}

const whoOf = (headers: IncomingMessage['headers']): string | null =>
  PERSONAS.find(p => p.token === headers['x-fixture-session'])?.handle ?? null

/** Answers with what `reply` makes of a request and its JSON body. */
const answering =
  (reply: (req: IncomingMessage, json: Record<string, string>) => unknown): RequestListener =>
  (req, res) => {
    let raw = ''
    req.on('data', chunk => (raw += String(chunk)))
    req.on('end', () => {
      void (async () => {
        const body = await reply(req, raw === '' ? {} : (JSON.parse(raw) as Record<string, string>))
        res.writeHead(body === null ? 401 : 200, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body ?? { error: 'signed out' }))
      })()
    })
  }

describe('a sign-out and a restart of the copy', () => {
  const SCRIPT = `
const { alice, bob, anon } = kovo.users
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
await kovo.control('postRevokeReplay', me)`

  const prove = async (t: TestContext, keeps: 'in memory' | 'in the database') => {
    const databases = new Map<Launched, Set<string>>()
    /** What each start of a container answered alice's own page with. */
    const answers = new Map<Launched, number[][]>()
    const { host, counters, live } = await labRun(t, self => {
      const statuses: number[] = []
      answers.set(self, [...(answers.get(self) ?? []), statuses])
      const database = databases.get(self) ?? new Set<string>()
      databases.set(self, database)
      const ended = keeps === 'in memory' ? new Set<string>() : database
      return answering(({ headers, method, url }) => {
        if (url === '/health') return { ok: true }
        const who = whoOf(headers)
        const isServed = who !== null && !ended.has(who)
        if (who === 'alice' && url === '/api/me') statuses.push(isServed ? 200 : 401)
        if (!isServed) return null
        if (method === 'POST') ended.add(who)
        return url === '/api/me' ? { id: `u-${who}`, email: `${who}@fixture-a.test` } : { who }
      })
    })
    const out = await host.runProofScript({
      ...{ oracle: 'temporal_revocation', mode: 'same_surface_reuse', timeoutMs: 4_000 },
      ...{ args: { revocationKind: 'logout' }, script: SCRIPT },
    })
    const copies = [...answers].filter(([self]) => self !== live).map(([, starts]) => starts)
    const restarted = copies.filter(starts => starts.length > 1)
    const count = (name: string) => counters.get(`coding_prove.cold_restart.${name}`) ?? 0
    assert.equal(live.boots, 1, 'the lab itself never restarted')
    return { out, restarted, count }
  }

  test('ended sessions kept in memory are served again: confirms', async t => {
    const { out, restarted, count } = await prove(t, 'in memory')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.oracle, 'temporal_revocation')
    const round = [[200, 401], [200]]
    assert.deepEqual(restarted, [round, round], 'each round restarted its own copy, once')
    assert.equal(count('restarted'), 2)
    assert.ok(count('auto_reauth_disabled') > 0)
  })

  test('clean twin: ended sessions kept in the database stay ended', async t => {
    const { out, restarted } = await prove(t, 'in the database')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(JSON.stringify(out), /probe_not_served/)
    assert.equal(restarted.length, 1, 'the restart did run')
  })
})

describe('an upload that leaves its folder', () => {
  const SCRIPT = `
const s = kovo.mint('fsSentinel', { webRoot: '/app/public' })
const upload = (dest, content) =>
  kovo.user('anonymous').fetch('/upload', { method: 'POST', json: { dest, content } })
await kovo.fork(async () => {
  kovo.mint('fsSnapshot')
  await kovo.control('benignControl', () => upload('safe.txt', 'benign-payload'))
  kovo.mint('fsSnapshot')
  await kovo.control('variant', () => upload(s.dir + '/out.txt', s.nonce))
  kovo.mint('fsSnapshot')
})`

  const prove = async (t: TestContext, follows: 'any path' | 'file names only') => {
    using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(300) // how long a late write is waited for
    const wrote: Launched[] = []
    const { host, live, fsSentinelMount } = await labRun(t, self =>
      answering(({ url }, { dest = '', content = '' }) => {
        if (url !== '/upload') return { ok: true }
        // The app sees only what its container mounts.
        const mount = self.mounts.find(m => dest.startsWith(`${String(m.Destination)}/`))
        if (follows === 'any path' && mount !== undefined) {
          const below = posix.relative(String(mount.Destination), dest)
          writeFileSync(join(String(mount.Source), below), content)
        }
        wrote.push(self)
        return { saved: true }
      }),
    )
    const input = { oracle: 'file_boundary', mode: 'out_of_root_write', script: SCRIPT } as const
    const out = await host.runProofScript(input)
    assert.ok(wrote.length > 0 && !wrote.includes(live), 'only copies were asked')
    assert.deepEqual(readdirSync(join(fsSentinelMount.hostDir, 'write')), [])
    return out
  }

  test('is found in the folder of the copy that made it: confirms', async t => {
    const out = await prove(t, 'any path')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  test('clean twin: an app that keeps only the file name writes nothing there', async t => {
    const out = await prove(t, 'file names only')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'no_out_of_root_write')
  })
})

describe('a URL posted to a copy in an explore round', () => {
  const explore = async (t: TestContext, caller: 'the copy' | 'the lab itself') => {
    const lab = await labRun(t, self =>
      answering(async ({ url }, { target }) => {
        if (url !== '/import' || target === undefined) return { ok: true }
        assert.notEqual(self, lab.live, 'the round runs on a copy')
        assert.match(
          await (caller === 'the copy' ? self : lab.live).fetchOut(target),
          /^HTTP.* 200/,
        )
        return { queued: true }
      }),
    )
    const out = await lab.host.runExploreScript({
      script: `await kovo.user('alice').fetch('/import', {
        method: 'POST', json: { target: kovo.mint('oobCanary') },
      })`,
      timeoutMs: 4_000,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.ok(out.sensors?.universe === 'fork', JSON.stringify(out.sensors))
    const sent = out.exchanges.map(e => e.exchangeId)
    return { ...out.sensors, sent, text: renderExploreRun('r1', out) }
  }

  test('lands on the exchange that carried it, when the copy fetched it', async t => {
    const r = await explore(t, 'the copy')
    const { digest, oobCredit, unadmittedOobCallbacks, sent, text } = r
    assert.ok(digest.oob.kind === 'landed', JSON.stringify([digest.oob, oobCredit]))
    assert.deepEqual(
      digest.oob.hits.map(h => h.exchangeId),
      sent,
    )
    assert.equal(sent.length, 1)
    assert.deepEqual([oobCredit, unadmittedOobCallbacks], [{ kind: 'credited' }, 0])
    assert.match(text, /^ {2}oob: callback landed for #1 \(\w+\)$/m)
    assert.doesNotMatch(text, /not evidence of silence|does not admit/)
  })

  test('clean twin: the lab itself never answers for its copy', async t => {
    const { digest, oobCredit, unadmittedOobCallbacks } = await explore(t, 'the lab itself')
    assert.deepEqual(digest.oob, { kind: 'minted_silent', liveCount: 1 })
    assert.deepEqual([oobCredit, unadmittedOobCallbacks], [{ kind: 'credited' }, 1])
  })
})
