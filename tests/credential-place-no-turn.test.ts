/**
 * A request is refused, and Kovo asks the app which credentials it takes there. A proof of another worker holds the app
 * meanwhile, so the next read of that question never gets its turn. The request that asked is still there: everybody who
 * waits for the answer keeps the refusal they have, and the next refused request asks again. Only when the asker is gone
 * does the next one that waits ask at once (real broker and custody over a loopback server).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout } from 'node:timers/promises'
import {
  createProjectPersona,
  personaSecrets,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { ORIGIN_QUIESCE_WAIT_MAX_MS } from '../src/server/run-safety-budgets.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { ScriptedSignInManager } from './helpers/scripted-sign-in-browser.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'
import { succeeded } from './helpers/sign-in-result.ts'
import { valueOf } from './helpers/result-arms.ts'

const RUN = 'run-question-without-a-turn'
const COOKIE = 'sid=Sd4mWq8Zt1Lk6Vb3Np'
const TOKEN = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1LTcifQ.c2lnbmF0dXJl'
const PART = '/part/list'
const READ_FAILED = 'broker.credential_place.read_failed'

async function cookieOnlyApp(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const asked: string[] = []
  const stored = realRunStore(t.after.bind(t), { runs: [RUN] })
  /** The app keeps its answer to the first read with the cookie alone until `answer`. */
  const read = { came: Promise.withResolvers<void>(), answer: Promise.withResolvers<void>() }
  t.after(() => read.answer.resolve())
  const server = createServer(async (req, res) => {
    for await (const _chunk of req);
    const reply = (status: number, body: unknown) =>
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    if (req.url === '/auth/sign_in') return void reply(200, { token: TOKEN })
    if (req.url === '/') return void res.writeHead(200).end('<div id="app"></div>')
    if (req.url !== PART) return void reply(200, {})
    const cookie = req.headers.cookie === COOKIE
    const token = req.headers.authorization === `Bearer ${TOKEN}`
    const carried = [cookie && 'cookie', token && 'token'].filter(Boolean).join(' + ') || 'nothing'
    asked.push(carried)
    if (carried === 'cookie') {
      read.came.resolve()
      await read.answer.promise
    }
    if (carried === 'cookie') return void reply(200, { id: 7 })
    reply(401, { error: 'unauthorized' })
  })
  t.after(() => server.closeAllConnections())
  const { origin } = await listenDisposable(t, server)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-question-no-turn-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Question without a turn', seeds: [origin] },
  })
  const { id: personaId } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Owner' },
    ...{ originAllowlist: [origin], canaryMarkers: [], authKind: 'login' },
    secret: 'no-turn-pass-51c9',
    loginConfig: { adapter: 'browser_session', email: 'ada@app-a.test' },
  })
  const page = {
    signedIn: (send: (m: string, p: string, h: Record<string, string>) => Promise<unknown>) =>
      send('GET', '/feed', { cookie: COOKIE, authorization: `Bearer ${TOKEN}` }),
    cookies: [{ name: 'sid', value: COOKIE.slice('sid='.length) }],
  }
  const manager = new ScriptedSignInManager(origin, page, {
    ...{ timeoutMs: 2_000, killSwitch: new GlobalKillSwitch() },
    resolveHost: async () => ['127.0.0.1'],
  })
  succeeded(await manager.authenticatePersona(storage, projectId, personaId))
  /** How long a request waits for its turn at most; null: as long as in production. */
  let longestWaitMs: number | null = null
  const broker = new SealedRunBroker({
    rejectUnauthorized: false,
    runtime: {
      ...liveHostRuntime,
      schedule: (ms, fire, liveness) => {
        const isTurnWait = longestWaitMs !== null && ms === ORIGIN_QUIESCE_WAIT_MAX_MS
        return liveHostRuntime.schedule(isTurnWait ? longestWaitMs! : ms, fire, liveness)
      },
    },
  })
  t.after(() => broker.closeTransport())
  const personas = resolveRunPersonas(storage, projectId, [personaId])
  const send = (signal: AbortSignal = AbortSignal.timeout(4_000)) =>
    broker
      .executeHttp(
        {
          ...{ origin, method: 'GET', pathAndQuery: PART, persona: 'ada', runId: RUN },
          ...{ hopCustody: 'shared_explore', egress: { plane: 'script_http', roundId: null } },
        },
        {
          ...{ origin, tier: 2 as const, maxRpsPerOrigin: 50, allowLocalLab: true, personas },
          ...{ secrets: personaSecrets(personas), canRead: () => true, audit: () => {} },
          storage: stored.store,
        },
        signal,
      )
      .then(({ status }) => status)
  /** Two refused requests, one that asks and one that waits for its answer; then a proof takes the app. */
  const askedUnderProof = async (asker: AbortSignal, waitMs: number | null) => {
    const first = send(asker)
    await read.came.promise
    const second = send()
    while (asked.length < 3) await setTimeout(5)
    await setTimeout(50) // the second one has its refusal, and waits for the question of the first
    const scope = { runId: RUN, assignmentId: 'proof', origin }
    const holding = broker.acquireQuiesceHold(scope, null, 'exclusive_burst')
    read.answer.resolve()
    const leaseToken = valueOf(await holding)
    longestWaitMs = waitMs
    return { first, second, end: () => void broker.releaseQuiesceLease(RUN, leaseToken) }
  }
  return { send, events: stored.events, askedUnderProof }
}

test('a question without a turn leaves every refusal as it is, and the next refused request asks again', async t => {
  const app = await cookieOnlyApp(t)
  const { first, second, end } = await app.askedUnderProof(AbortSignal.timeout(4_000), 30)
  assert.deepEqual(await Promise.all([first, second]), [401, 401])
  assert.equal(
    app.events(READ_FAILED).length,
    1,
    'the question is asked once, and its end is reported',
  )
  end()
  assert.equal(await app.send(), 200)
})

test('when the asker is gone, the next one that waits asks', async t => {
  const app = await cookieOnlyApp(t)
  const asker = new AbortController()
  const { first, second, end } = await app.askedUnderProof(asker.signal, null)
  asker.abort(new Error('the caller left'))
  assert.equal(await first, 401)
  end()
  assert.equal(await second, 200)
  assert.equal(app.events(READ_FAILED).length, 0)
})
