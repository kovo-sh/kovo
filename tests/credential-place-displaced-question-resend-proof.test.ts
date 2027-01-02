/**
 * One path whose query picks the part of the app (`/index.php?r=web`, `/index.php?r=api`): one part takes the session's cookie
 * alone, the other its token alone. Kovo asks the app about the path, not the query. When a request inside a burst hold asks
 * while an older question about the same path is still open, the older answer comes last. Whichever answer is kept, a later
 * refused request is sent at most once more and its caller gets an answer (real broker and custody over a loopback server).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  createProjectPersona,
  personaSecrets,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { ScriptedSignInManager } from './helpers/scripted-sign-in-browser.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'
import { succeeded } from './helpers/sign-in-result.ts'
import { valueOf } from './helpers/result-arms.ts'

const RUN = 'run-displaced-question'
const COOKIE = 'sid=Sd4mWq8Zt1Lk6Vb3Np'
const TOKEN = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1LTcifQ.c2lnbmF0dXJl'
const WEB = '/index.php?r=web'
const API = '/index.php?r=api'
/** The request itself and one more try. */
const MOST_SENDS = 2
/** The app has seen enough: the caller gives up here, so a request sent without end still ends the test. */
const GIVE_UP_AT = 8

async function queryRoutedApp(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const asked: string[] = []
  /** The app keeps its answer to the first read of the web part with the cookie alone until `answer`. */
  const webRead = { came: Promise.withResolvers<void>(), answer: Promise.withResolvers<void>() }
  t.after(() => webRead.answer.resolve())
  let onAsked = () => {}
  const server = createServer(async (req, res) => {
    for await (const _chunk of req);
    const reply = (status: number, body: unknown) =>
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    if (req.url === '/auth/sign_in') return void reply(200, { token: TOKEN })
    if (req.url === '/') return void res.writeHead(200).end('<div id="app"></div>')
    if (req.url !== WEB && req.url !== API) return void reply(200, {})
    const cookie = req.headers.cookie === COOKIE
    const token = req.headers.authorization === `Bearer ${TOKEN}`
    const carried = [cookie && 'cookie', token && 'token'].filter(Boolean).join(' + ') || 'nothing'
    asked.push(`${req.url} ${carried}`)
    onAsked()
    if (req.url === WEB && carried === 'cookie') {
      webRead.came.resolve()
      await webRead.answer.promise
    }
    if (carried === (req.url === WEB ? 'cookie' : 'token')) return void reply(200, { id: 7 })
    reply(401, { error: 'unauthorized' })
  })
  t.after(() => server.closeAllConnections())
  const { origin } = await listenDisposable(t, server)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-displaced-question-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Displaced question', seeds: [origin] },
  })
  const { id: personaId } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Owner' },
    ...{ originAllowlist: [origin], canaryMarkers: [], authKind: 'login' },
    secret: 'displaced-pass-51c9',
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
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  t.after(() => broker.closeTransport())
  const personas = resolveRunPersonas(storage, projectId, [personaId])
  const send = (
    pathAndQuery: string,
    over: Partial<BrokerHttpRequest> = {},
    signal: AbortSignal = AbortSignal.timeout(4_000),
  ) =>
    broker
      .executeHttp(
        {
          ...{ origin, method: 'GET', pathAndQuery, persona: 'ada', runId: RUN },
          hopCustody: 'shared_explore',
          egress: { plane: 'script_http', roundId: null },
          ...over,
        },
        {
          ...{ origin, tier: 2 as const, maxRpsPerOrigin: 50, allowLocalLab: true, personas },
          ...{ secrets: personaSecrets(personas), canRead: () => true, audit: () => {} },
        },
        signal,
      )
      .then(
        ({ status }) => status,
        (err: unknown) => `no answer: ${String(err)}`,
      )
  return {
    send,
    webRead,
    burstHold: async () => {
      const scope = { runId: RUN, assignmentId: 'w2', origin }
      const leaseToken = valueOf(await broker.acquireQuiesceHold(scope, null, 'exclusive_burst'))
      return {
        request: { assignmentId: 'w2', leaseToken },
        end: () => void broker.releaseQuiesceLease(RUN, leaseToken),
      }
    },
    /** One more request to `path`, whose caller gives up once the app was asked `GIVE_UP_AT` times. */
    later: async (path: string) => {
      const from = asked.length
      const caller = new AbortController()
      onAsked = () => {
        if (asked.length - from >= GIVE_UP_AT) caller.abort(new Error('sent without end'))
      }
      const signal = AbortSignal.any([caller.signal, AbortSignal.timeout(4_000)])
      const answer = await send(path, {}, signal)
      return { answer, sent: asked.slice(from) }
    },
  }
}

test('a question that ends after the one that replaced it leaves later requests answered, not resent without end', async t => {
  const app = await queryRoutedApp(t)
  const outside = app.send(WEB)
  await app.webRead.came.promise
  // The burst waits for the read on the wire; the next read of that question then waits for the burst to end.
  const holding = app.burstHold()
  app.webRead.answer.resolve()
  const burst = await holding
  assert.equal(await app.send(API, burst.request), 200, 'the request in the hold asks by itself')
  burst.end()
  // The older question ends last. Its own request may meet either answer about the path, but it gets one.
  const older = await outside
  assert.ok(older === 200 || older === 401, `the older request got ${older}`)

  const { answer, sent } = await app.later(API)
  const alike = sent.filter(one => one === sent[0]).length
  assert.ok(
    alike <= MOST_SENDS,
    `"${sent[0]}" reached the app ${alike} times until the caller gave up`,
  )
  assert.ok(answer === 200 || answer === 401, `the caller got ${answer}`)
})

test('with one question at a time, a request to the other part is answered with its own refusal', async t => {
  const app = await queryRoutedApp(t)
  app.webRead.answer.resolve()
  assert.equal(await app.send(WEB), 200)
  const { answer, sent } = await app.later(API)
  assert.equal(answer, 401)
  // The refusal also has the session checked once at the page that took it; the refused request itself goes out once.
  assert.deepEqual(
    sent.filter(one => one.startsWith(API)),
    [`${API} cookie`],
  )
  assert.equal(await app.send(WEB), 200)
})
