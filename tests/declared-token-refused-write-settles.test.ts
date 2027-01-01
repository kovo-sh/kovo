/**
 * An account whose `Authorization` header the operator declared, on an app that takes its cookie and answers `401` to a
 * token beside it (real broker and custody over a loopback server, no Chromium). Asking the app which credentials it takes
 * may send the refused request once more, never again and again: the caller gets an answer.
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
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { ScriptedSignInManager } from './helpers/scripted-sign-in-browser.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'
import { succeeded } from './helpers/sign-in-result.ts'

const COOKIE = 'sid=Sd4mWq8Zt1Lk6Vb3Np'
const SESSION_TOKEN = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1LTcifQ.c2lnbmF0dXJl'
const DECLARED = { Authorization: 'Bearer declared-gateway-token-7f21c0' }
/** The request itself and one more try. */
const MOST_SENDS = 2
/** The app has seen enough: the caller gives up here, so a request sent without end still ends the test. */
const GIVE_UP_AT = 6

interface Account {
  readonly kind: 'cookie' | 'login'
  /** What the operator declared beside the credential. */
  readonly headers: Record<string, string>
}

/** One `method` request of `account` to a page that takes the cookie alone; what the app saw of it, and its answer. */
async function sendAs(t: TestContext, account: Account, method: 'GET' | 'POST') {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const caller = new AbortController()
  const sent: string[] = []
  const server = createServer(async (req, res) => {
    for await (const _chunk of req);
    const reply = (status: number, body: unknown) =>
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    if (req.url === '/auth/sign_in') return void reply(200, { token: SESSION_TOKEN })
    if (req.url === '/') return void res.writeHead(200).end('<div id="app"></div>')
    if (req.url !== '/api/notes') return void reply(200, {})
    const { cookie, authorization } = req.headers
    if (req.method === method) {
      const carried = [cookie && 'cookie', authorization && 'token'].filter(Boolean).join(' + ')
      sent.push(carried || 'nothing')
      if (sent.filter(it => it === 'cookie + token').length >= GIVE_UP_AT) caller.abort()
    }
    if (cookie === COOKIE && authorization === undefined) return void reply(200, { id: 7 })
    reply(401, { error: 'unauthorized' })
  })
  t.after(() => server.closeAllConnections())
  const { origin } = await listenDisposable(t, server)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-declared-token-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Declared token', seeds: [origin] },
    environment: 'local-lab',
  })
  const base = {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Owner' },
    ...{ originAllowlist: [origin], canaryMarkers: [] },
  }
  let personaId: string
  if (account.kind === 'cookie') {
    const input = { ...base, authKind: 'cookie' as const, secret: COOKIE }
    personaId = createProjectPersona(storage, input, account.headers).id
  } else {
    const loginConfig = {
      ...{ adapter: 'browser_session' as const, email: 'ada@app-a.test' },
      headers: account.headers,
    }
    const input = { ...base, authKind: 'login' as const, secret: 'declared-pass-51c9', loginConfig }
    personaId = createProjectPersona(storage, input).id
    const page = {
      signedIn: (send: (m: string, p: string, h: Record<string, string>) => Promise<unknown>) =>
        send('GET', '/feed', { cookie: COOKIE, authorization: `Bearer ${SESSION_TOKEN}` }),
      cookies: [{ name: 'sid', value: COOKIE.slice('sid='.length) }],
    }
    const manager = new ScriptedSignInManager(origin, page, {
      ...{ timeoutMs: 2_000, killSwitch: new GlobalKillSwitch() },
      resolveHost: async () => ['127.0.0.1'],
    })
    succeeded(await manager.authenticatePersona(storage, projectId, personaId))
  }
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  t.after(() => broker.closeTransport())
  const personas = resolveRunPersonas(storage, projectId, [personaId])
  const answer = await broker
    .executeHttp(
      {
        ...{ origin, method, pathAndQuery: '/api/notes', persona: 'ada', runId: 'run-declared' },
        ...(method === 'POST' ? { body: '{"title":"a"}' } : {}),
        hopCustody: 'shared_explore',
        egress: { plane: 'script_http', roundId: null },
      },
      {
        ...{ origin, tier: 2 as const, maxRpsPerOrigin: 50, allowLocalLab: true, personas },
        ...{ secrets: personaSecrets(personas), canRead: () => true, audit: () => {} },
      },
      AbortSignal.any([caller.signal, AbortSignal.timeout(4_000)]),
    )
    .then(
      ({ status }) => status,
      (err: unknown) => `no answer: ${String(err)}`,
    )
  return { answer, sent }
}

for (const kind of ['cookie', 'login'] as const) {
  test(`a refused write of a ${kind} account with a declared token is sent at most twice and answered`, async t => {
    const { answer, sent } = await sendAs(t, { kind, headers: DECLARED }, 'POST')
    assert.equal(sent[0], 'cookie + token', 'the declared token and the cookie both reach the app')
    assert.ok(
      sent.length <= MOST_SENDS,
      `the write reached the app ${sent.length} times: ${answer}`,
    )
    // Either answer is right: the refusal itself, or what the app says to the cookie alone.
    assert.ok(answer === 401 || answer === 200, `the caller got ${answer}`)
  })
}

test('a refused read of a cookie account with a declared token is answered', async t => {
  const { answer, sent } = await sendAs(t, { kind: 'cookie', headers: DECLARED }, 'GET')
  const both = sent.filter(it => it === 'cookie + token').length
  assert.ok(both <= MOST_SENDS, `the refused read reached the app ${both} times: ${answer}`)
  assert.ok(answer === 401 || answer === 200, `the caller got ${answer}`)
})

test("a write with the session's own token is sent once more with the cookie alone, and accepted", async t => {
  const { answer, sent } = await sendAs(t, { kind: 'login', headers: {} }, 'POST')
  assert.equal(answer, 200)
  assert.deepEqual(sent, ['cookie + token', 'cookie'])
})

test('a write of a cookie account with no declared token is accepted at once', async t => {
  const headers = { 'X-Client': 'web' }
  const { answer, sent } = await sendAs(t, { kind: 'cookie', headers }, 'POST')
  assert.equal(answer, 200)
  assert.deepEqual(sent, ['cookie'])
})
