/**
 * A `browser_session` account captured by hand holds one session, and opening it in a second browser is no sign-in: it is
 * the same session, whose one-time renewal the copy would spend. So a live round that needs a sign-in of its own is refused
 * before the wire, a control arm rides the shared session, and a lab fork rides its own copy. An account that signs in
 * through the browser with an email and a password still gets its own session.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { registerBrowserSessionPersonaFromAction } from '../src/server/boundary/auth/browser-session-auth-persona.ts'
import type { PersonaAuthManagerOptions } from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import type { PlaywrightStorageState } from '../src/server/boundary/custody/vault-types.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
  type Grant,
} from '../src/server/boundary/transport/broker.ts'
import {
  CANONICAL_LOGIN,
  roundSessionBrokerHandle,
  upstreamLoginSessionKey,
} from '../src/server/broker-session-isolation.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { Store } from '../src/server/store.ts'
import { asAuthBrowserDriver, idleBrowserCdp } from './helpers/auth-browser-driver-fake.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { ScriptedSignInManager } from './helpers/scripted-sign-in-browser.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const HANDLE = 'member_a'
const ROUND_SESSION = roundSessionBrokerHandle(upstreamLoginSessionKey('r1:1@test'))
const newToken = () => `sess_tok_${randomUUID()}`

/** Loopback app: `/home` renews the session it is shown (each value works once), `/logout` ends it, `/me` answers a live one. */
async function startApp(t: TestContext, signedIn: string) {
  const live = new Set([signedIn])
  const wire: Array<{ readonly path: string; readonly token: string }> = []
  const server = await listenDisposable(t, (req, res) => {
    req.resume()
    const path = req.url ?? '/'
    const token = /(?:^|; )sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] ?? ''
    wire.push({ path, token })
    const answer = (status: number, issued?: string) => {
      const cookie = issued === undefined ? {} : { 'set-cookie': `sid=${issued}; Path=/; HttpOnly` }
      res.writeHead(status, { 'content-type': 'application/json', ...cookie })
      res.end(JSON.stringify(status === 200 ? { me: HANDLE } : { error: 'signed-out' }))
    }
    const issue = () => {
      const token = newToken()
      live.add(token)
      return token
    }
    if (path === '/auth/sign_in') return answer(200, issue())
    if (!live.has(token)) return answer(401)
    if (path === '/home') {
      live.delete(token)
      return answer(200, issue())
    }
    if (path === '/logout') live.delete(token)
    return answer(200)
  })
  return { origin: requireCanonicalOrigin(server.origin), wire }
}

const sidOf = (res: Response) => /sid=([^;]+)/.exec(res.headers.get('set-cookie') ?? '')?.[1]

/** The browser that opens a saved session: a page load sends its cookie and keeps the one it is answered with. */
function savedSessionBrowser(): {
  readonly launch: NonNullable<PersonaAuthManagerOptions['launchBrowserSession']>
  readonly launches: () => number
} {
  let launches = 0
  const launch = async () => {
    launches += 1
    return asAuthBrowserDriver({
      newContext: async options => {
        const { cookies } = (options as { storageState: PlaywrightStorageState }).storageState
        let opened = 'about:blank'
        return {
          browser: idleBrowserCdp,
          ...{ addInitScript: async () => {}, route: async () => {} },
          routeWebSocket: async () => {},
          newPage: async () => ({
            goto: async url => {
              opened = url
              const cookie = cookies.map(({ name, value }) => `${name}=${value}`).join('; ')
              const res = await fetch(url, { headers: { cookie } })
              const renewed = sidOf(res)
              if (renewed !== undefined) cookies[0]!.value = renewed
              const body = await res.text()
              return {
                ...{ url: () => url, status: () => res.status, text: async () => body },
                headers: () => Object.fromEntries(res.headers),
              }
            },
            ...{ waitForLoadState: async () => {}, waitForTimeout: async () => {} },
            ...{ url: () => opened, on: () => {}, close: async () => {} },
            evaluate: async <T>() => ({}) as T,
          }),
          storageState: async () => ({ cookies, origins: [] }),
          close: async () => {},
        }
      },
      close: async () => {},
    })
  }
  return { launch, launches: () => launches }
}

/** One run with the account signed in, its real manager, store and broker. */
async function signedInRun(t: TestContext, account: 'captured' | 'email_password') {
  const captured = newToken()
  const app = await startApp(t, captured)
  const { origin } = app
  const dir = mkdtempSync(join(tmpdir(), 'kovo-captured-shared-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Captured session', seeds: [origin] },
  })
  const common = {
    ...{ requestId: randomUUID(), projectId, handle: HANDLE, roleLabel: 'Member A' },
    ...{ originAllowlist: [origin], canaryMarkers: [] },
  }
  const sid = {
    ...{ name: 'sid', value: captured, domain: '127.0.0.1', path: '/', expires: -1 },
    ...{ httpOnly: true, secure: false, sameSite: 'Lax' as const },
  }
  const { id: personaId } =
    account === 'captured'
      ? registerBrowserSessionPersonaFromAction(storage, {
          ...{ ...common, verifyPath: '/home', storageState: { cookies: [sid], origins: [] } },
        })
      : createProjectPersona(storage, {
          ...{ ...common, authKind: 'login', secret: 'MemberALoginPass!2026' },
          loginConfig: { adapter: 'browser_session', email: 'member_a@app-a.test' },
        })
  const { id: runId } = storage.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Verify session isolation', capabilityTier: 2 },
    ...{ approvedPersonaIds: [personaId], budgetUsd: 10, budgetRequests: 0, maxRpsPerOrigin: 20 },
    ...{ workerConcurrency: 2, workerMaxTurns: 10 },
  })
  const savedSession = savedSessionBrowser()
  const manager = new ScriptedSignInManager(
    origin,
    () => {
      let issued = ''
      return {
        signedIn: async (_send, { res }) => void (issued = sidOf(res) ?? ''),
        cookies: () => [{ name: 'sid', value: issued }],
      }
    },
    { launchBrowserSession: savedSession.launch, resolveHost: async () => ['127.0.0.1'] },
  )
  t.after(() => manager.stopAll())
  await manager.startRunRefreshers(storage, runId, projectId, [personaId])
  const personas = resolveRunPersonas(storage, projectId, [personaId])
  const { secretPath, sessionPath } = personas.get(HANDLE)!
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    mintIsolatedSession: input =>
      manager.mintIsolatedPersonaSession(input.personaHandle, input.runId, {
        ...{ storage, origin: input.origin, universe: input.universe, waiting: input.waiting },
      }),
  })
  t.after(() => broker.disposeRun(runId))
  const grant: Grant = {
    ...{ origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 50, personas },
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => undefined,
  }
  const send = (
    method: 'GET' | 'POST',
    pathAndQuery: string,
    session: Pick<BrokerHttpRequest, 'session' | 'sessionGroupRole' | 'forkDial'> = {},
  ) =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        ...{ origin, method, pathAndQuery, persona: HANDLE, runId, assignmentId: 'a1', ...session },
      },
      grant,
      AbortSignal.timeout(5_000),
    )
  const mint = () =>
    manager.mintIsolatedPersonaSession(HANDLE, runId, {
      ...{ storage, origin, universe: CANONICAL_LOGIN, waiting: new AbortController().signal },
    })
  const tokensAt = (path: string) => app.wire.filter(hop => hop.path === path).map(h => h.token)
  /** The session as it was imported, and as its last renewal saved it. */
  const savedFile = () => [secretPath!, sessionPath!].map(path => readFileSync(path, 'utf8')).join()
  return { origin, send, mint, tokensAt, savedFile, launches: savedSession.launches }
}

test('a live sign-out is never sent for a captured account, and its one session stays as it was', async t => {
  const run = await signedInRun(t, 'captured')
  assert.equal((await run.send('GET', '/me')).status, 200)
  const [shared] = run.tokensAt('/me')
  const before = { saved: run.savedFile(), launches: run.launches() }
  assert.ok(shared && before.saved.includes(shared), 'the run holds the renewed session')

  const signOut = await run.send('POST', '/logout', { session: ROUND_SESSION }).then(
    res => res.status,
    (error: unknown) => error,
  )
  assert.deepEqual(
    { signOuts: run.tokensAt('/logout').length, me: (await run.send('GET', '/me')).status },
    { signOuts: 0, me: 200 },
  )
  assert.ok(signOut instanceof BrokerDenied)
  assert.equal(signOut.reasonCode, 'isolated_session_mint_failed')
  assert.match(signOut.message, /captured_session: .*no sign-in of its own/)
  assert.ok(!signOut.message.includes(shared))

  // A control arm asks for no session it may end: it rides the shared one.
  assert.equal((await run.send('GET', '/me', { sessionGroupRole: 'control' })).status, 200)
  assert.deepEqual(new Set(run.tokensAt('/me')), new Set([shared]))
  assert.deepEqual(await run.mint(), { kind: 'unisolatable', why: 'captured_session' })
  assert.deepEqual({ saved: run.savedFile(), launches: run.launches() }, before)
})

test('in a lab fork a captured account signs out of the copy that the fork holds', async t => {
  const run = await signedInRun(t, 'captured')
  await run.send('GET', '/me')
  const [shared] = run.tokensAt('/me')
  const before = { saved: run.savedFile(), launches: run.launches() }
  const fork = await startApp(t, shared!)
  const forkDial = {
    ...{ forkId: 'f1', loopbackOrigin: fork.origin, canonicalOrigin: run.origin },
    ...{ s0Epoch: null, templateId: null },
  }
  const ended = await run.send('POST', '/logout', { session: ROUND_SESSION, forkDial })
  assert.equal(ended.status, 200)
  assert.deepEqual(fork.wire, [{ path: '/logout', token: shared }])
  assert.deepEqual(run.tokensAt('/logout'), [])
  assert.equal((await run.send('GET', '/me')).status, 200, 'the live session is still signed in')
  assert.deepEqual({ saved: run.savedFile(), launches: run.launches() }, before)
})

test('a browser sign-in with email and password gets its own session, whose sign-out leaves the shared one alive', async t => {
  const run = await signedInRun(t, 'email_password')
  assert.equal((await run.send('GET', '/me')).status, 200)
  const [shared] = run.tokensAt('/me')
  assert.equal((await run.mint()).kind, 'minted')
  assert.equal((await run.send('POST', '/logout', { session: ROUND_SESSION })).status, 200)
  const [ended] = run.tokensAt('/logout')
  assert.ok(ended && ended !== shared, 'the sign-out ended a session of its own')
  assert.equal((await run.send('GET', '/me')).status, 200, 'the shared session is still signed in')
  assert.equal(run.launches(), 0, 'no saved session was opened')
})
