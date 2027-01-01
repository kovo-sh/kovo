/**
 * Which refusal makes sibling forks sign in first (rung 1, `<5s`, `$0`, 127.0.0.1 only, the real broker).
 *   - CLEAN: a `401` or `403` that refuses a role is no lost session. A persona whose session the clones carry is not
 *     signed in again, on its fork or a sibling, and a route that takes no cookie never costs a live session.
 *   - TP twin: a clone that lacks the session still gets a login, and its siblings sign in before their first hop.
 * Synthetic names only.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { shouldLatchForkLogin } from '../src/server/boundary/auth/fork-session-contracts.ts'
import { FORK_LOGIN_LATCHED_EVENT } from '../src/server/boundary/transport/broker-fork-session.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { mintedLogin, STATIC_CREDENTIAL } from './helpers/isolated-mint.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const RUN = 'run-fork-latch'
const MEMBER = 'signed.member.41c7d09ab2e6'
/** A route that takes only an API token: it refuses every session, a live one included. */
const TOKEN_ONLY = '/api/v1/items'

/**
 * One universe of `app-a`: `/api/me` needs a session (bearer or cookie), `/admin` another role; each refuses with
 * `refusal`. `/staff` tells the two apart: `401` to nobody, `403` to the wrong role.
 */
async function startApp(
  t: TestContext,
  sessions: readonly string[],
  refusal: 'status' | 'redirect' = 'status',
) {
  const held = new Set(sessions)
  const seen: string[] = []
  /** `isAdmin`: whether the account has the role `/admin` asks for; `ready`: no request is answered before. */
  const state = { isAdmin: false, ready: Promise.resolve() }
  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume()
    req.on('end', async () => {
      await state.ready
      const { authorization, cookie } = req.headers
      const signedIn = held.has((authorization ?? cookie ?? '').replace(/^(Bearer |sid=)/, ''))
      const line = `${req.method} ${req.url}`
      const send = (status: number, body: unknown, headers = {}) => {
        seen.push(`${line} ${status}`)
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(body))
      }
      if (line === 'POST /login') {
        const token = `signed.member.login${held.size + 1}`
        held.add(token)
        return send(200, { token })
      }
      if (line === 'POST /logout') {
        held.clear()
        return send(200, { ok: true })
      }
      if (req.url === '/login') return send(200, { form: 'sign in' })
      if (req.url === TOKEN_ONLY) return send(401, { error: 'unauthorized' })
      if (signedIn && req.url === '/staff') return send(403, { error: 'forbidden' })
      if (signedIn && (state.isAdmin || req.url !== '/admin'))
        return send(200, { name: 'Member Fixture' })
      if (refusal === 'redirect') return send(302, {}, { location: '/login' })
      return send(401, { error: 'unauthorized' })
    })
  })
  return { origin, seen, state, logins: () => seen.filter(l => l.startsWith('POST /login')).length }
}

/**
 * A run over forks of one `S_0`; `verifyPath`: the page the persona's sign-in is verified on. `bearer` and `cookie`
 * personas can sign in to a fork; a `static_cookie` one has no login to replay.
 */
async function openRun(
  t: TestContext,
  verifyPath: string | null,
  credential: 'bearer' | 'cookie' | 'static_cookie' = 'bearer',
) {
  const isBearer = credential === 'bearer'
  const live = await startApp(t, [MEMBER])
  const member = {
    ...{ id: 'persona-member', handle: 'member', roleLabel: 'member:tenant-a' },
    ...{ originAllowlist: [live.origin], canaryMarkers: [] },
    ...(isBearer
      ? { authKind: 'login', headerName: 'Authorization', secret: MEMBER }
      : { authKind: 'cookie', secret: `sid=${MEMBER}` }),
    session: isBearer
      ? { headerType: 'bearer', value: MEMBER, adapterUsed: 'static' }
      : { headerType: 'cookie', value: `sid=${MEMBER}`, adapterUsed: 'static' },
    loginConfig: verifyPath === null ? { loginUrl: `${live.origin}/login` } : { verifyPath },
  } as unknown as ResolvedPersona
  const grant: Grant = {
    ...{ origin: live.origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1_000 },
    personas: new Map([['member', member]]),
    canRead: origin => origin === live.origin,
    audit: () => undefined,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
  }
  const latched: unknown[] = []
  const carries: unknown[] = []
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    storage: {
      insertSecondOrderCanary: () => assert.fail('no canary'),
      event: (_run, kind, _message, detail) => {
        if (kind === FORK_LOGIN_LATCHED_EVENT) latched.push(detail)
        if (kind === 'broker.fork_session.carry_settled')
          carries.push((detail as { readonly status: unknown }).status)
      },
    },
    mintIsolatedSession: async ({ universe }) => {
      if (credential === 'static_cookie') return STATIC_CREDENTIAL
      assert.ok(universe.kind === 'fork', 'no login ever reaches the live target')
      const res = await fetch(`${universe.dial.loopbackOrigin}/login`, { method: 'POST' })
      const { token } = (await res.json()) as { token: string }
      return mintedLogin({
        headers: isBearer ? { Authorization: `Bearer ${token}` } : { Cookie: `sid=${token}` },
      })
    },
  })
  t.after(async () => {
    broker.disposeRun(RUN)
    await broker.closeTransport()
  })
  const send = (
    forkId: string,
    { origin }: { readonly origin: string },
    pathAndQuery: string,
    extras: Partial<Omit<BrokerHttpRequest, 'egress'>> = {},
  ) =>
    broker.executeHttp(
      {
        ...{ origin: live.origin, method: 'GET', pathAndQuery, persona: 'member' },
        ...{ runId: RUN, assignmentId: 'a1', session: 'jar-r1' },
        ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
        forkDial: {
          ...{ forkId, templateId: null, loopbackOrigin: origin },
          ...{ canonicalOrigin: live.origin, s0Epoch: 's0-a' },
        },
        ...extras,
      },
      grant,
      AbortSignal.timeout(4_000),
    )
  return { live, send, latched, carries }
}

describe('which refusal makes sibling forks sign in first', () => {
  test('the decision: a loss only, never over a carried session or a repeated 401', () => {
    const lost = { carryKind: 'undecided', retryStatus: 200, lostInClone: true } as const
    assert.equal(shouldLatchForkLogin(lost), true)
    assert.equal(shouldLatchForkLogin({ ...lost, carryKind: 'lost', retryStatus: null }), true)
    assert.equal(shouldLatchForkLogin({ ...lost, retryStatus: 403 }), true)
    assert.equal(shouldLatchForkLogin({ ...lost, carryKind: 'carried' }), false)
    assert.equal(shouldLatchForkLogin({ ...lost, retryStatus: 401 }), false)
    assert.equal(shouldLatchForkLogin({ ...lost, lostInClone: false }), false)
  })

  test('CLEAN: a route that refuses a carried persona starts no login, on its fork or a sibling', async t => {
    const { live, send, latched } = await openRun(t, '/api/me')
    for (const forkId of ['fork-1', 'fork-2']) {
      const fork = await startApp(t, [MEMBER])
      assert.equal((await send(forkId, fork, '/api/me')).status, 200)
      const denied = await send(forkId, fork, '/admin')
      assert.deepEqual([denied.status, denied.evidenceInvalid], [401, undefined])
      assert.equal(denied.forkSession?.kind, 's0_immutable_vault')
      assert.equal(fork.logins(), 0, fork.seen.join())
    }
    assert.deepEqual([latched, live.seen], [[], []])
  })

  test('CLEAN: a 403 that names a role starts no login, with no page known to prove the session', async t => {
    const { live, send, latched } = await openRun(t, null)
    for (const forkId of ['fork-1', 'fork-2']) {
      const fork = await startApp(t, [MEMBER])
      const denied = await send(forkId, fork, '/staff')
      assert.deepEqual([denied.status, denied.evidenceInvalid], [403, undefined])
      assert.deepEqual(fork.seen, ['GET /staff 403'])
    }
    assert.deepEqual([latched, live.seen], [[], []])
  })

  test('TP twin: a 401 whose retry under the new login is refused 403 was a lost session', async t => {
    const { send, latched } = await openRun(t, null)
    const [fork, sibling] = [await startApp(t, []), await startApp(t, [])]
    assert.equal((await send('fork-1', fork, '/staff')).status, 403)
    assert.deepEqual(fork.seen, ['GET /staff 401', 'POST /login 200', 'GET /staff 403'])
    assert.equal(latched.length, 1)
    await send('fork-2', sibling, '/api/me')
    assert.deepEqual(sibling.seen, ['POST /login 200', 'GET /api/me 200'])
  })

  for (const refusal of ['status', 'redirect'] as const)
    test(`CLEAN: a route that refuses the new login too (${refusal}) teaches the siblings nothing`, async t => {
      const { send, latched } = await openRun(t, null)
      const fork = await startApp(t, [MEMBER], refusal)
      // A bounce to the login page is an expiry only where the page was served before: the account loses its role here.
      fork.state.isAdmin = refusal === 'redirect'
      if (fork.state.isAdmin) assert.equal((await send('fork-1', fork, '/admin')).status, 200)
      fork.state.isAdmin = false
      // No page proves the session (the run knows none to ask), so the fork signs in to find out.
      await send('fork-1', fork, '/admin', { followRedirects: false })
      assert.equal(fork.logins(), 1, fork.seen.join())
      assert.deepEqual(latched, [])
      const sibling = await startApp(t, [MEMBER], refusal)
      assert.equal((await send('fork-2', sibling, '/api/me')).status, 200)
      assert.equal(sibling.logins(), 0, sibling.seen.join())
    })

  test('TP twin: a clone without the session still makes its siblings sign in before their first hop', async t => {
    const { send, latched } = await openRun(t, null)
    const [fork, sibling] = [await startApp(t, []), await startApp(t, [])]
    assert.equal((await send('fork-1', fork, '/api/me')).status, 200)
    assert.deepEqual(fork.seen, ['GET /api/me 401', 'POST /login 200', 'GET /api/me 200'])
    assert.deepEqual(latched, [{ persona: 'member', status: 401, reason: 'http_401' }])
    assert.equal((await send('fork-2', sibling, '/api/me')).status, 200)
    assert.deepEqual(sibling.seen, ['POST /login 200', 'GET /api/me 200'])
  })

  test('TP twin: a carried session its own fork ended is replaced there, and no sibling signs in', async t => {
    const { send, latched } = await openRun(t, '/api/me')
    const fork = await startApp(t, [MEMBER])
    await send('fork-1', fork, '/api/me')
    await send('fork-1', fork, '/logout', { method: 'POST', body: 'x=1' })
    const next = await send('fork-1', fork, '/api/items')
    assert.deepEqual([next.status, next.forkSession?.kind], [200, 'fork_local_login'])
    assert.equal(fork.logins(), 1)
    const sibling = await startApp(t, [MEMBER])
    await send('fork-2', sibling, '/api/items')
    assert.deepEqual([latched, sibling.logins()], [[], 0])
  })

  test('CLEAN: a latch does not outlive the page that proves the clones carry the session', async t => {
    const { send, latched } = await openRun(t, '/api/me')
    const { promise, resolve } = Promise.withResolvers<void>()
    const second = await startApp(t, [MEMBER])
    second.state.ready = promise
    const early = send('fork-2', second, '/api/me')
    // The first fork lost its copy, and teaches so while the second one is still answering.
    await send('fork-1', await startApp(t, []), '/api/items')
    assert.equal(latched.length, 1)
    resolve()
    assert.equal((await early).forkSession?.kind, 's0_immutable_vault')
    const third = await startApp(t, [MEMBER])
    const read = await send('fork-3', third, '/api/me')
    assert.deepEqual([read.status, read.forkSession?.kind], [200, 's0_immutable_vault'])
    assert.deepEqual([second.logins(), third.logins()], [0, 0])
  })

  for (const intent of [{ disableAutoReauth: true }, { allowSessionDestructive: true }])
    test(`CLEAN: a latched persona is not signed in before a hop with ${Object.keys(intent)[0]}`, async t => {
      const { send } = await openRun(t, null)
      await send('fork-1', await startApp(t, []), '/api/me')
      const sibling = await startApp(t, [])
      await send('fork-2', sibling, '/api/me', intent)
      assert.equal(sibling.seen[0], 'GET /api/me 401', 'the hop itself went first')
    })
})

describe('a route that takes no cookie', () => {
  test('CLEAN: its 401 leaves a static session undecided, and the session stays evidence', async t => {
    const { live, send, latched, carries } = await openRun(t, null, 'static_cookie')
    const [fork, sibling] = [await startApp(t, [MEMBER]), await startApp(t, [MEMBER])]
    const refused = await send('fork-1', fork, TOKEN_ONLY)
    assert.deepEqual(
      [refused.status, refused.evidenceInvalid, refused.sessionDoubt],
      [401, undefined, true],
    )
    assert.deepEqual(carries, ['undecided'], 'no loss is settled')
    for (const [forkId, app] of [
      ['fork-1', fork],
      ['fork-2', sibling],
    ] as const) {
      const served = await send(forkId, app, '/api/me')
      assert.deepEqual(
        [served.status, served.evidenceInvalid, served.forkSession?.kind],
        [200, undefined, 's0_immutable_vault'],
      )
    }
    assert.deepEqual([latched, live.seen], [[], []])
  })

  test('CLEAN: its 401 never replaces a carried session that could sign in again', async t => {
    const { live, send, latched, carries } = await openRun(t, '/api/me', 'cookie')
    for (const forkId of ['fork-1', 'fork-2']) {
      const fork = await startApp(t, [MEMBER])
      for (const [path, status] of [
        ['/api/me', 200],
        [TOKEN_ONLY, 401],
        ['/api/me', 200],
      ] as const) {
        const res = await send(forkId, fork, path)
        assert.deepEqual([res.status, res.evidenceInvalid], [status, undefined], path)
        assert.equal(res.forkSession?.kind, 's0_immutable_vault', path)
      }
      assert.equal(fork.logins(), 0, fork.seen.join())
    }
    assert.deepEqual([carries, latched, live.seen], [['carried'], [], []])
  })
})
