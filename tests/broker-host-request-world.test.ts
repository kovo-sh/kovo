/**
 * A request the broker sends for another request goes to the same copy of the app (`broker-host-request.ts`): the real
 * `RequestBroker`, one 127.0.0.1 server as the real app and one as its copy (<5s, $0).
 *   - each read the broker can send for a request to a copy reaches the copy, and the real app receives nothing;
 *   - twin: the same request to the real app reads the keys there;
 *   - the key read enters the hold its request is in.
 * Synthetic names and values only.
 */
import assert from 'node:assert/strict'
import { createHmac, createPublicKey, generateKeyPairSync } from 'node:crypto'
import { describe, test, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostRequest } from '../src/server/boundary/transport/broker-host-request.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
  type Grant,
} from '../src/server/boundary/transport/broker.ts'
import { valueOf } from './helpers/result-arms.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { decodeJwtParts, makeHs256Jwt } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const RUN = 'run-host-request'
const KEYS = '/.well-known/jwks.json'
const HOP = {
  hopCustody: 'host_choreography',
  egress: { plane: 'script_http', roundId: null },
} as const satisfies Partial<BrokerHttpRequest>

const newKey = () => ({
  ...generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'jwk' }),
  ...{ kid: 'k1', use: 'sig', alg: 'RS256' },
})

/**
 * `app-a`, with a signing key of its own. `/me` names the account of the session cookie, `/refused` refuses it and hands out
 * its next session, and every other page is open.
 */
async function startApp(t: TestContext) {
  const key = newKey()
  const seen: string[] = []
  const tokens: string[] = []
  const names = new Map([
    ['sid-member-1', 'member'],
    ['sid-owner-1', 'owner'],
  ])
  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume()
    req.on('end', () => {
      const path = req.url ?? '/'
      seen.push(path)
      const { authorization, cookie } = req.headers
      if (authorization !== undefined) tokens.push(authorization.slice('Bearer '.length))
      const name = names.get(/sid=([^;]+)/.exec(cookie ?? '')?.[1] ?? '')
      const send = (status: number, body: unknown, headers = {}) =>
        res
          .writeHead(status, { 'content-type': 'application/json', ...headers })
          .end(JSON.stringify(body))
      if (path === KEYS) return send(200, { keys: [key] })
      if (path === '/me' && name === undefined) return send(401, { error: 'signed out' })
      if (path === '/me') return send(200, { id: `id-${name}`, name })
      if (path === '/refused' && name !== undefined) {
        names.set(`sid-${name}-2`, name)
        return send(403, { error: 'refused' }, { 'set-cookie': `sid=sid-${name}-2; Path=/` })
      }
      return send(200, { ok: true })
    })
  })
  return { origin, key, seen, tokens }
}

type App = Awaited<ReturnType<typeof startApp>>

/** Whether `token` was signed with the public key `app` serves. */
function isSignedWithKeyOf(app: App, token: string | undefined): boolean {
  const [header, payload, signature] = (token ?? '').split('.')
  const pem = createPublicKey({ key: app.key, format: 'jwk' }).export({
    ...{ type: 'spki', format: 'pem' },
  })
  const expected = createHmac('sha256', pem).update(`${header}.${payload}`).digest('base64url')
  return signature === expected
}

const JWT = makeHs256Jwt({ alg: 'RS256', typ: 'JWT', kid: 'k1' }, { sub: 'member' })
const TOKEN = { authKind: 'bearer', headerName: null, secret: JWT } as const
const cookieOf = (handle: string, verifyPath: string) => ({
  ...{ authKind: 'cookie', secret: `sid=sid-${handle}-1`, verifyPath },
  session: { headerType: 'cookie', value: `sid=sid-${handle}-1`, adapterUsed: 'static' },
})

/** One run over the real app and a copy of it; `personas`: what each account signs in with. */
async function openRun(t: TestContext, personas: Readonly<Record<string, object>>) {
  const [real, copy, other] = [await startApp(t), await startApp(t), await startApp(t)]
  const readable = [real.origin, other.origin]
  const persona = ([handle, credential]: [string, object]) =>
    [
      handle,
      {
        ...{ id: `persona-${handle}`, handle, roleLabel: handle, canaryMarkers: [] },
        ...{ originAllowlist: [real.origin], ...credential },
      } as unknown as ResolvedPersona,
    ] as const
  const grant: Grant = {
    ...{ origin: real.origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1_000 },
    personas: new Map(Object.entries(personas).map(persona)),
    canRead: origin => readable.includes(origin),
    audit: () => undefined,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
  }
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
  })
  t.after(async () => {
    broker.disposeRun(RUN)
    await broker.closeTransport()
  })
  const onCopy = (s0Epoch: string | null = null) => ({
    forkDial: {
      ...{ forkId: 'fork-1', templateId: null, loopbackOrigin: copy.origin },
      ...{ canonicalOrigin: real.origin, s0Epoch },
    },
  })
  const send = (pathAndQuery: string, extras: Partial<BrokerHttpRequest> = {}, waitMs = 4_000) =>
    broker.executeHttp(
      {
        ...{ ...HOP, origin: real.origin, method: 'GET', pathAndQuery, persona: 'member' },
        ...{ runId: RUN, assignmentId: 'a1', session: 'jar-r1', ...extras },
      },
      grant,
      AbortSignal.timeout(waitMs),
    )
  const holdOn = async (origin: string) =>
    valueOf(
      await broker.acquireQuiesceHold(
        { runId: RUN, assignmentId: 'a1', origin },
        null,
        'exclusive_burst',
      ),
    )
  return { real, copy, other, send, onCopy, holdOn }
}

const WITH_PUBLISHED_KEY = { authMutation: { kind: 'rs256_to_hs256_jwks' } } as const

describe('the read of the signing keys', () => {
  test('for a request to a copy: the copy is asked, and the real app receives nothing', async t => {
    const { real, copy, send, onCopy } = await openRun(t, { member: TOKEN })
    await send('/items', { ...onCopy(), ...WITH_PUBLISHED_KEY })
    assert.deepEqual([real.seen, copy.seen], [[], [KEYS, '/items']])
    assert.equal(decodeJwtParts(copy.tokens[0] ?? '').header.alg, 'HS256')
    assert.ok(
      isSignedWithKeyOf(copy, copy.tokens[0]),
      'the token is built from the key of the copy',
    )
  })

  test('twin: for the same request to the real app, the real app is asked', async t => {
    const { real, copy, send } = await openRun(t, { member: TOKEN })
    await send('/items', WITH_PUBLISHED_KEY)
    assert.deepEqual([real.seen, copy.seen], [[KEYS, '/items'], []])
    assert.ok(isSignedWithKeyOf(real, real.tokens[0]))
  })

  test('keys on another origin: a request to a copy is refused, and nobody receives anything', async t => {
    const { real, copy, other, send, onCopy } = await openRun(t, { member: TOKEN })
    const elsewhere = { kind: 'rs256_to_hs256_jwks', jwksUrl: `${other.origin}${KEYS}` } as const
    await assert.rejects(
      send('/items', { ...onCopy(), authMutation: elsewhere }),
      (e: unknown) => e instanceof BrokerDenied && /canonical target origin/.test(e.message),
    )
    assert.deepEqual([real.seen, copy.seen, other.seen], [[], [], []])
    await send('/items', { authMutation: elsewhere })
    assert.deepEqual([real.seen, other.seen], [['/items'], [KEYS]], 'twin: the real app may')
  })

  for (const where of ['real', 'copy'] as const)
    test(`it enters the hold its request has on the ${where} app`, async t => {
      const run = await openRun(t, { member: TOKEN })
      const leaseToken = await run.holdOn(run[where].origin)
      const world = where === 'copy' ? run.onCopy() : {}
      await run.send('/items', { ...world, ...WITH_PUBLISHED_KEY, leaseToken }, 1_500)
      assert.deepEqual(run[where].seen, [KEYS, '/items'])
    })
})

describe('the other reads the broker sends for a request to a copy', () => {
  test('the page that shows whether the copy holds the session is read on the copy', async t => {
    const { real, copy, send, onCopy } = await openRun(t, { member: cookieOf('member', '/me') })
    assert.equal((await send('/items', onCopy('s0-a'))).status, 200)
    assert.deepEqual([real.seen, [...new Set(copy.seen)]], [[], ['/items', '/me']])
  })

  test('the read that says whose a renewed cookie is goes to the copy that renewed it', async t => {
    const { real, copy, send, onCopy } = await openRun(t, {
      member: cookieOf('member', '/me'),
      owner: cookieOf('owner', '/me'),
    })
    await send('/items')
    assert.ok(real.seen.includes('/me'), 'the real app was asked who each caller is')
    real.seen.length = 0
    assert.equal((await send('/refused', onCopy())).status, 403)
    assert.equal((await send('/items', onCopy())).status, 200)
    assert.deepEqual([real.seen, copy.seen], [[], ['/refused', '/me', '/items']])
  })
})

describe('what the builder states', () => {
  const sentFor: BrokerHttpRequest = {
    ...{ hopCustody: 'shared_explore', egress: { plane: 'script_http', roundId: 'round-1' } },
    ...{ origin: 'http://app-a.test', method: 'POST', pathAndQuery: '/items', body: 'x=1' },
    ...{ runId: RUN, assignmentId: 'a1', scopeRevision: 3, persona: 'member' },
    ...{ lane: 'prove', leaseToken: 'hold-1', timeoutMs: 1_234 },
  }
  const page = { origin: 'http://app-a.test', method: 'GET', pathAndQuery: '/me' } as const
  const inherited = {
    ...{ runId: RUN, assignmentId: 'a1', scopeRevision: 3, hopCustody: 'shared_explore' },
  } as const

  test('only the facts that always come from the request, where nothing else is stated', () => {
    const { request } = HostRequest.for({
      ...{ sentFor, round: 'none', lane: 'none', hold: 'none', time: 'default', own: page },
    })
    assert.deepEqual(request, {
      ...{ ...page, ...inherited, egress: { plane: 'auth_handshake', roundId: null } },
    })
  })

  test('its round, lane, hold and time, where that is stated', () => {
    const stated = { round: 'its_round', lane: 'its_lane', time: 'its_time' } as const
    const { request } = HostRequest.for({ sentFor, ...stated, hold: 'its_hold', own: page })
    assert.deepEqual(request, {
      ...{ ...page, ...inherited, egress: { plane: 'auth_handshake', roundId: 'round-1' } },
      ...{ lane: 'prove', leaseToken: 'hold-1', timeoutMs: 1_234 },
    })
    const elsewhere = { ...page, origin: 'http://app-b.test' }
    const held = (
      hold: 'its_hold' | 'its_hold_on_its_origin',
      own: typeof elsewhere | typeof page,
    ) => HostRequest.for({ sentFor, ...stated, hold, own }).request.leaseToken
    assert.equal(held('its_hold_on_its_origin', page), 'hold-1')
    assert.equal(held('its_hold_on_its_origin', elsewhere), undefined)
    assert.equal(held('its_hold', elsewhere), 'hold-1')
  })

  test('nothing in `own` names another run, copy or hold, also where the request names none', () => {
    const { runId: _run, leaseToken: _hold, ...unnamed } = sentFor
    const forkDial = {
      ...{ forkId: 'fork-1', templateId: null, s0Epoch: null },
      ...{ loopbackOrigin: 'http://127.0.0.1:9', canonicalOrigin: page.origin },
    }
    // A wider value gets past the compiler, which only looks at what is written out.
    const own = {
      ...page,
      runId: 'run-b',
      forkDial,
      leaseToken: 'hold-2',
      lane: 'explore' as const,
    }
    const terms = { round: 'none', lane: 'none', hold: 'its_hold', time: 'default' } as const
    const { request } = HostRequest.for({ sentFor: unnamed, ...terms, own })
    for (const fact of ['runId', 'forkDial', 'leaseToken', 'lane'])
      assert.ok(!(fact in request), fact)
  })
})
