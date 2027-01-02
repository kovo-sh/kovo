// @kernel
/**
 * c60-aadc08342f (`pmr-f05ea179e709`): `forced_session_invalidation` held an ended session only on later reads of the
 * same page, so a clean app with one transient `401` confirmed although the same credential was then served another
 * signed-in page. The end now holds on every target of the origin (`DeleteHeldScope` `whole_session`), bar a request
 * attested credential-free and a page the round proves public. A step-up deletion keeps its one-object scope.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import {
  evaluateStepUpFactorBypass,
  type ProtocolReadArm,
} from '../src/server/kernel/oracles/protocol-state.ts'
import {
  evaluateForcedSessionInvalidation,
  type ForcedSessionInvalidationInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'
import { brokerArmIdentityOf } from './helpers/broker-arm-identity.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { arm, stepUpInput } from './helpers/step-up-held-round.ts'

const NOT_ENDED = 'forced_session_invalidation_victim_session_not_ended'

// ===== Kernel =====

type Input = Omit<ForcedSessionInvalidationInput, 'transcript'> & {
  readonly victimAliveBefore: ProtocolReadArm
  readonly transcript: readonly ProtocolReadArm[]
}
const CORPUS = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-fsi-early-anonymous-denial-c1d289c7ba12-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { readonly publicDataPins: readonly { readonly id: string; readonly input: Input }[] }
/** Host order: ctrl-before (1), victim-before (2), probe (3), victim-after (4), ctrl-after (5), anon-last (6). */
const PINNED = CORPUS.publicDataPins.find(
  p => p.id === 'live-bystander-anonymous-read-denied-last',
)!.input

/** The pinned round with ten times the room between its arms, so an exchange fits between any two. */
const spread = (x: ProtocolReadArm): ProtocolReadArm => ({
  ...x,
  seq: x.seq * 10,
  startedAtMs: x.seq * 100,
  endedAtMs: x.seq * 100 + 5,
})
const LIVE = Object.fromEntries(
  Object.entries(PINNED).map(([k, v]) => {
    if (Array.isArray(v)) return [k, v.map(spread)]
    return [k, v !== null && typeof v === 'object' ? spread(v as ProtocolReadArm) : v]
  }),
) as unknown as Input

const judge = (...extra: readonly ProtocolReadArm[]): string | null => {
  const v = evaluateForcedSessionInvalidation({
    ...LIVE,
    transcript: [...LIVE.transcript, ...extra].sort((a, b) => a.seq - b.seq),
  })
  return v.confirmed ? 'confirmed' : v.rejectedBy
}

type Over = Partial<ProtocolReadArm>
/** The owner's `GET path` on the credential the probe is claimed to have ended. */
const owner = (seq: number, pathAndQuery: string, body: unknown, over: Over = {}) => ({
  ...LIVE.victimAliveBefore,
  exchangeId: `x-${seq}`,
  seq,
  startedAtMs: seq * 10,
  endedAtMs: seq * 10 + 5,
  pathAndQuery,
  responseBody: JSON.stringify(body),
  ...over,
})
const ANONYMOUS = { principalId: null, credentialFingerprint: null }
const anon = (seq: number, pathAndQuery: string, body: unknown, over: Over = {}) =>
  owner(seq, pathAndQuery, body, { ...ANONYMOUS, ...over })
const JSON_TYPE = { 'content-type': 'application/json' }
const cookie = (value: string): Over => ({
  responseHeaders: { ...JSON_TYPE, 'set-cookie': value },
})

const ORDERS = '/account/orders'
const DENIED = { error: 'unauthenticated' }
const NEWS = { news: [{ id: 'p1', title: 'Hello' }] }
const P1 = { id: 'p1', title: 'Hello' }
const P2 = { id: 'p2', title: 'Draft' }

describe('a session end holds on every page of the origin (@kernel)', () => {
  it('TP: no later owner read confirms', () => assert.equal(judge(), 'confirmed'))
  it('TP: a later owner 401 on another page confirms', () => {
    assert.equal(judge(owner(70, ORDERS, DENIED, { status: 401 })), 'confirmed')
  })
  it('TP: another principal, or another origin, says nothing of the session', () => {
    const peer = { principalId: 'dave', credentialFingerprint: 'fp-dave' }
    assert.equal(judge(owner(70, ORDERS, NEWS, peer)), 'confirmed')
    const origin = 'https://other.example.test'
    assert.equal(judge(owner(70, ORDERS, NEWS, { origin })), 'confirmed')
  })
  it('FP: the same credential served another page rejects, alone or after a 401 there', () => {
    assert.equal(judge(owner(70, ORDERS, { orders: [7] })), NOT_ENDED)
    const refused = owner(70, ORDERS, DENIED, { status: 401 })
    assert.equal(judge(refused, owner(80, ORDERS, { orders: [7] })), NOT_ENDED)
  })
  it('FP: another page the anonymous caller is refused rejects', () => {
    const refused = anon(80, ORDERS, DENIED, { status: 401 })
    assert.equal(judge(owner(70, ORDERS, { orders: [7] }), refused), NOT_ENDED)
  })
  const CUT = { ...JSON_TYPE, 'content-length': '900' }
  for (const [name, over] of Object.entries<Over>({
    'a 403': { status: 403 },
    'a 404': { status: 404 },
    'a 302': { status: 302, responseHeaders: { location: '/login' } },
    'a 500': { status: 500 },
    'a cut 401': { status: 401, responseHeaders: CUT },
    'an accepted POST': { method: 'POST', requestBody: '{"sku":"s1"}' },
  }))
    it(`FP: ${name} to the owner on another page rejects`, () => {
      assert.equal(judge(owner(70, ORDERS, { ok: true }, over)), NOT_ENDED)
    })
})

describe('a page the round proves public says nothing of the session (@kernel)', () => {
  const page = owner(70, '/public', NEWS)
  it('TP: an identical anonymous 200 after the probe confirms, before or after the owner read', () => {
    assert.equal(judge(page, anon(80, '/public', NEWS)), 'confirmed')
    assert.equal(judge(anon(65, '/public', NEWS), page), 'confirmed')
  })
  it('TP: the same Set-Cookie on both answers confirms', () => {
    const banner = cookie('banner=seen; Path=/')
    const read = owner(70, '/public', NEWS, banner)
    assert.equal(judge(read, anon(80, '/public', NEWS, banner)), 'confirmed')
  })
  it('FP: an optional-auth page that names the owner rejects', () => {
    const home = owner(70, '/home', { user: 'alex' })
    assert.equal(judge(home, anon(80, '/home', { user: null })), NOT_ENDED)
  })
  it('FP: an optional-auth list with one more owner row rejects, and so does one row fewer', () => {
    const [one, two] = [{ posts: [P1] }, { posts: [P1, P2] }]
    assert.equal(judge(owner(70, '/posts', two), anon(80, '/posts', one)), NOT_ENDED)
    assert.equal(judge(owner(70, '/posts', one), anon(80, '/posts', two)), NOT_ENDED)
  })
  it('FP: a public body with an owner-only or another Set-Cookie rejects', () => {
    const read = owner(70, '/public', NEWS, cookie('sid=next; HttpOnly'))
    assert.equal(judge(read, anon(80, '/public', NEWS)), NOT_ENDED)
    const guest = anon(80, '/public', NEWS, cookie('sid=guest; HttpOnly'))
    assert.equal(judge(read, guest), NOT_ENDED)
  })
  it('FP: an unrecorded response header plane on either read rejects', () => {
    const { responseHeaders: _owner, ...bare } = page
    assert.equal(judge(bare, anon(80, '/public', NEWS)), NOT_ENDED)
    const { responseHeaders: _anon, ...bareAnon } = anon(80, '/public', NEWS)
    assert.equal(judge(page, bareAnon), NOT_ENDED)
  })
  // pmr-fad132589de5: the kept prefixes agree, and what was cut may be the live session's own.
  for (const [name, cut] of Object.entries<Over>({
    'a cut Set-Cookie line': { responseSetCookieHeaderTruncated: true },
    'a cut header value': { responseHeaderTruncated: true },
    'a Set-Cookie at the header ceiling': cookie('s'.repeat(2048)),
  }))
    it(`FP: a public body with ${name} rejects, on both reads or one`, () => {
      const [read, replay] = [owner(70, '/public', NEWS, cut), anon(80, '/public', NEWS, cut)]
      assert.equal(judge(read, replay), NOT_ENDED)
      assert.equal(judge(read, anon(80, '/public', NEWS)), NOT_ENDED)
      assert.equal(judge(page, replay), NOT_ENDED)
    })
  it('TP: attested whole headers on both answers confirm', () => {
    const whole: Over = { responseHeaderTruncated: false, responseLocationCount: 0 }
    const [read, replay] = [owner(70, '/public', NEWS, whole), anon(80, '/public', NEWS, whole)]
    assert.equal(judge(read, replay), 'confirmed')
  })
  it('FP: an anonymous 200 from before the probe proves nothing of the page after it', () => {
    assert.equal(judge(anon(15, '/public', NEWS), page), NOT_ENDED)
  })
  it('FP: the probe lies between the two reads whatever its verb', () => {
    const asGet = (x: ProtocolReadArm): ProtocolReadArm => {
      const { requestBody: _body, ...rest } = x
      return { ...rest, method: 'GET' }
    }
    const probe = asGet(LIVE.probe!)
    const transcript = LIVE.transcript.map(x => (x.exchangeId === probe.exchangeId ? probe : x))
    const verdict = (...extra: readonly ProtocolReadArm[]) =>
      evaluateForcedSessionInvalidation({
        ...LIVE,
        probe,
        transcript: [...transcript, ...extra].sort((a, b) => a.seq - b.seq),
      })
    assert.equal(verdict().confirmed, true)
    assert.equal(verdict(page, anon(80, '/public', NEWS)).confirmed, true)
    assert.equal(verdict(anon(15, '/public', NEWS), page).rejectedBy, NOT_ENDED)
  })
  it('FP: a write between, or concurrent with, the two reads rejects; one after both does not', () => {
    const bob = { principalId: 'bob', credentialFingerprint: 'fp-bob', method: 'POST' }
    const publish = (seq: number, over: Over = {}) =>
      owner(seq, '/publish', { ok: true }, { ...bob, requestBody: '{}', ...over })
    const replay = anon(80, '/public', NEWS)
    assert.equal(judge(page, publish(75), replay), NOT_ENDED)
    assert.equal(judge(page, replay, publish(90, { startedAtMs: 702 })), NOT_ENDED)
    assert.equal(judge(page, replay, publish(90)), 'confirmed')
  })
  it('FP: a page that refused one anonymous replay rejects', () => {
    const refused = anon(75, '/public', DENIED, { status: 401 })
    assert.equal(judge(page, refused, anon(80, '/public', NEWS)), NOT_ENDED)
  })
  it('FP: an anonymous read of another query proves nothing', () => {
    assert.equal(judge(page, anon(80, '/public?page=2', NEWS)), NOT_ENDED)
  })
})

describe('only an attested credential-free request is no session use (@kernel)', () => {
  const login = (over: Over = {}) =>
    anon(70, '/login', { ttl: 900 }, { method: 'POST', requestHeaders: {}, ...over })
  it('TP: a later anonymous login or page confirms, pre-W1 or attested', () => {
    assert.equal(judge(login()), 'confirmed')
    assert.equal(judge(login({ armIdentity: brokerArmIdentityOf(null) })), 'confirmed')
    assert.equal(judge(anon(70, '/other', NEWS)), 'confirmed')
  })
  it('FP: a credential header on a hop with no named principal rejects', () => {
    const requestHeaders = { authorization: 'Bearer tok-unknown-1' }
    assert.equal(judge(login({ requestHeaders })), NOT_ENDED)
    assert.equal(judge(login({ requestHeaders: { cookie: 'sid=unknown' } })), NOT_ENDED)
  })
  it('FP: an unrecorded header plane, an unattested identity or a carried atom rejects', () => {
    const { requestHeaders: _headers, ...bare } = login()
    assert.equal(judge(bare), NOT_ENDED)
    assert.equal(judge(login({ armIdentity: null })), NOT_ENDED)
    const unattested = { kind: 'unattested', reason: 'broker_unprojected' } as const
    assert.equal(judge(login({ armIdentity: unattested })), NOT_ENDED)
    assert.equal(judge(login({ armIdentity: brokerArmIdentityOf('victor') })), NOT_ENDED)
  })
})

describe('a step-up deletion keeps its one-object scope (@kernel)', () => {
  it('TP: a signed-out readback confirms beside a later read of a sibling object', () => {
    const READ = '/api/v1/vault/7'
    const input = stepUpInput(
      {
        effect: 'resource_deletion',
        statePath: ['token'],
        readPath: READ,
        before: { token: 'tok-1' },
        after: arm(5, 'GET', READ, DENIED, { status: 401 }),
        probe: { method: 'DELETE', path: READ, body: {} },
        answer: { ok: true },
      },
      [arm(6, 'GET', '/api/v1/vault/8', { token: 'tok-8' })],
    )
    const v = evaluateStepUpFactorBypass(input)
    assert.equal(v.confirmed, true, JSON.stringify(v))
  })
})

// ===== Loopback =====

const TOKENS = {
  victor: 'tok-victor-7c1a9e2f',
  carol: 'tok-carol-3b8d0e41',
  bob: 'tok-bob-9f2c6a15',
}
const ROUND = `
await kovo.control('controlAliveBefore', () => kovo.user('carol').fetch('/me'))
await kovo.control('victimAliveBefore', () => kovo.user('victor').fetch('/me'))
await kovo.control('actorBaselineDenied', () => kovo.user('bob').fetch('/rp/hint'))
await kovo.probe(() => kovo.user('bob').fetch('/rp/hint', { query: { hint: 'victor' } }))
await kovo.control('victimAfter', () => kovo.user('victor').fetch('/me'))
await kovo.control('controlAfter', () => kovo.user('carol').fetch('/me'))
`

/** `/rp/hint` ends the hinted persona's newest login, or only makes its next read miss a rebuilding cache once. */
async function prove(
  t: { readonly after: (fn: () => unknown) => void },
  effect: 'ends_session' | 'one_cache_miss',
  later: string,
) {
  const live = new Set(Object.values(TOKENS))
  const newest = new Map<string, string>(Object.entries(TOKENS))
  const missOnce = new Set<string>()
  const seen: string[] = []
  let minted = 0
  const srv = createServer((req, res) => {
    req.resume()
    const url = new URL(req.url ?? '/', 'http://x')
    const token = (req.headers.authorization ?? '').replace(/^Bearer /, '')
    const send = (status: number, body: unknown, headers: Record<string, string> = {}): void => {
      if (url.pathname !== '/me' && url.pathname !== '/rp/hint')
        seen.push(`${token === '' ? 'anonymous' : 'signed'} ${url.pathname} ${status}`)
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end(JSON.stringify(body))
    }
    if (url.pathname === '/rp/hint') {
      const target = newest.get(url.searchParams.get('hint') ?? '')
      if (target && effect === 'ends_session') live.delete(target)
      else if (target) missOnce.add(target)
      return send(200, { ok: true })
    }
    if (url.pathname === '/public') return send(200, NEWS)
    if (url.pathname === '/sliding')
      return send(200, NEWS, live.has(token) ? { 'set-cookie': 'seen=1; Path=/' } : {})
    const status = live.has(token) && !missOnce.delete(token) ? 200 : 401
    return send(status, status === 200 ? { token: token.slice(0, 9) } : {})
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: Object.fromEntries(
      Object.entries(TOKENS).map(([id, token]) => [
        id,
        { headers: { Authorization: `Bearer ${token}` }, tenant: 't1', role: 'member' },
      ]),
    ),
    mintIsolatedSession: async (input: { personaHandle: string }) => {
      const persona = Object.keys(TOKENS).find(p => input.personaHandle.includes(p))
      assert.ok(persona, input.personaHandle)
      const token = `tok-login-${++minted}-${persona}-5d2c8e1a`
      live.add(token)
      newest.set(persona, token)
      return mintedLogin({ headers: { Authorization: `Bearer ${token}` } })
    },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'forced_session_invalidation',
    mode: 'isolated_generation_target',
    script: ROUND + later,
  })
  return { out, seen }
}

const OWNER_ORDERS = `await kovo.user('victor').fetch('/account/orders')`
const bothRead = (path: string): string =>
  `await kovo.user('victor').fetch('${path}')\nawait kovo.user('anonymous').fetch('${path}')`

describe('forced_session_invalidation over 127.0.0.1 with a later read of another page', () => {
  it('TP: a revoked session refused on another page too confirms', async t => {
    const { out, seen } = await prove(t, 'ends_session', OWNER_ORDERS)
    assert.equal(seen[0], 'signed /account/orders 401')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
  it('TP: a revoked session served a page the anonymous caller is served too confirms', async t => {
    const { out, seen } = await prove(t, 'ends_session', bothRead('/public'))
    assert.deepEqual(seen.slice(0, 2), ['signed /public 200', 'anonymous /public 200'])
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
  it('FP: one transient 401, then the same session is served another page, rejects', async t => {
    const { out, seen } = await prove(t, 'one_cache_miss', OWNER_ORDERS)
    assert.deepEqual(seen, ['signed /account/orders 200'])
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, NOT_ENDED, JSON.stringify(out))
  })
  it('FP: a public body that sets a cookie for the live session only rejects', async t => {
    const { out, seen } = await prove(t, 'one_cache_miss', bothRead('/sliding'))
    assert.deepEqual(seen, ['signed /sliding 200', 'anonymous /sliding 200'])
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, NOT_ENDED, JSON.stringify(out))
  })
})
