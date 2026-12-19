/**
 * Persona session-death attribution (in-process, no network): a `2xx` declared shareable across principals (public
 * static asset) never proves a session alive — it is neither a liveness template nor a death-corroboration witness —
 * and a corroboration with no credential-dependent witness emits the `death_witness_missing` counter; a confirmed
 * death is attributed response-side to the persona's last exchange of ANY method (logout-style `GET` included) whose
 * `Set-Cookie` cleared / rewrote its carried session cookie, while a `GET` leaving those cookies untouched is never
 * blamed.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  type CustodyExchange,
  type CustodyHost,
  PersonaAuthCustody,
  type PersonaReauth,
} from '../src/server/boundary/transport/persona-auth-custody.ts'
import {
  credentialDependentResponse,
  sessionCookieEffect,
  type WireSessionCookies,
} from '../src/server/boundary/transport/persona-death-attribution.ts'

const ORIGIN = 'http://127.0.0.1:1'
const RUN = 'run-death-attribution'
const STATIC: PersonaReauth = { kind: 'static_unrecoverable', reason: 'static' }
/** No session jar on the hop and nothing sent: the carrier's static cookie is the carried value. */
const NO_JAR: WireSessionCookies = { sent: new Map(), jarAdopts: false }
const NO_HEADERS = { headers: {}, body: '', mediaType: 'application/json' }
const PUBLIC_ASSET = {
  headers: { 'cache-control': 'public, max-age=31536000, immutable' },
  body: 'console.log(1)',
  mediaType: 'application/javascript',
}

const persona = (fields: Record<string, unknown>): ResolvedPersona =>
  ({ id: `p_${String(fields.handle)}`, headerName: null, ...fields }) as unknown as ResolvedPersona

type Verdict = 'alive' | 'dead' | 'drifted' | 'inconclusive'
function fakeHost(verdicts: Verdict[]) {
  let clock = 0
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const probed: string[] = []
  const host: CustodyHost = {
    probe: async liveness => {
      probed.push(liveness.template)
      return verdicts.shift() ?? 'inconclusive'
    },
    registerSecret: () => {},
    event: (kind, _message, detail) => void events.push({ kind, detail }),
    probeAnonymous: async () => ({ status: 401, redirect: null }),
    reauthSignal: () => new AbortController().signal,
    now: () => clock,
  }
  const find = (kind: string) => events.find(e => e.kind === kind)
  return { host, events, probed, find, set: (ms: number) => void (clock = ms) }
}

function exchange(
  p: ResolvedPersona,
  template: string,
  status: number,
  startedAt: number,
  method = 'GET',
  wireCookies: WireSessionCookies = NO_JAR,
): CustodyExchange {
  const handle = String((p as { handle: string }).handle)
  return {
    ...{ runKey: RUN, personaKey: `${RUN}\0${handle}\0shared`, handle, persona: p },
    ...{ origin: ORIGIN, pathAndQuery: template, template, method },
    ...{ mutating: method !== 'GET', status, startedAt, wireCookies, callerAuthHeaders: [] },
  }
}

const recover = (c: PersonaAuthCustody, x: CustodyExchange, host: CustodyHost) =>
  c.recover(x, { Authorization: 'Bearer t' }, STATIC, false, host)

test('credential dependence follows Cache-Control sharing semantics, never paths or media types', () => {
  assert.equal(credentialDependentResponse(PUBLIC_ASSET.headers), false)
  assert.equal(credentialDependentResponse({ 'Cache-Control': 'public, max-age=0' }), false)
  assert.equal(credentialDependentResponse({ 'cache-control': 's-maxage=60' }), false)
  assert.equal(credentialDependentResponse({}), true)
  assert.equal(credentialDependentResponse({ 'cache-control': 'private, max-age=60' }), true)
  assert.equal(credentialDependentResponse({ 'cache-control': 'public', vary: 'Cookie' }), true)
  // An authenticated image download is credential-dependent whatever its media type.
  assert.equal(credentialDependentResponse({ 'content-type': 'image/png' }), true)
})

test('a public static asset 200 never qualifies as a liveness template or death witness', async () => {
  const p = persona({ handle: 'm', authKind: 'bearer', secret: 'Bearer t' })
  const custody = new PersonaAuthCustody()
  const { host, probed, find, events } = fakeHost(['dead'])
  // The asset is the FIRST GET: it must not become the liveness template either.
  custody.observe(exchange(p, '/_next/static/app.js', 200, 10), PUBLIC_ASSET, host)
  custody.observe(exchange(p, '/api/me', 200, 20), NO_HEADERS, host)
  await recover(custody, exchange(p, '/api/feed', 401, 30), host)
  assert.deepEqual(probed, ['/api/me'], 'only the credential-dependent liveness template is probed')
  const missing = find('broker.persona_auth.death_witness_missing')
  assert.equal(missing?.detail.witnessMissing, 1)
  assert.equal(missing?.detail.shareableRefused, 1)
  assert.equal(find('broker.persona_dead')?.detail.livenessTemplate, '/api/me')
  assert.ok(!events.some(e => e.kind === 'broker.persona_auth.death_uncorroborated'))
  custody.disposeRun(RUN)

  // A credential-dependent GET is a witness: its `alive` answer keeps the session (no missing counter).
  const c2 = new PersonaAuthCustody()
  const h2 = fakeHost(['dead', 'alive'])
  c2.observe(exchange(p, '/api/me', 200, 10), NO_HEADERS, h2.host)
  c2.observe(exchange(p, '/api/projects', 200, 20), NO_HEADERS, h2.host)
  await recover(c2, exchange(p, '/api/feed', 401, 30), h2.host)
  assert.deepEqual(h2.probed, ['/api/me', '/api/projects'])
  assert.ok(h2.find('broker.persona_auth.death_uncorroborated'))
  assert.equal(h2.find('broker.persona_auth.death_witness_missing'), undefined)
  c2.disposeRun(RUN)
})

test('sessionCookieEffect: cleared / rewritten carried cookies only', () => {
  const p = persona({ handle: 'c', authKind: 'cookie', secret: 'sid=s1; theme=x' })
  const url = new URL(`${ORIGIN}/bye`)
  const joined = 'a=1; Path=/, sid=s1; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/'
  const effect = (q: ResolvedPersona, setCookie: string, wire = NO_JAR) =>
    sessionCookieEffect(q, url, { 'set-cookie': setCookie }, wire)
  assert.equal(effect(p, joined), 'cleared')
  assert.equal(effect(p, 'sid=; Path=/'), 'cleared')
  assert.equal(effect(p, 'sid=s2; Path=/'), 'rewritten')
  assert.equal(effect(p, 'sid=s1; Max-Age=600'), null)
  assert.equal(effect(p, 'other=; Max-Age=0'), null)
  const bearer = persona({ handle: 'b', authKind: 'bearer', secret: 'Bearer t' })
  assert.equal(effect(bearer, 'sid=; Max-Age=0'), null)
  // Compared against the value SENT on the wire (the jar's rotation), never the stale static carrier secret.
  const rotated = { sent: new Map([['sid', 's2']]), jarAdopts: false }
  assert.equal(effect(p, 'sid=s2; Max-Age=600', rotated), null, 'a rolling re-send is untouched')
  assert.equal(effect(p, 'sid=s3; Path=/', rotated), 'rewritten')
  // A rotation the hop's session jar adopts is custody following it, never a kill; a clear still is.
  const jar = { sent: new Map([['sid', 's2']]), jarAdopts: true }
  assert.equal(effect(p, 'sid=s3; Path=/', jar), null)
  assert.equal(effect(p, 'sid=; Max-Age=0', jar), 'cleared')
})

test('a jar-rotated cookie session keeps its liveness evidence and never blames a benign re-issue', async () => {
  // The vault secret stays `sid=s1` while the jar carries the rotated value: the server rotates (adopted by the jar),
  // re-issues the live cookie (rolling) and re-seals it (adopted). None is a kill, and none refuses evidence.
  const p = persona({ handle: 'c', authKind: 'cookie', secret: 'sid=s1' })
  const custody = new PersonaAuthCustody()
  const { host, find, probed, set } = fakeHost(['dead', 'dead', 'dead'])
  const wire = (sid: string, jarAdopts: boolean) => ({ sent: new Map([['sid', sid]]), jarAdopts })
  const issue = (sid: string) => ({
    ...NO_HEADERS,
    headers: { 'set-cookie': `sid=${sid}; Max-Age=600` },
  })
  const feed = exchange(p, '/api/feed', 200, 240, 'GET', wire('s2', true))
  set(100)
  custody.observe(exchange(p, '/api/me', 200, 100, 'GET', wire('s1', true)), issue('s2'), host)
  set(200)
  custody.observe(
    exchange(p, '/api/projects', 200, 190, 'GET', wire('s2', false)),
    issue('s2'),
    host,
  )
  set(250)
  custody.observe(feed, issue('s3'), host)
  set(300)
  await recover(custody, exchange(p, '/api/items', 401, 290, 'GET', wire('s3', true)), host)
  assert.equal(probed[0], '/api/me', 'the rotating first GET is the liveness template')
  assert.ok(probed.includes('/api/feed'), 'the re-sealing GET stays a death-corroboration witness')
  assert.equal(find('broker.persona_auth.death_witness_missing'), undefined)
  assert.equal(
    find('broker.session_self_brick_quarantined'),
    undefined,
    'no benign re-issue is blamed',
  )
  assert.equal(custody.selfBrickDenial(feed.personaKey, 'GET', '/api/feed'), null)
  custody.disposeRun(RUN)
})

test('evidence refused for a session-cookie effect is counted on the missing-witness telemetry', async () => {
  const p = persona({ handle: 'c', authKind: 'cookie', secret: 'sid=s1' })
  const custody = new PersonaAuthCustody()
  const { host, find, set } = fakeHost(['dead'])
  set(100)
  custody.observe(exchange(p, '/api/me', 200, 100), NO_HEADERS, host)
  set(200)
  const rewrite = { ...NO_HEADERS, headers: { 'set-cookie': 'sid=s9; Path=/' } }
  custody.observe(exchange(p, '/api/switch', 200, 190), rewrite, host)
  set(300)
  await recover(custody, exchange(p, '/api/feed', 401, 290), host)
  assert.equal(find('broker.persona_auth.death_witness_missing')?.detail.sessionCookieRefused, 1)
  custody.disposeRun(RUN)
})

test('a GET whose response clears the session cookie is blamed and quarantined', async () => {
  const p = persona({ handle: 'c', authKind: 'cookie', secret: 'sid=s1' })
  const custody = new PersonaAuthCustody()
  const { host, find, probed, set } = fakeHost(['dead'])
  set(100)
  custody.observe(exchange(p, '/api/me', 200, 100), NO_HEADERS, host)
  set(200)
  const bye = exchange(p, '/account/bye', 200, 190)
  custody.observe(
    bye,
    { ...NO_HEADERS, headers: { 'set-cookie': 'sid=; Max-Age=0; Path=/' } },
    host,
  )
  set(250)
  // A public asset 200 after the kill proves nothing: it neither clears the suspect nor becomes a witness.
  custody.observe(exchange(p, '/static/app.css', 200, 240), PUBLIC_ASSET, host)
  set(300)
  await recover(custody, exchange(p, '/api/feed', 401, 290), host)
  assert.deepEqual(probed, ['/api/me'], 'the killing GET is never replayed as a witness')
  const q = find('broker.session_self_brick_quarantined')
  assert.equal(q?.detail.method, 'GET')
  assert.equal(q?.detail.template, '/account/bye')
  assert.equal(q?.detail.cause, 'session_cookie_cleared')
  assert.match(
    String(custody.selfBrickDenial(bye.personaKey, 'GET', '/account/bye')),
    /Quarantined/,
  )
  custody.disposeRun(RUN)
})

test('a GET that leaves the session cookie untouched is never blamed', async () => {
  const p = persona({ handle: 'c', authKind: 'cookie', secret: 'sid=s1' })
  const custody = new PersonaAuthCustody()
  const { host, find, set } = fakeHost(['dead', 'dead'])
  set(100)
  custody.observe(exchange(p, '/api/me', 200, 100), NO_HEADERS, host)
  set(200)
  const prefs = exchange(p, '/api/prefs', 200, 190)
  const untouched = 'theme=dark; Path=/, sid=s1; Max-Age=600; Path=/'
  custody.observe(prefs, { ...NO_HEADERS, headers: { 'set-cookie': untouched } }, host)
  set(300)
  await recover(custody, exchange(p, '/api/feed', 401, 290), host)
  assert.equal(find('broker.session_self_brick_quarantined'), undefined)
  assert.equal(custody.selfBrickDenial(prefs.personaKey, 'GET', '/api/prefs'), null)
  custody.disposeRun(RUN)

  // A credential-dependent success sent after a rewriting GET clears it: the session survived the rewrite.
  const c2 = new PersonaAuthCustody()
  const h2 = fakeHost(['dead', 'dead'])
  h2.set(100)
  c2.observe(exchange(p, '/api/me', 200, 100), NO_HEADERS, h2.host)
  h2.set(200)
  const rotate = { ...NO_HEADERS, headers: { 'set-cookie': 'sid=s2; Path=/' } }
  c2.observe(exchange(p, '/api/refresh', 200, 190), rotate, h2.host)
  h2.set(250)
  c2.observe(exchange(p, '/api/projects', 200, 240), NO_HEADERS, h2.host)
  h2.set(300)
  await recover(c2, exchange(p, '/api/feed', 401, 290), h2.host)
  assert.equal(h2.find('broker.session_self_brick_quarantined'), undefined)
  c2.disposeRun(RUN)
})
