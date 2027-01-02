/**
 * Named session jars of the real `RequestBroker` on loopback: what a jar name may be, how much a jar holds, where its
 * cookies go, what empties it, and that no cookie value reaches a result or the database.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test } from 'node:test'
import { runScopeKey } from '../src/server/boundary/transport/broker-jar-scope.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
  type Grant,
} from '../src/server/boundary/transport/broker.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import {
  makeLabGrant,
  makeStore,
  setupApprovedRun,
  startHttpFixture,
  withEnv,
} from './v4-tier-helpers.ts'
import { sentHeaderFields } from '../src/server/core/http/header-planes.ts'

type Ask = Pick<BrokerHttpRequest, 'origin' | 'pathAndQuery'> & Partial<BrokerHttpRequest>

const inLab = <T>(fn: () => Promise<T>): Promise<T> => withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, fn)
const send = (broker: SealedRunBroker, grant: Grant, ask: Ask) =>
  inLab(() =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        method: 'GET',
        ...ask,
      },
      grant,
      AbortSignal.timeout(5000),
    ),
  )

test('a jar name is 1 to 32 plain characters: an empty, longer, path-like or spaced one is denied', async t => {
  const { origin, requests } = await startHttpFixture(t, (_req, _body, res) => res.end('ok'))
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  const grant = makeLabGrant(origin)
  for (const session of ['a', 'jar_0123456789abcdef0123456789ab'])
    assert.equal((await send(broker, grant, { origin, pathAndQuery: '/', session })).status, 200)
  for (const session of ['', 'jar_0123456789abcdef0123456789abc', '../escape', 'jar space'])
    await assert.rejects(send(broker, grant, { origin, pathAndQuery: '/', session }), BrokerDenied)
  assert.equal(requests.length, 2, 'a denied name sends nothing')
})

test('a jar holds no more cookies than its limit', async t => {
  const { origin, requests } = await startHttpFixture(t, (req, _body, res) => {
    if (req.url === '/bake-many')
      res.setHeader(
        'Set-Cookie',
        Array.from({ length: 40 }, (_, i) => `c${i}=val_${i}; Path=/`),
      )
    res.end('ok')
  })
  const broker = new SealedRunBroker({ rejectUnauthorized: false, maxCookiesPerJar: 32 })
  const jar = { origin, session: 'cap-jar', assignmentId: 'a1' }
  await send(broker, makeLabGrant(origin), { ...jar, pathAndQuery: '/bake-many' })
  await send(broker, makeLabGrant(origin), { ...jar, pathAndQuery: '/echo' })
  const sent = String(requests.at(-1)?.headers.cookie ?? '')
    .split(';')
    .filter(pair => pair.trim().length > 0)
  assert.ok(sent.length >= 1 && sent.length <= 32, `the jar sent ${sent.length} cookies`)
})

test('a cookie with Path=/api is sent under /api only', async t => {
  const { origin, requests } = await startHttpFixture(t, (req, _body, res) => {
    if (req.url === '/api/login')
      res.setHeader('Set-Cookie', 'api_sid=SECRET_API_SID; Path=/api; HttpOnly')
    res.end('ok')
  })
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  const grant = makeLabGrant(origin)
  const cookieSentTo = async (pathAndQuery: string) => {
    await send(broker, grant, { origin, pathAndQuery, session: 'path-jar' })
    return requests.at(-1)?.headers.cookie
  }
  await cookieSentTo('/api/login')
  assert.match(String(await cookieSentTo('/api/me')), /api_sid=/)
  assert.equal(await cookieSentTo('/public'), undefined)
})

test('a persona sends its stored credential next to the cookies of the jar', async t => {
  const { origin, requests } = await startHttpFixture(t, (req, _body, res) => {
    if (req.url === '/login') res.setHeader('Set-Cookie', 'sid=JAR_LOW_PRIV; Path=/')
    res.end('ok')
  })
  const { storage } = makeStore(t)
  const secret = 'VAULT_JWT_AUTHORITATIVE'
  const { personaMap } = await setupApprovedRun(storage, {
    seeds: [origin],
    personas: [{ handle: 'vault_user', roleLabel: 'Admin', authKind: 'bearer', secret }],
  })
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  const grant = makeLabGrant(origin, {
    personas: personaMap,
    secrets: [{ placeholder: '[redacted]', value: secret }],
  })
  const as = { origin, session: 'prec-jar', persona: 'vault_user' }
  await send(broker, grant, { ...as, pathAndQuery: '/login' })
  await send(broker, grant, { ...as, pathAndQuery: '/me' })
  const last = requests.at(-1)!
  assert.equal(last.headers.authorization, `Bearer ${secret}`)
  assert.match(String(last.headers.cookie ?? ''), /sid=/)
})

test('an origin that leaves the scope is refused, and purging it empties its jars', async t => {
  const { origin, requests } = await startHttpFixture(t, (req, _body, res) => {
    if (req.url === '/login') res.setHeader('Set-Cookie', 'sid=REVOKE_ME_COOKIE; Path=/')
    res.end('ok')
  })
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  let isInScope = true
  const grant = makeLabGrant(origin, { canRead: o => isInScope && o === origin })
  const jar = { origin, session: 'rev-jar' }
  await send(broker, grant, { ...jar, pathAndQuery: '/login' })
  isInScope = false
  await assert.rejects(
    send(broker, grant, { ...jar, pathAndQuery: '/me' }),
    /denied|revoked|scope/i,
  )
  broker.purgeSessionJars({ kind: 'run_origin', runId: runScopeKey(undefined), origin }, undefined)
  isInScope = true
  await send(broker, grant, { ...jar, pathAndQuery: '/me' })
  assert.equal(requests.at(-1)?.headers.cookie, undefined)
})

test('ten requests at once after a scope revocation: none is sent, and the jar is empty when the scope returns', async t => {
  const { origin, requests } = await startHttpFixture(t, (req, _body, res) => {
    if (req.url === '/login') res.setHeader('Set-Cookie', 'sid=STORM_COOKIE_SECRET; Path=/')
    res.end('ok')
  })
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage, { seeds: [origin] })
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  let isInScope = true
  const grant = makeLabGrant(origin, { canRead: o => isInScope && o === origin })
  const jar = { origin, session: 'storm-jar', runId }
  await inLab(async () => {
    await send(broker, grant, { ...jar, pathAndQuery: '/login' })
    const sentBefore = requests.length
    isInScope = false
    storage.command({
      ...{ requestId: randomUUID(), runId, action: 'scope', consent: true },
      ...{ expectedScopeRevision: 1, assetIds: [] },
    })
    broker.purgeSessionJars({ kind: 'run_origin', runId: runScopeKey(runId), origin }, undefined)
    const storm = await Promise.allSettled(
      Array.from({ length: 10 }, (_, i) =>
        send(broker, grant, { ...jar, pathAndQuery: `/probe/${i}` }),
      ),
    )
    assert.deepEqual([...new Set(storm.map(one => one.status))], ['rejected'])
    assert.equal(requests.length, sentBefore)
    isInScope = true
    await send(broker, grant, { ...jar, pathAndQuery: '/after' })
    assert.equal(requests.at(-1)?.headers.cookie, undefined)
  })
})

test('a jar carries a login to the next request, and neither result holds the cookie', async t => {
  const secret = 'SECRET_SESSION_COOKIE_ABC999'
  const { origin } = await startHttpFixture(t, (req, _body, res) => {
    if (req.url === '/login') res.setHeader('Set-Cookie', `sid=${secret}; HttpOnly; Path=/`)
    res.setHeader('Content-Type', 'application/json')
    res.end(JSON.stringify({ authed: req.headers.cookie?.includes(secret) ?? false }))
  })
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  const jar = { origin, session: 'jar-main', runId: randomUUID(), assignmentId: randomUUID() }
  const login = await send(broker, makeLabGrant(origin), { ...jar, pathAndQuery: '/login' })
  const me = await send(broker, makeLabGrant(origin), { ...jar, pathAndQuery: '/me' })
  assert.deepEqual(JSON.parse(me.body), { authed: true })
  assert.ok(!JSON.stringify([login, me]).includes(secret))
})

test('a followed redirect to another host does not take the cookie along', async t => {
  // A distinct host: cookies are not isolated by port (RFC 6265 section 8.5).
  const b = await startHttpFixture(t, (_req, _body, res) => res.end('b-ok'), 'localhost')
  const a = await startHttpFixture(t, (req, _body, res) => {
    if (req.url === '/login') res.setHeader('Set-Cookie', 'a_sid=ORIGIN_A_SECRET; Path=/')
    if (req.url === '/redir') res.writeHead(302, { Location: `${b.origin}/dest` })
    res.end()
  })
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  const grant = makeLabGrant(a.origin, { canRead: o => o === a.origin || o === b.origin })
  const jar = { origin: a.origin, session: 'redir-jar' }
  await send(broker, grant, { ...jar, pathAndQuery: '/login' })
  await send(broker, grant, { ...jar, pathAndQuery: '/redir', followRedirects: true })
  assert.match(String(a.requests.at(-1)?.headers.cookie), /a_sid=/)
  assert.equal(b.requests.length, 1, 'the redirect was followed to B')
  assert.equal(b.requests[0]?.headers.cookie, undefined)
})

test('a recorded exchange holds no cookie value, not even one the target echoes', async t => {
  const secret = 'ULTRA_RAW_SESSION_COOKIE_VALUE_007'
  const { origin } = await startHttpFixture(t, (_req, _body, res) => {
    res.setHeader('Set-Cookie', `sid=${secret}; Path=/`)
    res.end(`echo:${secret}`)
  })
  const { storage } = makeStore(t)
  const { runId, run } = await setupApprovedRun(storage, { seeds: [origin] })
  const { id: assignmentId } = storage.makeWorker(run, 'investigation', run.candidates[0], 't', 'o')
  const ex = await send(new SealedRunBroker({ rejectUnauthorized: false }), makeLabGrant(origin), {
    origin,
    pathAndQuery: '/1',
    session: 'scrub-jar',
  })
  const reqHeaders = sentHeaderFields(ex.reqHeaders)
  const ids = { runId, assignmentId, scopeRevision: 1 }
  storage.recordExchange({ ...ex, reqHeaders, ...ids, extent: 'whole' })
  storage.flushNow()
  const rows = storage.client
    .prepare(
      'SELECT req_headers, resp_headers, body_preview FROM broker_exchanges WHERE run_id = ?',
    )
    .all(runId)
  assert.equal(rows.length, 1)
  assert.ok(!JSON.stringify(rows).includes(secret))
})
