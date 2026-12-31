/**
 * `authMutation` of the real `RequestBroker`: the broker itself changes a persona's JWT on the wire (the caller never
 * holds it), refuses what the grant does not allow, and scrubs both the stored and the changed token from the result.
 */
import assert from 'node:assert/strict'
import { generateKeyPairSync, randomUUID } from 'node:crypto'
import { test, type TestContext } from 'node:test'
import {
  BrokerApprovalRequired,
  BrokerDenied,
  type BrokerHttpRequest,
} from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import {
  decodeJwtParts,
  makeHs256Jwt,
  makeLabGrant,
  makePublicGrant,
  makeStore,
  makeVirtualPublicBroker,
  setupApprovedRun,
  startHttpFixture,
  withEnv,
} from './v4-tier-helpers.ts'

const EGRESS = {
  hopCustody: 'host_choreography',
  egress: { plane: 'script_http', roundId: null },
} as const satisfies Partial<BrokerHttpRequest>

/** Persona `user` with `jwt` in the vault, on a target that answers as `onRequest` does. */
async function personaOn(
  t: TestContext,
  jwt: string,
  onRequest: Parameters<typeof startHttpFixture>[1] = (_req, _body, res) => res.end('ok'),
) {
  const { origin, requests } = await startHttpFixture(t, onRequest)
  const { storage } = makeStore(t)
  const { runId, personaMap } = await setupApprovedRun(storage, {
    seeds: [origin],
    personas: [{ handle: 'user', roleLabel: 'User', authKind: 'bearer', secret: jwt }],
  })
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  const grant = makeLabGrant(origin, {
    personas: personaMap,
    secrets: [{ placeholder: '[redacted]', value: jwt }],
  })
  const send = (ask: Partial<BrokerHttpRequest>) =>
    withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () =>
      broker.executeHttp(
        { ...EGRESS, origin, method: 'GET', pathAndQuery: '/api/me', persona: 'user', ...ask },
        grant,
        AbortSignal.timeout(5000),
      ),
    )
  const lastToken = () => String(requests.at(-1)?.headers.authorization).slice('Bearer '.length)
  return { origin, requests, storage, runId, send, lastToken }
}

test('alg_none and strip_signature send the token without its signature', async t => {
  const jwt = makeHs256Jwt({ alg: 'HS256', typ: 'JWT' }, { sub: 'alice', role: 'user' })
  const { send, lastToken } = await personaOn(t, jwt)
  await send({ authMutation: { kind: 'alg_none' } })
  assert.equal(decodeJwtParts(lastToken()).header.alg, 'none')
  assert.equal(decodeJwtParts(lastToken()).signature, '')
  await send({ authMutation: { kind: 'strip_signature' } })
  assert.equal(decodeJwtParts(lastToken()).header.alg, 'HS256')
  assert.equal(decodeJwtParts(lastToken()).signature, '')
})

test('expired_replay moves the expiry into the past', async t => {
  const now = Math.floor(Date.now() / 1000)
  const jwt = makeHs256Jwt({ alg: 'HS256', typ: 'JWT' }, { sub: 'u1', exp: now + 3600 })
  const { send, lastToken } = await personaOn(t, jwt)
  await send({ authMutation: { kind: 'expired_replay', skewSeconds: 7200 } })
  assert.ok(Number(decodeJwtParts(lastToken()).payload.exp) < now)
})

test('rs256_to_hs256_jwks signs the token with the public key the target serves', async t => {
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
  const key = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', use: 'sig', alg: 'RS256' }
  const jwt = makeHs256Jwt({ alg: 'RS256', typ: 'JWT', kid: 'k1' }, { sub: 'alice' })
  const { origin, requests, send, lastToken } = await personaOn(t, jwt, (req, _body, res) => {
    res.setHeader('Content-Type', 'application/json')
    res.end(JSON.stringify(req.url === '/.well-known/jwks.json' ? { keys: [key] } : {}))
  })
  const jwksUrl = `${origin}/.well-known/jwks.json`
  await send({ authMutation: { kind: 'rs256_to_hs256_jwks', jwksUrl } })
  assert.equal(requests[0]?.url, '/.well-known/jwks.json')
  assert.equal(decodeJwtParts(lastToken()).header.alg, 'HS256')
  assert.ok(decodeJwtParts(lastToken()).signature.length > 10)
})

test('jku_x5u_canary names a callback address, and a target that fetches it is seen', async t => {
  const canary = new CanaryBroker()
  await canary.startListener({ host: '127.0.0.1', port: 0 })
  t.after(() => canary.stopListener())
  const jwt = makeHs256Jwt({ alg: 'RS256', typ: 'JWT' }, { sub: 'alice' })
  const { origin, storage, runId, send } = await personaOn(t, jwt, async (req, _body, res) => {
    const { header } = decodeJwtParts(String(req.headers.authorization).slice('Bearer '.length))
    if (typeof header.jku === 'string') await fetch(header.jku)
    res.end('ok')
  })
  const { token, httpUrl } = canary.mintCanary(runId, 'jku-test', origin, { storage })
  assert.equal(canary.checkCanary(token, { storage, runId }).triggered, false)
  await send({ authMutation: { kind: 'jku_x5u_canary', header: 'jku', value: httpUrl } })
  assert.equal(canary.checkCanary(token, { storage, runId }).triggered, true)
})

test('neither the stored nor the changed token is in the result, although the target echoes it', async t => {
  const jwt = makeHs256Jwt({ alg: 'HS256', typ: 'JWT' }, { sub: 'secret_alice' })
  const { send, lastToken } = await personaOn(t, jwt, (req, _body, res) => {
    res.setHeader('Content-Type', 'application/json')
    res.end(JSON.stringify({ echoedAuth: req.headers.authorization }))
  })
  const result = JSON.stringify(await send({ authMutation: { kind: 'alg_none' } }))
  assert.ok(lastToken().length > 10 && lastToken() !== jwt)
  assert.ok(!result.includes(jwt), 'the stored token')
  assert.ok(!result.includes(lastToken()), 'the changed token')
})

test('a change without a persona, or with a destructive value, is denied and sends nothing', async t => {
  const { requests, send } = await personaOn(t, makeHs256Jwt({ alg: 'HS256' }, { sub: 'u1' }))
  await assert.rejects(
    send({ persona: undefined, authMutation: { kind: 'alg_none' } }),
    BrokerDenied,
  )
  await assert.rejects(
    send({ authMutation: { kind: 'kid_inject', value: '; rm -rf /' } }),
    BrokerDenied,
  )
  assert.equal(requests.length, 0)
})

test('claim_swap on a public target below Tier 3 is not sent without an approval', async () => {
  const origin = 'https://public-app.example.invalid'
  let sent = 0
  const broker = makeVirtualPublicBroker(() => {
    sent += 1
    return { status: 200, headers: {}, body: 'ok' }
  })
  const user = {
    ...{ id: randomUUID(), handle: 'u1', roleLabel: 'User', originAllowlist: [origin] },
    ...{ authKind: 'bearer' as const, headerName: null, canaryMarkers: [] },
    secret: makeHs256Jwt({ alg: 'HS256', typ: 'JWT' }, { sub: 'u1', role: 'user' }),
  }
  await assert.rejects(
    broker.executeHttp(
      {
        ...EGRESS,
        ...{ origin, method: 'GET', pathAndQuery: '/api/admin', persona: 'u1' },
        authMutation: { kind: 'claim_swap', claims: { role: 'admin' } },
      },
      makePublicGrant(origin, { tier: 2, personas: new Map([['u1', user]]) }),
      AbortSignal.timeout(5000),
    ),
    error => error instanceof BrokerDenied || error instanceof BrokerApprovalRequired,
  )
  assert.equal(sent, 0)
})
