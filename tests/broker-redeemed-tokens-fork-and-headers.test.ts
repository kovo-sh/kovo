/**
 * Non-vault token custody of the run broker over a recorded transport edge: the `(run, egress.roundId, fork, origin)`
 * allowlist, redemption under any RFC 9110 auth-scheme and custom header, the persona vault secrets no anonymous request
 * may smuggle in a header, the sealed `vaultSecretAbsent` fact of every carrier, and same-format decoys.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
  type Grant,
} from '../src/server/boundary/transport/broker.ts'
import { VAULT_SECRET_CARRIED_EVENT } from '../src/server/boundary/transport/broker-redeemed-admission.ts'
import {
  REDEEMED_TOKEN_ADMITTED_EVENT,
  type RedeemedForkScope,
  RedeemedTokenAllowlist,
} from '../src/server/boundary/transport/broker-redeemed-tokens.ts'
import { authorizationCredentialOf } from '../src/server/boundary/transport/request-admission-headers.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'

const sha256 = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')

/** A local-lab target (the recorded transport answers; nothing is dialed). */
const ORIGIN = 'http://127.0.0.1:41001'
const RUN = 'run-custody'
const ROUND = 'round-a'
const TOKEN = 'pat_live_9f8e7d6c5b4a39281706'
const PASSWORD = 'owner-password-7731'
const EMAIL = 'owner@app-a.example'
const CLIENT_KEY = 'public-client-key-000111'
const CANONICAL: RedeemedForkScope = { kind: 'canonical' }

const OWNER = {
  id: 'persona-owner',
  handle: 'owner',
  roleLabel: 'member',
  originAllowlist: [ORIGIN],
  authKind: 'login',
  secret: PASSWORD,
  loginConfig: { email: EMAIL, headers: { 'x-client-key': CLIENT_KEY } },
  canaryMarkers: [],
} as unknown as ResolvedPersona

function harness(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const events: string[] = []
  const wire: Array<Record<string, string>> = []
  const storage: NonNullable<Grant['storage']> = {
    insertSecondOrderCanary: () => {
      throw new Error('unused')
    },
    event: (_run: string | null, kind: string) => void events.push(kind),
  }
  const broker = new SealedRunBroker({
    storage,
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    transport: async (_url, _addr, _signal, req) => {
      const sent = Object.entries(req?.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v])
      wire.push(Object.fromEntries(sent) as Record<string, string>)
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
    },
  })
  t.after(() => broker.closeTransport())
  broker.bindRunEgressSeal(RUN, {
    authority: 'run_session',
    approvedOrigins: [ORIGIN],
    sharedPersonas: new Set(),
    forkability: forkableAtS0,
  })
  const grant: Grant = {
    origin: ORIGIN,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 100,
    canRead: o => o === ORIGIN,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map([[OWNER.handle, OWNER]]),
    storage,
  }
  const send = (over: Partial<BrokerHttpRequest>) =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: ROUND },
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/me',
        runId: RUN,
        ...over,
      },
      grant,
      AbortSignal.timeout(5_000),
    )
  const scope = { runId: RUN, round: ROUND, forkScope: CANONICAL, origin: ORIGIN }
  const register = (token = TOKEN) => broker.registerRedeemedTokenDigests(scope, [sha256(token)])
  const count = (kind: string) => events.filter(e => e === kind).length
  return { broker, send, register, scope, wire, count }
}

const dialOf = (forkId: string): NonNullable<BrokerHttpRequest['forkDial']> => ({
  ...{ forkId, loopbackOrigin: 'http://127.0.0.1:41002', canonicalOrigin: ORIGIN },
  ...{ s0Epoch: null, templateId: null },
})

const forbidden = (err: unknown): boolean =>
  err instanceof BrokerDenied && err.reasonCode === 'forbidden_header'

describe('allowlist scope', () => {
  test('a token redeems only on the copy of the target that minted it', () => {
    const allowlist = new RedeemedTokenAllowlist()
    const fork = (forkId: string): RedeemedForkScope => ({ kind: 'fork', forkId })
    const at = (forkScope: RedeemedForkScope) => ({ round: ROUND, origin: ORIGIN, forkScope })
    const digest = sha256(TOKEN)
    allowlist.register(RUN, at(fork('f1')), [digest], new Set(), undefined)
    assert.equal(allowlist.has(RUN, at(fork('f1')), digest), true)
    for (const other of [fork('f2'), CANONICAL])
      assert.equal(allowlist.has(RUN, at(other), digest), false)
    assert.equal(allowlist.has(RUN, { ...at(fork('f1')), round: null }, digest), false)
    allowlist.releaseRound(RUN, ROUND)
    assert.equal(allowlist.has(RUN, at(fork('f1')), digest), false)
  })

  test('every jar of the round redeems it; a fork hop and another round do not', async t => {
    const { send, register } = harness(t)
    register()
    const headers = { Authorization: `Bearer ${TOKEN}` }
    for (const session of [undefined, 'round-a-jar-1', 'round-a-jar-2'])
      assert.equal((await send({ headers, session })).status, 200)
    await assert.rejects(send({ headers, forkDial: dialOf('f1') }), forbidden)
    await assert.rejects(
      send({ headers, session: ROUND, egress: { plane: 'script_http', roundId: 'round-b' } }),
      forbidden,
    )
  })
})

test('a token minted on a fork redeems on that fork alone', async t => {
  const { broker, send, scope } = harness(t)
  broker.registerRedeemedTokenDigests({ ...scope, forkScope: { kind: 'fork', forkId: 'f1' } }, [
    sha256(TOKEN),
  ])
  const headers = { Authorization: `Bearer ${TOKEN}` }
  assert.equal((await send({ headers, forkDial: dialOf('f1') })).status, 200)
  await assert.rejects(send({ headers, forkDial: dialOf('f2') }), forbidden)
  await assert.rejects(send({ headers }), forbidden)
})

describe('credentials under any scheme or header name', () => {
  test('authorizationCredentialOf reads the one secret of an RFC 9110 value', () => {
    for (const value of [`Bearer ${TOKEN}`, `ApiKey ${TOKEN}`, `Token token="${TOKEN}"`])
      assert.equal(authorizationCredentialOf(value)?.sha256, sha256(TOKEN), value)
    for (const value of [TOKEN, 'Negotiate', 'Digest a=b, c=d', 'Bearer a b'])
      assert.equal(authorizationCredentialOf(value), null, value)
  })

  test('a registered token is admitted under each scheme, an unregistered one under none', async t => {
    const { send, register, wire, count } = harness(t)
    register()
    for (const value of [`ApiKey ${TOKEN}`, `Token token="${TOKEN}"`]) {
      const res = await send({ headers: { Authorization: value } })
      assert.equal(wire.at(-1)?.authorization, value)
      assert.equal(res.wireCredentialProvenance?.source, 'ephemeral_observed')
      assert.equal(res.wireAuth?.vaultSecretAbsent, true)
    }
    assert.equal(count(REDEEMED_TOKEN_ADMITTED_EVENT) >= 2, true)
    await assert.rejects(
      send({ headers: { Authorization: 'ApiKey never-minted-0123456789' } }),
      forbidden,
    )
  })

  test('a custom header carrying a registered token is a named credential atom', async t => {
    const { send, register } = harness(t)
    const headers = { 'Private-Token': TOKEN }
    const before = await send({ headers })
    assert.deepEqual(before.wireAuth?.wireCredentialAtoms, [])
    register()
    const res = await send({ headers })
    assert.equal(res.wireCredentialProvenance?.source, 'ephemeral_observed')
    assert.deepEqual(res.wireCredentialProvenance?.callerAuthHeaderNames, ['private-token'])
    assert.deepEqual(
      res.wireAuth?.wireCredentialAtoms.map(a => a.name),
      ['private-token'],
    )
  })
})

describe('persona vault secrets on an anonymous request', () => {
  const basicToken = Buffer.from(`owner:${PASSWORD}`).toString('base64')
  const basicHeader = `Basic ${basicToken}`

  test('a header value is refused before the wire whatever its name or scheme', async t => {
    const { send, wire } = harness(t)
    const smuggled: ReadonlyArray<Record<string, string>> = [
      { 'Private-Token': PASSWORD },
      { 'X-API-Key': PASSWORD },
      { 'X-Anything': `ApiKey ${PASSWORD}` },
      { 'X-Anything': basicHeader },
    ]
    for (const headers of smuggled) await assert.rejects(send({ headers }), forbidden)
    assert.equal(wire.length, 0)
  })

  test('vault exclusion takes precedence over authorization admission', async t => {
    const { send, register, wire, count } = harness(t)
    register(basicToken)
    await assert.rejects(send({ headers: { Authorization: basicHeader } }), {
      name: 'BrokerDenied',
      reasonCode: 'forbidden_header',
      message: /carries a persona's vault credential/,
    })
    assert.equal(wire.length, 0)
    assert.equal(count(REDEEMED_TOKEN_ADMITTED_EVENT), 0)
  })

  test('a custom header with an unrelated Basic credential still reaches the wire', async t => {
    const { send, wire } = harness(t)
    const header = `Basic ${Buffer.from('visitor:fixture-password').toString('base64')}`
    const res = await send({ headers: { 'X-Anything': header } })
    assert.equal(wire.at(-1)?.['x-anything'], header)
    assert.equal(res.wireAuth?.vaultSecretAbsent, true)
  })

  test('host substitution permits the exact Basic value without permitting its decoded password', async t => {
    const { send, wire } = harness(t)
    const res = await send({
      headers: { 'X-Anything': basicHeader },
      hostVaultSecrets: [basicHeader],
    })
    assert.equal(res.wireAuth?.vaultSecretAbsent, false)
    await assert.rejects(
      send({ headers: { 'X-Anything': PASSWORD }, hostVaultSecrets: [basicHeader] }),
      forbidden,
    )
    assert.equal(wire.length, 1)
  })

  test('a value the host substituted itself is sent and sealed as carried', async t => {
    const { send, count } = harness(t)
    const res = await send({
      headers: { 'X-Vault-Session': PASSWORD },
      hostVaultSecrets: [PASSWORD],
    })
    assert.equal(res.wireAuth?.vaultSecretAbsent, false)
    assert.equal(count(VAULT_SECRET_CARRIED_EVENT), 1)
    await assert.rejects(
      send({ headers: { 'X-Vault-Session': PASSWORD }, hostVaultSecrets: ['another-value-1'] }),
      forbidden,
    )
  })

  const FORM = { 'Content-Type': 'application/x-www-form-urlencoded' }
  const JSON_TYPE = { 'Content-Type': 'application/json' }
  const escaped = [...PASSWORD].map(c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)
  const post = (headers: Record<string, string>, body: string) =>
    ({ method: 'POST', headers, body }) as const

  for (const [label, req] of [
    ['query', { pathAndQuery: `/api/me?k=${PASSWORD}` }],
    [
      'Basic credential in query',
      { pathAndQuery: `/api/me?${new URLSearchParams({ k: basicHeader })}` },
    ],
    ['path segment', { pathAndQuery: `/reset/${PASSWORD}` }],
    ['JSON body', post(JSON_TYPE, JSON.stringify({ a: [{ b: PASSWORD }] }))],
    ['Basic credential in JSON', post(JSON_TYPE, JSON.stringify({ encoded: basicHeader }))],
    ['escaped JSON body', post(JSON_TYPE, `{"a":"${escaped.join('')}"}`)],
    ['GraphQL literal', post(JSON_TYPE, JSON.stringify({ query: `{ a(p:"${PASSWORD}") }` }))],
    ['form body', post(FORM, `p=${PASSWORD.replaceAll('-', '%2D')}`)],
    ['ambiguous JSON body', post(JSON_TYPE, '{"a":"1","a":"2"}')],
  ] as const)
    test(`${label}: sent, and vaultSecretAbsent is false`, async t => {
      const { send } = harness(t)
      assert.equal((await send(req)).wireAuth?.vaultSecretAbsent, false)
    })

  test("TP twin: the same sign-in with the owner's own password is sealed as carried", async t => {
    const { send } = harness(t)
    const res = await send(post(JSON_TYPE, JSON.stringify({ email: EMAIL, password: PASSWORD })))
    assert.equal(res.wireAuth?.vaultSecretAbsent, false)
  })

  test("clean twin: the owner's email, a public client key and fresh values are no vault secret", async t => {
    const { send } = harness(t)
    const res = await send(
      post(
        { ...JSON_TYPE, 'X-Client-Key': CLIENT_KEY },
        JSON.stringify({ email: EMAIL, password: 'freshly-minted-password-42' }),
      ),
    )
    assert.equal(res.wireAuth?.vaultSecretAbsent, true)
  })
})

describe('same-format decoys', () => {
  test('a decoy keeps the format, differs, and is admitted as a caller-minted credential', async t => {
    const { broker, send, register, scope } = harness(t)
    assert.equal(broker.deriveRedeemedTokenDecoy(scope, TOKEN), null, 'unregistered source')
    register()
    const decoy = broker.deriveRedeemedTokenDecoy(scope, TOKEN)
    assert.ok(decoy)
    assert.notEqual(decoy, TOKEN)
    assert.match(decoy, /^pat_live_[0-9a-f]{20}$/)
    const res = await send({ headers: { Authorization: `ApiKey ${decoy}` } })
    assert.equal(res.wireCredentialProvenance?.source, 'caller_self_minted')
    await assert.rejects(
      send({ headers: { Authorization: `ApiKey ${decoy}` }, runId: 'run-other' }),
      forbidden,
    )
  })

  test('a JWS decoy keeps header and claims under a wrong signature of the same length', t => {
    const { broker, register, scope } = harness(t)
    const part = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
    const jws = `${part({ alg: 'HS256' })}.${part({ sub: 'u1' })}.${Buffer.alloc(32, 7).toString('base64url')}`
    register(jws)
    const decoy = broker.deriveRedeemedTokenDecoy(scope, jws)
    assert.ok(decoy)
    assert.equal(decoy.length, jws.length)
    assert.deepEqual(decoy.split('.').slice(0, 2), jws.split('.').slice(0, 2))
    assert.notEqual(decoy, jws)
  })
})
