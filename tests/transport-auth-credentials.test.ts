/**
 * C75-M6: the one RFC 9110 §11.4 credentials grammar (`parseAuthCredentials`) and the any-scheme H-8 vault-exclusion
 * digest. A vault credential carried under ANY scheme (`Token`, `Basic`, `ApiKey`, `Bearer`) and echoed bare by the
 * target is never admitted on the ephemeral-bearer channel; a clean-twin in-run minted Bearer JWT still is.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  bearerToken68,
  credentialBareForms,
  parseAuthCredentials,
} from '../src/server/core/http/auth-credentials.ts'
import {
  addVaultSecretDigests,
  extractCandidateEphemeralTokens,
  sha256Hex,
} from '../src/server/boundary/transport/broker-ephemeral-tokens.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  authorizationCredentialOf,
  isSyntheticInvalidBearerHeader,
  validateCallerHeaders,
} from '../src/server/boundary/transport/request-admission-headers.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const ORIGIN = 'https://app.authcred.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const GH_TOKEN = 'ghp_FAKEfixture0123456789abcdefABCDEF0123' // non-secret fixture

function signedJwt(sub: string): string {
  const enc = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url')
  return `${enc({ alg: 'HS256', typ: 'JWT' })}.${enc({ sub })}.fixture_sig_0123456789abcdef`
}

test('RFC 9110 §11.4: token68 vs #auth-param, case-insensitive scheme, 1*SP separator', () => {
  assert.deepEqual(parseAuthCredentials('Bearer abc.def-ghi_jkl~+/=='), {
    scheme: 'bearer',
    token68: 'abc.def-ghi_jkl~+/==',
  })
  assert.deepEqual(parseAuthCredentials('bAsIc   dXNlcjpwYXNz'), {
    scheme: 'basic',
    token68: 'dXNlcjpwYXNz',
  })
  assert.deepEqual(parseAuthCredentials('  Token ghp_abc  '), {
    scheme: 'token',
    token68: 'ghp_abc',
  })
  assert.deepEqual(parseAuthCredentials('Digest a=b, c=d'), {
    scheme: 'digest',
    params: [
      { name: 'a', value: 'b' },
      { name: 'c', value: 'd' },
    ],
  })
  assert.deepEqual(parseAuthCredentials('Token token="x\\"y", Realm = r'), {
    scheme: 'token',
    params: [
      { name: 'token', value: 'x"y' },
      { name: 'realm', value: 'r' },
    ],
  })
  assert.deepEqual(parseAuthCredentials('Negotiate'), { scheme: 'negotiate', params: [] })
  for (const off of [
    '',
    ' ',
    'Bearer\tabc',
    'Bearer a b',
    'Bearer a:b',
    'Digest a=, b=c',
    'Digest a="open',
    '=x',
    'B x=1 y=2',
  ])
    assert.equal(parseAuthCredentials(off), null, off)
  assert.equal(bearerToken68('BEARER tok'), 'tok')
  assert.equal(bearerToken68('Token tok'), null)
  assert.equal(bearerToken68('Bearer a=b, c=d'), null)
})

test('vault-exclusion digest covers the bare credential of ANY scheme (fail-closed over-approximation)', () => {
  const digestsOf = (raw: string) => {
    const d = new Set<string>()
    addVaultSecretDigests(d, raw)
    return d
  }
  for (const scheme of ['Token', 'Basic', 'Bearer', 'ApiKey']) {
    const d = digestsOf(`${scheme} ${GH_TOKEN}`)
    assert.ok(d.has(sha256Hex(`${scheme} ${GH_TOKEN}`)), `${scheme}: full value`)
    assert.ok(d.has(sha256Hex(GH_TOKEN)), `${scheme}: bare token68`)
  }
  assert.ok(digestsOf(`Token token="${GH_TOKEN}"`).has(sha256Hex(GH_TOKEN)), 'auth-param value')
  // Off-grammar vault values still exclude their post-scheme remainder (never narrower than the legacy Bearer strip).
  assert.ok(digestsOf('Bearer\tsecret:with-colon-123').has(sha256Hex('secret:with-colon-123')))
  assert.ok(digestsOf('  raw_api_key_0123456789  ').has(sha256Hex('raw_api_key_0123456789')))
  assert.deepEqual(credentialBareForms('raw_api_key_0123456789'), [])
})

test('Bearer-only admission primitives stay RFC 6750 Bearer-only', () => {
  const observed = (value: string) =>
    validateCallerHeaders(
      { Authorization: value },
      { isAuthorizedEphemeralBearer: digest => digest === sha256Hex(GH_TOKEN) },
    ).ok
  assert.equal(observed(`Token ${GH_TOKEN}`), false)
  assert.equal(observed(`Basic ${GH_TOKEN}`), false)
  assert.equal(observed(`Bearer ${GH_TOKEN}`), true)
  assert.equal(authorizationCredentialOf(`Bearer ${GH_TOKEN}`)?.sha256, sha256Hex(GH_TOKEN))
  const hdr = Buffer.from(JSON.stringify({ alg: 'none' })).toString('base64url')
  const body = Buffer.from(JSON.stringify({ sub: 'x' })).toString('base64url')
  const admits = (value: string) => validateCallerHeaders({ Authorization: value }).ok
  assert.equal(admits(`Bearer ${hdr}.${body}.`), true)
  assert.equal(admits(`Token ${hdr}.${body}.`), false)
  assert.equal(admits(`Bearer ${hdr}.${body}.c2lnbmF0dXJl`), false)
  // Structural unsecured JWS (empty signature), never a JOSE `alg` list: any registered alg name is admitted.
  const rs = Buffer.from(JSON.stringify({ alg: 'PS256' })).toString('base64url')
  assert.equal(admits(`Bearer ${rs}.${body}.`), true)
  assert.equal(isSyntheticInvalidBearerHeader('Authorization', 'Bearer kovo-invalid-probe'), true)
  assert.equal(
    isSyntheticInvalidBearerHeader('Authorization', 'Bearer kovo-invalid-probe', false),
    false,
  )
  assert.equal(
    isSyntheticInvalidBearerHeader('Authorization', 'Bearer kovo-invalid-auth-probe-0123456789ab'),
    true,
  )
  assert.equal(isSyntheticInvalidBearerHeader('Authorization', 'Token kovo-invalid-probe'), false)
  // Response-side candidate discovery unwraps only Bearer; another scheme's header value is never a candidate.
  assert.deepEqual(
    extractCandidateEphemeralTokens({ authorization: `Token ${GH_TOKEN}` }, '', '').tokens,
    [],
  )
  assert.deepEqual(
    extractCandidateEphemeralTokens({ authorization: `Bearer ${GH_TOKEN}` }, '', '').tokens,
    [GH_TOKEN],
  )
})

test('broker: a `Token ghp_...` vault credential echoed bare is refused; a clean-twin minted Bearer JWT is admitted', async t => {
  const minted = signedJwt('self_reg_user')
  const broker = new SealedRunBroker({
    resolve: async () => [PUBLIC_ADDR],
    transport: async url => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(
        url.pathname === '/echo'
          ? { token: GH_TOKEN }
          : url.pathname === '/register'
            ? { access_token: minted }
            : {},
      ),
    }),
  })
  t.after(() => broker.closeTransport())
  const persona: ResolvedPersona = {
    id: 'persona-gh',
    handle: 'gh',
    roleLabel: 'member',
    originAllowlist: [ORIGIN],
    authKind: 'header',
    headerName: 'Authorization',
    secret: `Token ${GH_TOKEN}`,
    canaryMarkers: [],
  }
  const grant: Grant = {
    origin: ORIGIN,
    tier: 2,
    allowLocalLab: false,
    maxRpsPerOrigin: 50,
    canRead: o => o === ORIGIN,
    audit: () => {},
    personas: new Map([[persona.handle, persona]]),
  }
  const sig = AbortSignal.timeout(5_000)
  const get = (pathAndQuery: string, headers?: Record<string, string>) =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery,
        runId: 'run-m6',
        headers,
      },
      grant,
      sig,
    )

  await get('/echo')
  await assert.rejects(
    get('/me', { Authorization: `Bearer ${GH_TOKEN}` }),
    err => err instanceof BrokerDenied && /cannot be set directly/i.test(err.message),
  )
  await get('/register')
  const ok = await get('/me', { Authorization: `Bearer ${minted}` })
  assert.equal(ok.status, 200)
  assert.equal(ok.wireCredentialProvenance?.source, 'ephemeral_observed')
})
