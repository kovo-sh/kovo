/**
 * Broker wire custody (council c55 M2, Seam Edge E1): RFC 7515 compact JWS attestation of the request credential
 * (`alg: none` / HS256 / RS256; malformed fails closed), the non-credential header digest (credential-only deltas keep
 * it, an omitted CSRF header changes it), and pre-redaction digests of every JWS the server served in its body,
 * `Set-Cookie` or `Authorization` response headers — never the plaintext token. Pure projection plus one real
 * 127.0.0.1 HTTP/1.1 exchange through `projectExchangeResult`. < 5s, $0.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import test, { after, before, describe } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { attestWireCustody } from '../src/server/boundary/transport/broker-wire-custody.ts'
import { withEnv } from './helpers/with-env.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import type { Store } from '../src/server/store.ts'

const sha256 = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')
const b64u = (v: unknown): string => Buffer.from(JSON.stringify(v), 'utf8').toString('base64url')

function jws(header: Record<string, unknown>, claims: Record<string, unknown>, sigBytes: number) {
  const sig = Buffer.alloc(sigBytes, 7).toString('base64url')
  return `${b64u(header)}.${b64u(claims)}.${sig}`
}

const NONE = jws({ alg: 'none' }, { sub: 'u1' }, 0)
const HS256 = jws({ alg: 'HS256', typ: 'JWT', kid: 'k-1' }, { sub: 'u1', exp: 9, role: 'r' }, 32)
const RS256 = jws({ alg: 'RS256', kid: 'rsa-a' }, { sub: 'u2', iat: 1 }, 256)
const SERVED_BODY_JWS = jws({ alg: 'HS256' }, { sub: 'guest-7' }, 32)
const SERVED_COOKIE_JWS = jws({ alg: 'HS256' }, { sub: 'signup-3' }, 32)
const SERVED_AUTHZ_JWS = jws({ alg: 'RS256' }, { sub: 'minted-9' }, 256)

function project(
  outboundHeaders: Record<string, string>,
  opts: {
    rawBody?: string
    rawResponseHeaders?: Record<string, string | string[]>
    attested?: string[]
    store?: Store
  } = {},
) {
  return attestWireCustody(opts.store, 'run-wc', {
    outboundHeaders,
    attestedHeaderNames: opts.attested ?? [],
    rawResponseHeaders: opts.rawResponseHeaders ?? {},
    rawBody: opts.rawBody ?? '',
  })
}

describe('RFC 7515 compact JWS wire attestation', () => {
  test('alg none / HS256 / RS256 bearer credentials attest structure without values', () => {
    const none = project({ authorization: `Bearer ${NONE}` }).wireJwt
    assert.deepEqual(none, {
      headerName: 'authorization',
      alg: 'none',
      kid: null,
      headerKeys: ['alg'],
      claimKeys: ['sub'],
      signatureBytes: 0,
      jwsSha256: sha256(NONE),
    })
    const hs = project({ authorization: `Bearer ${HS256}` }).wireJwt
    assert.equal(hs?.alg, 'HS256')
    assert.equal(hs?.kid, 'k-1')
    assert.deepEqual(hs?.headerKeys, ['alg', 'kid', 'typ'])
    assert.deepEqual(hs?.claimKeys, ['exp', 'role', 'sub'])
    assert.equal(hs?.signatureBytes, 32)
    const rs = project({ cookie: `theme=dark; sid=${RS256}` }).wireJwt
    assert.equal(rs?.headerName, 'cookie')
    assert.equal(rs?.alg, 'RS256')
    assert.equal(rs?.signatureBytes, 256)
    assert.equal(JSON.stringify(rs).includes(RS256.split('.')[1]!), false, 'no claim bytes leak')
  })

  test('S3-D: a whole-value JWS attests under any non-shaping header name; request-shaping headers never do', () => {
    for (const name of ['private-token', 'X-App-Token'])
      assert.equal(project({ [name]: ` ${HS256} ` }).wireJwt?.headerName, name.toLowerCase())
    // Outside a credential header only the whole value counts, never a JWS somewhere inside it.
    assert.equal(project({ 'x-app-token': `v1 ${HS256}` }).wireJwt, undefined)
    for (const name of ['x-csrf-token', 'x-forwarded-user', 'traceparent'])
      assert.equal(project({ [name]: HS256 }).wireJwt, undefined, name)
    assert.equal(
      project({ 'x-app-token': HS256, 'x-other-token': RS256 }).wireJwt,
      undefined,
      'two distinct JWS headers are ambiguous custody',
    )
    assert.equal(
      project({ 'private-token': HS256 }, { attested: ['Private-Token'] }).wireJwt?.alg,
      'HS256',
    )
    // H-P0-2: an attestation never promotes a request-shaping header (tenant selector) to a credential carrier.
    assert.equal(project({ 'x-tenant': HS256 }, { attested: ['X-Tenant'] }).wireJwt, undefined)
  })

  test('malformed or ambiguous JWS credentials fail closed (no attestation)', () => {
    const [h, p, s] = HS256.split('.') as [string, string, string]
    const malformed = [
      `${h}.${p}`,
      `${h}.${p}.${s}.${s}`,
      `${b64u({ typ: 'JWT' })}.${p}.${s}`,
      `${b64u({ alg: 'HS256', kid: 4 })}.${p}.${s}`,
      `${Buffer.from('{"alg":"HS256","alg":"none"}').toString('base64url')}.${p}.${s}`,
      `${b64u(['alg'])}.${p}.${s}`,
      `${h}=.${p}.${s}`,
      `${h}..${s}`,
      `eyJub3QganNvbg.${p}.${s}`,
    ]
    for (const tok of malformed) {
      assert.equal(project({ authorization: `Bearer ${tok}` }).wireJwt, undefined, tok)
    }
    assert.equal(
      project({ authorization: `Bearer ${HS256}`, cookie: `sid=${RS256}` }).wireJwt,
      undefined,
      'two distinct credential JWS values are ambiguous custody',
    )
    assert.equal(
      project({ authorization: `Bearer ${HS256}`, cookie: `sid=${HS256}` }).wireJwt?.alg,
      'HS256',
    )
  })
})

describe('non-credential header digest', () => {
  const base = { accept: 'application/json', 'x-csrf-token': 'c-123', 'content-type': 'text/plain' }

  test('matches when only Authorization / Cookie / attested credentials differ', () => {
    const a = project({ ...base, authorization: `Bearer ${HS256}`, cookie: 'sid=a' })
    const b = project({ ...base, Cookie: 'sid=b', 'X-Api-Key': 'zzz' })
    const c = project({ ...base, 'x-tenant-key': 'q' }, { attested: ['x-tenant-key'] })
    const d = project({
      'Content-Type': 'text/plain',
      ACCEPT: 'application/json',
      'X-CSRF-Token': 'c-123',
    })
    assert.equal(a.nonCredHeaderDigest, b.nonCredHeaderDigest)
    assert.equal(a.nonCredHeaderDigest, c.nonCredHeaderDigest)
    assert.equal(a.nonCredHeaderDigest, d.nonCredHeaderDigest, 'name case and order are canonical')
  })

  test('differs when the CSRF header is omitted or changed', () => {
    const { 'x-csrf-token': _omit, ...noCsrf } = base
    const full = project({ ...base, authorization: 'Bearer a' }).nonCredHeaderDigest
    assert.notEqual(project({ ...noCsrf, authorization: 'Bearer a' }).nonCredHeaderDigest, full)
    assert.notEqual(project({ ...base, 'x-csrf-token': 'c-124' }).nonCredHeaderDigest, full)
  })
})

describe('served JWS response digests', () => {
  test('digests body, Set-Cookie and Authorization response JWS values pre-redaction, no plaintext', () => {
    const { store, events } = realRunStore(after, { runs: ['run-wc'], expectNoCanary: true })
    const custody = project(
      { accept: '*/*' },
      {
        rawBody: JSON.stringify({ token: SERVED_BODY_JWS, note: `issued ${SERVED_BODY_JWS}.` }),
        rawResponseHeaders: {
          'set-cookie': [`sess=${SERVED_COOKIE_JWS}; HttpOnly`, 'theme=dark'],
          authorization: `Bearer ${SERVED_AUTHZ_JWS}`,
        },
        store,
      },
    )
    assert.deepEqual(
      custody.servedJwsDigests,
      [SERVED_BODY_JWS, SERVED_COOKIE_JWS, SERVED_AUTHZ_JWS].map(sha256).sort(),
    )
    const wire = JSON.stringify(custody)
    for (const tok of [SERVED_BODY_JWS, SERVED_COOKIE_JWS, SERVED_AUTHZ_JWS])
      assert.equal(wire.includes(tok.split('.')[1]!), false)
    assert.deepEqual(
      events().map(({ kind, detail }) => ({ kind, detail })),
      [{ kind: 'broker.jws_response_digested', detail: { runId: 'run-wc', count: 3 } }],
    )
  })

  test('non-JWS dotted runs are ignored and emit no telemetry', () => {
    const { store, events } = realRunStore(after, { runs: ['run-wc'], expectNoCanary: true })
    const custody = project({}, { rawBody: 'eyJhbGciOi.x.y a.b.c 1.2.3 eyJ.eyJ.eyJ', store })
    assert.deepEqual(custody.servedJwsDigests, [])
    assert.deepEqual(events(), [])
  })
})

let origin = ''
let seenAuthz: string | undefined
const server = createServer((req: IncomingMessage, res: ServerResponse) => {
  seenAuthz = req.headers.authorization
  req.resume()
  req.on('end', () => {
    res
      .writeHead(200, {
        'content-type': 'application/json',
        'set-cookie': `sess=${SERVED_COOKIE_JWS}; Path=/`,
      })
      .end(JSON.stringify({ access_token: SERVED_BODY_JWS }))
  })
})
before(() => new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve)))
after(async () => {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
})

test('projectExchangeResult threads wire custody onto BrokerExchangeResult (real loopback)', async () => {
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const { store, events } = realRunStore(after, { expectNoCanary: true })
  const persona = {
    id: 'p_jwt_user',
    handle: 'jwt_user',
    roleLabel: 'jwt_user',
    tenantRef: 'org-a',
    privilege: 'owner',
    originAllowlist: [origin],
    canaryMarkers: [],
    authKind: 'header',
    headerName: 'Authorization',
    secret: `Bearer ${HS256}`,
  } as unknown as ResolvedPersona
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 100,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    canRead: o => o === origin,
    audit: () => {},
    personas: new Map([['jwt_user', persona]]),
    storage: store,
  }
  const res = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const broker = new RequestBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      transportConfig: { http2: false },
    })
    try {
      return await broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin,
          method: 'GET',
          pathAndQuery: '/session',
          headers: { 'x-csrf-token': 'c-1' },
          persona: 'jwt_user',
        },
        grant,
        AbortSignal.timeout(4_000),
      )
    } finally {
      await broker.closeTransport()
    }
  })
  assert.equal(res.status, 200)
  assert.equal(seenAuthz, `Bearer ${HS256}`)
  assert.equal(res.wireJwt?.alg, 'HS256')
  assert.equal(res.wireJwt?.jwsSha256, sha256(HS256))
  assert.match(res.nonCredHeaderDigest ?? '', /^[0-9a-f]{64}$/)
  assert.deepEqual(res.servedJwsDigests, [SERVED_BODY_JWS, SERVED_COOKIE_JWS].map(sha256).sort())
  const custodyWire = JSON.stringify([res.wireJwt, res.servedJwsDigests, res.nonCredHeaderDigest])
  for (const tok of [HS256, SERVED_BODY_JWS, SERVED_COOKIE_JWS])
    assert.equal(custodyWire.includes(tok.split('.')[1]!), false)
  assert.deepEqual(
    events()
      .filter(e => e.kind.startsWith('broker.wire_custody') || e.kind.startsWith('broker.jws'))
      .map(e => e.kind),
    ['broker.wire_custody.projected', 'broker.jws_response_digested'],
  )
})
