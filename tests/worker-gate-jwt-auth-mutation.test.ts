/**
 * `user.fetch(url, { authMutation })` end to end (Rung-1 loopback, <5s, $0, zero internal mocks): the real
 * `createSeamScanRuntime` -> `CodingProveHost` -> broker -> loopback wire -> kernel. The broker forges the user's JWT, the
 * script never holds it, and a round confirms only on the app that accepts the forgery.
 */
import assert from 'node:assert/strict'
import { createHmac, generateKeyPairSync, sign, verify } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { gate6ProveRetestDeps } from '../src/server/remediation/patch-workflow-gate6-prove.ts'
import { buildPersistedProveArtifact } from '../src/server/verify/coding-prove/prove-artifact.ts'
import { retestProveScript } from '../src/server/verify/coding-prove/retest-prove-script.ts'
import { provePersonasOfGrant } from '../src/server/verify/replay/replay-prove-retest.ts'
import { spec } from '../src/server/verify/coding-prove/oracles/jwt_oauth_bypass.route.ts'
import { checkProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-check.ts'
import { proveTypeSurface } from '../src/server/verify/coding-prove/prove-type-surface.ts'
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
const PEM = publicKey.export({ type: 'spki', format: 'pem' }).toString()
const JWKS = { keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256' }] }
const SID = 'member-session-2c7e9a4d1b6f8035'
const seg = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
const signed = (claims: object): string => {
  const head = `${seg({ alg: 'RS256', typ: 'JWT', kid: 'k1' })}.${seg(claims)}`
  return `${head}.${sign('sha256', Buffer.from(head), privateKey).toString('base64url')}`
}
const TOKEN = signed({ sub: 'user-7', iss: 'loopback-issuer', iat: 1 })
const COOKIE_TOKEN = signed({ sub: 'user-8', iss: 'loopback-issuer', iat: 2 })

/**
 * `confused` picks the algorithm off the token and hands its public key to either one; `unchecked` never verifies;
 * `clean` verifies RS256 alone; `session` verifies nothing but its `sid` cookie.
 */
type Twin = 'confused' | 'unchecked' | 'clean' | 'session'

function admits(twin: string, token: string, cookie: string): boolean {
  if (twin === 'session') return cookie.includes(`sid=${SID}`)
  const [head = '', claims = '', signature = ''] = token.split('.')
  if (!head || !claims) return false
  const signedText = `${head}.${claims}`
  const isHmac = Buffer.from(head, 'base64url').toString().includes('"HS256"')
  if (twin === 'unchecked') return true
  if (twin === 'confused' && isHmac)
    return signature === createHmac('sha256', PEM).update(signedText).digest('base64url')
  return verify('sha256', Buffer.from(signedText), publicKey, Buffer.from(signature, 'base64url'))
}

/** Every token the app was sent at `/<twin>/me` or `/<twin>/echo`, in order. */
const received: string[] = []
function handle(req: IncomingMessage, res: ServerResponse): void {
  const send = (status: number, v: unknown, headers = {}) => {
    res.writeHead(status, { 'content-type': 'application/json', ...headers })
    res.end(JSON.stringify(v))
  }
  const [, twin = '', route] = (req.url ?? '/').split('?')[0]!.split('/')
  if (twin === '.well-known') return send(200, JWKS)
  const cookie = req.headers.cookie ?? ''
  const token =
    req.headers.authorization?.replace('Bearer ', '') ?? /(?:^|; )jwt=([^;]+)/.exec(cookie)?.[1]
  if (token !== undefined) received.push(token)
  if (route === 'echo') {
    const [, payload = '', signature = ''] = (token ?? '').split('.')
    return send(200, { token, payload, signature }, { 'x-echo': token ?? '' })
  }
  if (!admits(twin, token ?? '', cookie))
    return send(401, { error: 'denied' }, { 'set-cookie': 'jwt=; Max-Age=0; Path=/' })
  send(200, { user: { id: 'user-7', plan: 'team-private-plan' } })
}

const server = createServer(handle)
let session: Awaited<ReturnType<typeof createSeamScanRuntime>> | null = null

before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const member = { tenant: 't1', role: 'member' }
  session = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas: {
      bearer: { ...member, headers: { authorization: `Bearer ${TOKEN}` } },
      cookie: { ...member, cookies: { jwt: COOKIE_TOKEN } },
      both: { ...member, headers: { authorization: `Bearer ${TOKEN}` }, cookies: { sid: SID } },
      opaque: { ...member, headers: { authorization: 'Bearer opaque-member-key-5521' } },
    },
  })
})
after(async () => {
  await session?.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

type Who = 'bearer' | 'cookie' | 'both' | 'opaque'
const run = (script: string, args: Record<string, unknown>): Promise<ProofScriptOutcome> =>
  session!.kernel.runProofScript({ oracle: 'jwt_oauth_bypass', script, args })

const ROUND = `
const { base, who, authMutation } = kovo.args
const user = kovo.user(who), { anon } = kovo.users
const before = await kovo.control('baseline', () => user.fetch(base + '/me'))
await kovo.control(() => anon.fetch(base + '/me', { headers: { authorization: 'Bearer kovo-invalid-probe' } }))
await kovo.control('unauthControl', () => anon.fetch(base + '/me'))
const { probe } = await kovo.probe(() => user.fetch(base + '/me', { authMutation }), {
  params: { tamperKind: authMutation.kind },
})
console.log('probe ' + probe.status)
console.log(JSON.stringify(probe), await probe.text())`
const prove = (twin: Twin, who: Who, authMutation: { kind: string }): Promise<ProofScriptOutcome> =>
  run(ROUND, { base: `/${twin}`, who, authMutation })

/** No part of a vault token, or of a token made from it, in anything the run hands back. */
function assertNoTokenBytes(out: unknown, tokens: readonly string[] = [TOKEN, COOKIE_TOKEN]): void {
  const text = JSON.stringify(out)
  for (const token of [...tokens, ...received.filter(t => t.startsWith('eyJ'))]) {
    const [, payload = '', signature = ''] = token.split('.')
    for (const part of [payload, signature])
      assert.ok(part === '' || !text.includes(part), 'token bytes reached the script')
  }
}
const confirms = async (...args: Parameters<typeof prove>): Promise<void> => {
  const out = await prove(...args)
  assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
  assert.ok(out.receiptId)
  assertNoTokenBytes(out)
}
const refuses = async (why: RegExp, ...args: Parameters<typeof prove>): Promise<void> => {
  const out = await prove(...args)
  assert.equal(out.confirmed, false)
  assert.equal(out.receiptId, undefined)
  assert.match(`${out.reasonCode}: ${out.hint}`, why)
  assertNoTokenBytes(out)
}

describe('authMutation proves a forged JWT through the real host', () => {
  it('TP twin (rs256_to_hs256_jwks): confirms on the algorithm-confused app, refused on its clean twin', async () => {
    await confirms('confused', 'bearer', { kind: 'rs256_to_hs256_jwks' })
    await refuses(/probe_not_served/, 'clean', 'bearer', { kind: 'rs256_to_hs256_jwks' })
  })

  it('bad_sig: confirms where nothing is verified; refused by every app that verifies', async () => {
    await confirms('unchecked', 'bearer', { kind: 'bad_sig' })
    await refuses(/probe_not_served/, 'clean', 'bearer', { kind: 'bad_sig' })
    await refuses(/probe_not_served/, 'confused', 'bearer', { kind: 'bad_sig' })
  })

  it('bad_sig: the signature differs in decoded bytes, and the rest of the token does not', async () => {
    received.length = 0
    const out = await prove('clean', 'bearer', { kind: 'bad_sig' })
    assert.match(JSON.stringify(out), /probe 401/)
    const sent = received.find(t => t.startsWith('eyJ') && t !== TOKEN)
    const [head, claims, signature] = TOKEN.split('.')
    const [sentHead, sentClaims, sentSignature] = sent!.split('.')
    assert.deepEqual([sentHead, sentClaims], [head, claims])
    const was = Buffer.from(signature ?? '', 'base64url')
    const is = Buffer.from(sentSignature ?? '', 'base64url')
    assert.equal(is.length, was.length)
    assert.notDeepEqual(is, was)
  })

  it('0 FP (a second credential): an app that signed the user in by the cookie beside the forged bearer', async () => {
    const out = await prove('session', 'both', { kind: 'bad_sig' })
    assert.equal(out.confirmed, false)
    assert.match(JSON.stringify(out), /probe 200/)
    assert.equal(out.reasonCode, 'missing_protocol_state_custody', String(out.hint))
  })

  it('a forged answer never ends the session of the user it was forged from', async () => {
    const out = await run(
      `const u = kovo.user('cookie')
const forged = await u.fetch('/clean/me', { authMutation: { kind: 'bad_sig' } })
const real = await u.fetch('/clean/me')
console.log('statuses ' + forged.status + ' ' + real.status)`,
      {},
    )
    assert.match(JSON.stringify(out), /statuses 401 200/)
  })
})

describe('a retest of the proof', () => {
  it('forges the token again: reproduced while the bug is open, refused once the app verifies', async () => {
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const persona: ResolvedPersona = {
      ...{ id: 'persona-bearer', handle: 'bearer', roleLabel: 'member', tenantRef: 't1' },
      ...{ originAllowlist: [origin], canaryMarkers: [] },
      ...{ authKind: 'bearer', headerName: 'Authorization', secret: TOKEN },
    }
    const grant: Grant = {
      ...{ origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1000 },
      canRead: o => o === origin,
      isStateChangeApproved: () => ({ kind: 'approved' }),
      audit: () => undefined,
      personas: new Map([['bearer', persona]]),
    }
    const broker = new SealedRunBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    })
    const retest = (twin: Twin) => {
      const args = { base: `/${twin}`, who: 'bearer', authMutation: { kind: 'bad_sig' } }
      const artifact = buildPersistedProveArtifact({
        proof: { oracle: 'jwt_oauth_bypass', script: ROUND, args },
        ...{ targetOrigin: origin, createdAt: 0, personas: provePersonasOfGrant(grant) },
      })
      const deps = gate6ProveRetestDeps({
        ...{ runId: 'g6-auth-mutation', assignmentId: 'a1', sanitizedRepoDir: SOURCE_REPO_DIR },
        ...{ broker, grant, artifact },
      })
      return retestProveScript(artifact, deps)
    }
    try {
      const open = await retest('unchecked')
      assert.equal(open.verdict, 'reproduced', JSON.stringify(open))
      const closed = await retest('clean')
      assert.equal(closed.settled?.confirmed, false, JSON.stringify(closed))
      assert.match(closed.settled?.hint ?? '', /probe_not_served/)
    } finally {
      await broker.closeTransport()
    }
  })
})

describe('the script never holds the token', () => {
  it('a raw signed JWS a script writes is still refused, and never sent', async () => {
    received.length = 0
    const own = `${seg({ alg: 'RS256' })}.${seg({ sub: 'user-7' })}.${'c2ln'.repeat(12)}`
    const out = await run(
      `await kovo.probe(() => kovo.users.anon.fetch('/clean/me', { headers: { authorization: 'Bearer ' + kovo.args.own } }))`,
      { own },
    )
    assert.equal(out.confirmed, false)
    assert.match(JSON.stringify(out), /forbidden_header/)
    assert.deepEqual(received, [])
  })

  it('an app that echoes the forged token hands the script no vault bytes', async () => {
    received.length = 0
    const out = await run(
      `const res = await kovo.user('bearer').fetch('/clean/echo', { authMutation: { kind: 'bad_sig' } })
console.log('echoed', await res.text(), res.headers.get('x-echo'), JSON.stringify(res))`,
      {},
    )
    assert.ok(received.length > 0 && !received.includes(TOKEN))
    assert.match(JSON.stringify(out), /redacted:jwt/)
    assertNoTokenBytes(out)
  })

  it('refuses a change that is none, one for nobody, and an unknown one', async () => {
    const attempt = async (who: string, authMutation: unknown) => {
      const out = await run(
        `await kovo.probe(() => kovo.user(kovo.args.who).fetch('/unchecked/me', { authMutation: kovo.args.authMutation }))`,
        { who, authMutation },
      )
      assert.equal(out.confirmed, false)
      assertNoTokenBytes(out)
      return JSON.stringify(out)
    }
    received.length = 0
    assert.match(await attempt('opaque', { kind: 'bad_sig' }), /3-segment JWT/)
    assert.match(
      await attempt('bearer', { kind: 'claim_swap', claims: { sub: 'user-7' } }),
      /JWT unchanged/,
    )
    assert.match(await attempt('anonymous', { kind: 'bad_sig' }), /signed in/)
    assert.match(await attempt('bearer', { kind: 'flip' }), /authMutation\.kind/)
    assert.deepEqual(received, [])
  })
})

describe('the jwt_oauth_bypass example', () => {
  it('type-checks as written, and a misspelled change does not', () => {
    const check = (script: string) =>
      checkProofTypeScript(script, 'body', UNBOUND_PERSONAS, proveTypeSurface())
    const example = `const a = kovo.users.owner!\n${spec.modes[0]!.ex}`
    assert.deepEqual(check(example), { ok: true, hardErrors: [], warnings: [] })
    const misspelled = check(example.replace("{ kind: 'bad_sig' }", "{ kind: 'bad_sgi' }"))
    assert.match(misspelled.warnings[0]?.message ?? '', /Did you mean '"bad_sig"'/)
  })
})
