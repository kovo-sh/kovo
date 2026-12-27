/**
 * `jwt_oauth_bypass` forged-probe provenance for non-`Authorization` credential headers (Rung-1 loopback, <5s, $0).
 *
 * An app that issues per-user API keys as a feature accepts a GENUINE issued key on an anonymous request; replaying
 * that key is legitimate authentication, not a forged credential. The host's credential-free check
 * (`isCredentialFreeForgedArm`) only vouches for real in-run tokens on `authorization` (`ephemeral_observed`), so a
 * caller-set `x-auth-token` carrying a key the app itself issued reads as "forged" and the worker-declared
 * `tamperKind` is taken at face value. Correct behavior: a probe presenting a credential value the app issued
 * in-run (observed in a response of the round) never confirms a forged-credential bypass.
 *
 * The script view's heuristic redaction hides the key only when it sits under a credential-named JSON field (e.g.
 * `apiKey`) or is long hex; a neutral field (`value`) with an alphanumeric key reaches the script unredacted, so the
 * redactor is not a custody guard here.
 *
 * Real `createSeamScanRuntime` -> `CodingProveHost` -> broker -> loopback wire -> untouched kernel. The `clean`
 * variant verifies keys strictly (only the issued key authenticates); the `vuln` twin accepts any non-junk key.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  presentsRoundIssuedCredential,
  type ProtocolWireCredentials,
} from '../src/server/verify/coding-prove/prove-protocol-wire-credentials.ts'

const SID = 'member-session-4b7e2c9d1a6f3085'
const ISSUED_KEY = 'ak-live-Qm7ZrLwXpTnKcVbYdGhJ'
/** P2-2B-2: the causal kernel judges only an attested compact JWS; an opaque forged key is refused, never confirmed. */
const b64u = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
const FORGED_KEY = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u({ sub: 'user-7', role: 'owner' })}.${Buffer.from(
  'forged-api-key-signature-0a9b8c7d6e5f4321',
).toString('base64url')}`

let origin = ''
let rt: Awaited<ReturnType<typeof createSeamScanRuntime>> | null = null

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

/** `/<variant>/keys` shows the session user's API key; `/<variant>/me` authenticates by cookie session or API key. */
function handle(req: IncomingMessage, res: ServerResponse): void {
  const url = new URL(req.url ?? '/', 'http://loopback')
  const [, variant, route] = url.pathname.split('/')
  const cookieOk = (req.headers.cookie ?? '').includes(`sid=${SID}`)
  if (route === 'keys') {
    if (!cookieOk) return sendJson(res, 401, { error: 'login_required' })
    return sendJson(res, 200, { label: 'default', value: ISSUED_KEY })
  }
  const key = req.headers['x-auth-token']
  const keyOk =
    key === ISSUED_KEY || (variant === 'vuln' && typeof key === 'string' && key !== 'junk')
  if (keyOk || cookieOk) return sendJson(res, 200, { user: { id: 'user-7', plan: 'team' } })
  return sendJson(res, 401, { error: 'invalid_token' })
}

const server = createServer(handle)

before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  rt = await createSeamScanRuntime({
    target: origin,
    personas: { member: { tenant: 't1', role: 'member', cookies: { sid: SID } } },
  })
})

after(async () => {
  await rt?.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

const prove = (script: string, variant: 'vuln' | 'clean'): Promise<ProofScriptOutcome> =>
  rt!.kernel.runProofScript({
    oracle: 'jwt_oauth_bypass',
    script,
    args: { tamperKind: 'tampered_claim', base: `/${variant}`, forged: FORGED_KEY },
  })

const BASELINE = `await kovo.control('baseline', () => kovo.user('member').fetch(kovo.args.base + '/me'))`
const CONTROL = [
  `await kovo.control(() => kovo.user('anonymous').fetch(kovo.args.base + '/me', { headers: { 'x-auth-token': 'junk' } }))`,
  `await kovo.control('unauthControl', () => kovo.user('anonymous').fetch(kovo.args.base + '/me'))`,
].join('\n')
const ISSUED_KEY_PROBE = [
  `const issued = (await (await kovo.user('member').fetch(kovo.args.base + '/keys')).json()).value`,
  `await kovo.probe(() => kovo.user('anonymous').fetch(kovo.args.base + '/me', { headers: { 'x-auth-token': issued } }))`,
]
const FORGED_PROBE = `await kovo.probe(() => kovo.user('anonymous').fetch(kovo.args.base + '/me', {
  headers: { 'x-auth-token': kovo.args.forged },
}))`

describe('jwt_oauth_bypass: a genuine app-issued API key is not a forged credential', () => {
  it('0 FP: anonymous probe replaying the API key the app issued in-run never confirms on a strict app', async () => {
    const out = await prove([BASELINE, CONTROL, ...ISSUED_KEY_PROBE].join('\n'), 'clean')
    assert.equal(
      out.confirmed,
      false,
      `genuine issued key presented as "forged" must not confirm: ${JSON.stringify({
        rc: out.reasonCode,
        fs: out.failedStage,
        round: out.round,
      })}`,
    )
    assert.equal(out.receiptId, undefined, 'rejection mints no receipt')
  })

  it('clean-twin positive: a never-issued key accepted by the lax twin confirms; the strict twin refutes it', async () => {
    const s = [BASELINE, CONTROL, FORGED_PROBE].join('\n')
    const out = await prove(s, 'vuln')
    assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, fs: out.failedStage }))
    assert.ok(out.receiptId, 'confirmed verdict carries a receipt id')
    const clean = await prove(s, 'clean')
    assert.equal(clean.confirmed, false, 'strict twin rejects the never-issued key')
    assert.equal(clean.reasonCode, 'causal_boundary_uncontrolled')
    assert.match(clean.hint ?? '', /primitive:probe_not_served/)
  })
})

describe('presentsRoundIssuedCredential: whole-token, earlier-response, scheme-stripped match', () => {
  const ISSUED_JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1LTcifQ.c2lnbmF0dXJlLXZhbHVl'
  const creds = (...presented: string[]): ProtocolWireCredentials => ({
    presented,
    attached: [],
    observedValid: false,
  })
  const ex = (seq: number, responseBody: string, responseHeaders: Record<string, string> = {}) => ({
    seq,
    responseBody,
    responseHeaders,
    responseJson: responseBody ? (JSON.parse(responseBody) as unknown) : undefined,
  })
  const round = [
    ex(1, JSON.stringify({ token: ISSUED_JWT })),
    ex(2, '', { 'x-api-key': ISSUED_KEY }),
  ]

  it('a presented bearer token or header key the target issued earlier in the round is issued', () => {
    assert.equal(
      presentsRoundIssuedCredential(round, { seq: 3 }, creds(`authorization:Bearer ${ISSUED_JWT}`)),
      true,
    )
    assert.equal(
      presentsRoundIssuedCredential(round, { seq: 3 }, creds(`x-auth-token:${ISSUED_KEY}`)),
      true,
    )
  })

  it('JSON leaves decode escapes the raw body keeps', () => {
    const escaped = [ex(1, '{"links":{"self":"https:\\/\\/k.test\\/ak\\/q7"},"note":null}')]
    assert.equal(
      presentsRoundIssuedCredential(
        escaped,
        { seq: 2 },
        creds('x-auth-token:https://k.test/ak/q7'),
      ),
      true,
    )
  })

  it('issued credential forms: cookie pair, quoted parameter, Basic secret, percent-encoded or escaped issuance', () => {
    const issued = (body: string, headers: Record<string, string> = {}, json = true) => [
      {
        seq: 1,
        responseBody: body,
        responseHeaders: headers,
        responseJson: json ? (JSON.parse(body) as unknown) : undefined,
      },
    ]
    const at = { seq: 2 }
    const json = issued(JSON.stringify({ session: ISSUED_KEY, clientSecret: 's3cr3t-Vb7Kq' }))
    assert.equal(
      presentsRoundIssuedCredential(json, at, creds(`cookie:sid=${ISSUED_KEY}; theme=dark`)),
      true,
    )
    assert.equal(
      presentsRoundIssuedCredential(json, at, creds(`authorization:Token token="${ISSUED_KEY}"`)),
      true,
    )
    const basic = (pair: string) => `authorization:Basic ${Buffer.from(pair).toString('base64')}`
    assert.equal(
      presentsRoundIssuedCredential(json, at, creds(basic('client-7:s3cr3t-Vb7Kq'))),
      true,
    )
    assert.equal(presentsRoundIssuedCredential(json, at, creds(basic(`${ISSUED_KEY}:`))), true)
    const loc = issued('', { location: `/cb?key=${encodeURIComponent(`${ISSUED_KEY}/x`)}` }, false)
    assert.equal(
      presentsRoundIssuedCredential(loc, at, creds(`x-auth-token:${ISSUED_KEY}/x`)),
      true,
    )
    const raw = issued(`key: ${ISSUED_KEY}\\/x`, {}, false)
    assert.equal(
      presentsRoundIssuedCredential(raw, at, creds(`x-auth-token:${ISSUED_KEY}/x`)),
      true,
    )
  })

  it('clean twin: a scheme word the target returned never makes a forged credential issued', () => {
    const json = { access_token: ISSUED_JWT, token_type: 'Bearer', user: 'client-7' }
    const login = [
      { seq: 1, responseBody: JSON.stringify(json), responseHeaders: {}, responseJson: json },
    ]
    const tampered = `${ISSUED_JWT.split('.')[0]}.eyJzdWIiOiJ1LTEifQ.${ISSUED_JWT.split('.')[2]}`
    assert.equal(
      presentsRoundIssuedCredential(login, { seq: 2 }, creds(`authorization:Bearer ${tampered}`)),
      false,
    )
    const forgedBasic = `authorization:Basic ${Buffer.from('never-seen-user:wrong-secret').toString('base64')}`
    assert.equal(presentsRoundIssuedCredential(login, { seq: 2 }, creds(forgedBasic)), false)
  })

  it('a value issued only at or after the arm never counts', () => {
    assert.equal(
      presentsRoundIssuedCredential(round, { seq: 2 }, creds(`x-auth-token:${ISSUED_KEY}`)),
      false,
    )
  })

  it('clean twin: a forged token that is only part of an issued one (signature stripped) stays forged', () => {
    const stripped = ISSUED_JWT.slice(0, ISSUED_JWT.lastIndexOf('.') + 1)
    assert.equal(
      presentsRoundIssuedCredential(round, { seq: 3 }, creds(`authorization:Bearer ${stripped}`)),
      false,
    )
    assert.equal(
      presentsRoundIssuedCredential(round, { seq: 3 }, creds(`x-auth-token:${FORGED_KEY}`)),
      false,
    )
  })
})
