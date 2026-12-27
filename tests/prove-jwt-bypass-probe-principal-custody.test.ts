/**
 * `jwt_oauth_bypass` tampered-probe principal custody (Rung-1 loopback, <5s, $0): the forged arms (probe + control)
 * must be provably credential-free apart from the token the script presents. A probe that rides a broker-attached
 * credential (a persona-vault session or a session-jar cookie the round captured) is authenticated by that credential,
 * not by the forged token, so the host refuses it as a custody gap before the kernel runs.
 *
 * Real `createSeamScanRuntime` -> `CodingProveHost` -> broker -> loopback wire -> untouched kernel. The token-verifying
 * app authenticates a cookie session and ignores an invalid token header; the vulnerable twin accepts any token.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'

const SID = 'member-session-9c41d7e2a6b3f508'
const VALID_TOKEN = 'issued-token-1f2e3d4c5b6a7980'
/** P2-2B-2: the causal kernel judges only an attested compact JWS; an opaque forged token is refused, never confirmed. */
const b64u = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
const FORGED_TOKEN = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u({ sub: 'user-7' })}.${Buffer.from(
  'forged-signature-0a9b8c7d6e5f4321',
).toString('base64url')}`

let origin = ''
let rt: Awaited<ReturnType<typeof createSeamScanRuntime>> | null = null

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

/** `/<variant>/me`: a verified token or a cookie session authenticates; the vulnerable twin accepts any token. */
function handle(req: IncomingMessage, res: ServerResponse): void {
  const url = new URL(req.url ?? '/', 'http://loopback')
  const [, variant, route] = url.pathname.split('/')
  if (route === 'session') {
    res.setHeader('set-cookie', `sid=${SID}; Path=/; HttpOnly`)
    return sendJson(res, 200, { ok: true })
  }
  const token = req.headers['x-auth-token']
  const tokenOk =
    token === VALID_TOKEN || (variant === 'vuln' && typeof token === 'string' && token !== 'junk')
  const cookieOk = (req.headers.cookie ?? '').includes(`sid=${SID}`)
  if (tokenOk || cookieOk) return sendJson(res, 200, { user: { id: 'user-7', plan: 'team' } })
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
    args: { tamperKind: 'unverified_signature', base: `/${variant}`, forged: FORGED_TOKEN },
  })

const BASELINE = `await kovo.control('baseline', () => kovo.user('member').fetch(kovo.args.base + '/me'))`
const CONTROL = [
  `await kovo.control(() => kovo.user('anonymous').fetch(kovo.args.base + '/me', { headers: { 'x-auth-token': 'junk' } }))`,
  `await kovo.control('unauthControl', () => kovo.user('anonymous').fetch(kovo.args.base + '/me'))`,
].join('\n')
const probeAs = (persona: string) =>
  `await kovo.probe(() => kovo.user('${persona}').fetch(kovo.args.base + '/me', { headers: { 'x-auth-token': kovo.args.forged } }))`

function assertCustodyRefused(out: ProofScriptOutcome, label: string): void {
  assert.equal(out.confirmed, false, `${label}: 0 FP: ${JSON.stringify({ rc: out.reasonCode })}`)
  assert.equal(out.receiptId, undefined, `${label}: rejection mints no receipt`)
  assert.equal(out.reasonCode, 'missing_protocol_state_custody', label)
}

describe('jwt_oauth_bypass: the tampered probe carries no broker-attached credential', () => {
  it('0 FP: anonymous probe riding a session-jar cookie against a token-verifying app never confirms', async () => {
    const s = [
      BASELINE,
      CONTROL,
      `await kovo.user('anonymous').fetch(kovo.args.base + '/session')`,
      probeAs('anonymous'),
    ].join('\n')
    assertCustodyRefused(await prove(s, 'clean'), 'jar-cookie probe')
  })

  it('0 FP: probe sent as the cookie-session persona is refused as a custody gap', async () => {
    const s = [BASELINE, CONTROL, probeAs('member')].join('\n')
    assertCustodyRefused(await prove(s, 'clean'), 'persona probe')
  })

  it('clean-twin positive: credential-free probe with only the tampered token confirms', async () => {
    const s = [BASELINE, CONTROL, probeAs('anonymous')].join('\n')
    const out = await prove(s, 'vuln')
    assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, fs: out.failedStage }))
    assert.equal(out.round, 2, 'confirms across both isolated rounds')
    assert.ok(out.receiptId, 'confirmed verdict carries a receipt id')
    const clean = await prove(s, 'clean')
    assert.equal(clean.confirmed, false, 'token-verifying twin rejects the same choreography')
    assert.equal(clean.reasonCode, 'causal_boundary_uncontrolled')
    assert.match(clean.hint ?? '', /primitive:probe_not_served/)
  })
})
