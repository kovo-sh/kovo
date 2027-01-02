/**
 * V6A-NEON-01 (Rung-1, <5s, $0): a `jwt_oauth_bypass` probe is a read by its decoded protocol operation, not its HTTP
 * method. Real `createSeamScanRuntime` -> `CodingProveHost` -> broker -> loopback wire -> kernel: a forged JWS re-reading
 * the member's private leaf through a `POST /graphql` query confirms on the vulnerable twin only; a mutation or an
 * ordinary REST `POST` (same vulnerable verifier, same private response) stays a write without a delta mint.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const KEY = 'loopback-graphql-jwt-key-7c1d2e9a4b'
const SID = 'member-session-8e4b21350c9f7a6d'
const VIEWER = { id: 'user-7', email: 'u7@corp.example.test' }
const QUERY = { query: '{ viewer { id email } }' }
const MUTATION = { query: 'mutation { viewer { id email } }' }

const seg = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
const sign = (head: string, key: string): string =>
  createHmac('sha256', key).update(head).digest('base64url')
const HEAD = `${seg({ alg: 'HS256', typ: 'JWT' })}.${seg({ sub: VIEWER.id, iat: 1 })}`
const FORGED = `${HEAD}.${sign(HEAD, 'a-key-the-server-never-held')}`

type Twin = 'vuln' | 'clean' | 'public'

/** The token check: the vulnerable twin decodes a well-formed JWS without verifying its signature. */
function tokenAccepted(twin: Twin, token: string | string[] | undefined): boolean {
  const [h, p, s] = String(token ?? '').split('.')
  if (!h || !p || !s) return false
  return twin === 'vuln' || sign(`${h}.${p}`, KEY) === s
}

function handle(req: IncomingMessage, res: ServerResponse): void {
  const twin = new URL(req.url ?? '/', 'http://loopback').pathname.split('/')[1] as Twin
  const member = (req.headers.cookie ?? '').includes(`sid=${SID}`)
  const ok = twin === 'public' || member || tokenAccepted(twin, req.headers['x-auth-token'])
  req.resume().on('end', () => {
    res.writeHead(ok ? 200 : 401, { 'content-type': 'application/json' })
    res.end(JSON.stringify(ok ? { data: { viewer: VIEWER } } : { error: 'invalid_token' }))
  })
}

const server = createServer(handle)
let rt: Awaited<ReturnType<typeof createSeamScanRuntime>> | null = null

before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas: { member: { tenant: 't1', role: 'member', cookies: { sid: SID } } },
  })
})

after(async () => {
  await rt?.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

const SCRIPT = `
const send = (who, headers = {}) => kovo.user(who).fetch(kovo.args.path,
  { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(kovo.args.body) })
await kovo.control('baseline', () => send('member'))
await kovo.control(() => send('anonymous', { 'x-auth-token': 'junk' }))
await kovo.control('unauthControl', () => send('anonymous'))
await kovo.probe(() => send('anonymous', { 'x-auth-token': kovo.args.forged }))
`
const prove = (path: string, body: object): Promise<ProofScriptOutcome> =>
  rt!.kernel.runProofScript({
    oracle: 'jwt_oauth_bypass',
    script: SCRIPT,
    args: { tamperKind: 'unverified_signature', path, body, forged: FORGED },
  })
const refuses = async (path: string, body: object, why: RegExp): Promise<void> => {
  const out = await prove(path, body)
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.receiptId, undefined)
  assert.match(JSON.stringify(out), why)
}

describe('V6A-NEON-01: jwt_oauth_bypass over POST /graphql', () => {
  it('TP: a forged JWS served the private leaf of a POST query confirms', async () => {
    const out = await prove('/vuln/graphql', QUERY)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(out.receiptId)
  })

  it('0 FP: the signature-verifying twin denies the forged query', () =>
    refuses('/clean/graphql', QUERY, /probe_not_served/))

  it('0 FP: a public query serves the credential-free control', () =>
    refuses('/public/graphql', QUERY, /control_not_denied/))

  it('fail closed: a POST mutation without a delta mint is never a private-leaf read', () =>
    refuses('/vuln/graphql', MUTATION, /delta_mint_missing/))

  it('fail closed: an ordinary REST POST without a delta mint is never a private-leaf read', () =>
    refuses('/vuln/api/viewer', { include: 'email' }, /delta_mint_missing/))
})
