/**
 * CC1132-C3 (@kernel; Rung-1 loopback, <5s, $0, zero internal mocks): an unsecured (`alg: none`) bearer forged against a
 * persona whose own bearer JWS comes from the vault, so the broker records the baseline without its value and the kernel
 * reads the token scheme off the atom's `jwsCustody` stamp. Real `createSeamScanRuntime` -> `CodingProveHost` -> broker
 * -> loopback wire -> kernel, on an app that accepts unsecured tokens, its verifying twin, an app whose own tokens are
 * unsecured by design, and an app whose member signs in with a cookie.
 */
import assert from 'node:assert/strict'
import { createHmac, randomBytes } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const KEY = 'loopback-vault-bearer-key-91d4c7'
const SID = 'member-session-2c7e9a4d1b6f8035'
const seg = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
const jws = (alg: string, claims: object): string => {
  const head = `${seg({ alg, typ: 'JWT' })}.${seg(claims)}`
  const isUnsecured = alg === 'none'
  return `${head}.${isUnsecured ? '' : createHmac('sha256', KEY).update(head).digest('base64url')}`
}
const SIGNED = jws('HS256', { sub: 'user-7', iat: 1 })
const OWN_UNSECURED = jws('none', { sub: 'user-7', own: true })
const FORGED = jws('none', { sub: 'user-7' })

type Twin = 'vuln' | 'clean'
/** `vuln` takes `alg: none` at its word; `clean` verifies every signature. */
function admits(twin: Twin, token: string): boolean {
  const [head, claims, signature] = token.split('.')
  if (!head || !claims || signature === undefined) return false
  const expected = createHmac('sha256', KEY).update(`${head}.${claims}`).digest('base64url')
  if (signature === expected) return true
  return twin === 'vuln' && Buffer.from(head, 'base64url').toString().includes('"none"')
}

const notes = new Map<string, string>()
async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  const [, twin, route, id] = (req.url ?? '/').split('/')
  const send = (status: number, v: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(v))
  }
  const token = (req.headers.authorization ?? '').replace('Bearer ', '')
  const isMember = (req.headers.cookie ?? '').includes(`sid=${SID}`)
  if (!isMember && !admits(twin as Twin, token)) return send(401, { error: 'denied' })
  if (route === 'me') return send(200, { user: { id: 'user-7', plan: 'team-private-plan' } })
  if (id === undefined) {
    const minted = `n-${randomBytes(8).toString('hex')}`
    notes.set(minted, 'draft')
    return send(201, { id: minted, title: 'draft' })
  }
  if (req.method === 'PUT') notes.set(id, JSON.parse(Buffer.concat(chunks).toString()).title)
  send(200, { id, title: notes.get(id) })
}
const server = createServer((req, res) => void handle(req, res))
let session: Awaited<ReturnType<typeof createSeamScanRuntime>> | null = null

before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const member = { tenant: 't1', role: 'member' }
  session = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas: {
      signed: { ...member, headers: { authorization: `Bearer ${SIGNED}` } },
      unsecured: { ...member, headers: { authorization: `Bearer ${OWN_UNSECURED}` } },
      cookie: { ...member, cookies: { sid: SID } },
    },
  })
})
after(async () => {
  await session?.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

const READ = `
const { base, who, forged } = kovo.args
const me = token => kovo.user('anonymous').fetch(base + '/me',
  token === null ? {} : { headers: { authorization: 'Bearer ' + token } })
await kovo.control('baseline', () => kovo.user(who).fetch(base + '/me'))
await kovo.control(() => me('kovo-invalid-probe'))
await kovo.control('unauthControl', () => me(null))
await kovo.probe(() => me(forged))`
const WRITE = `
const { base, who, forged } = kovo.args
const title = kovo.mint('mutationCanary', { format: 'slug' })
const member = kovo.user(who)
const { id } = await (await member.fetch(base + '/notes', { method: 'POST', json: { title: 'draft' } })).json()
const put = headers => kovo.users.anon.fetch(base + '/notes/' + id, { method: 'PUT', json: { title }, headers })
await kovo.control(() => put({ authorization: 'Bearer kovo-invalid-probe' }))
await kovo.control('unauthControl', () => put({}))
await kovo.control('baseline', () => member.fetch(base + '/me'))
await member.fetch(base + '/notes/' + id)
await kovo.probe(() => put({ authorization: 'Bearer ' + forged }))
await member.fetch(base + '/notes/' + id)`

type Who = 'signed' | 'unsecured' | 'cookie'
const prove = (script: string, twin: Twin, who: Who): Promise<ProofScriptOutcome> =>
  session!.kernel.runProofScript({
    oracle: 'jwt_oauth_bypass',
    script,
    args: { base: `/${twin}`, who, forged: FORGED },
  })
const confirms = async (script: string, who: Who) => {
  const out = await prove(script, 'vuln', who)
  assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
  assert.ok(out.receiptId)
}
const refuses = async (script: string, twin: Twin, who: Who, why: RegExp) => {
  const out = await prove(script, twin, who)
  assert.equal(out.confirmed, false)
  assert.equal(out.receiptId, undefined)
  assert.match(out.hint ?? '', why, `${out.reasonCode}: ${out.hint}`)
}

describe('an unsecured bearer forged beside a vault bearer baseline, through the real host', () => {
  it('read: confirms on the vulnerable app; the verifying twin is refused', async () => {
    await confirms(READ, 'signed')
    await refuses(READ, 'clean', 'signed', /probe_not_served/)
  })
  it('write: confirms on the vulnerable app; the verifying twin is refused', async () => {
    await confirms(WRITE, 'signed')
    await refuses(WRITE, 'clean', 'signed', /field_mint_not_found/)
  })
  it('0 FP: an app whose own tokens are unsecured by design', async () => {
    await refuses(READ, 'vuln', 'unsecured', /alg_none_baseline_unsigned/)
    await refuses(WRITE, 'vuln', 'unsecured', /alg_none_baseline_unsigned/)
  })
  it('0 FP: a write whose baseline rode a session cookie says nothing of the token scheme', () =>
    refuses(WRITE, 'vuln', 'cookie', /alg_none_baseline_uncited/))
})
