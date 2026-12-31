/**
 * S3-D (@kernel; Rung-1 loopback, <5s, $0, zero internal mocks): a forged JWT under the app's own header name (no
 * credential vocabulary, no vault attestation) settles `jwt_oauth_bypass` like an `Authorization` one. The header's
 * value decides: one whole compact JWS is the probe's credential, two distinct ones are ambiguous and never confirm.
 * Real `createSeamScanRuntime` -> `CodingProveHost` -> broker -> loopback wire -> kernel, then the corpus pins.
 */
import assert from 'node:assert/strict'
import { createHmac, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { JwtOauthBypassEvidence } from '../src/server/kernel/causal/adapters/auth-lifecycle-causal-adapter.ts'
import { jwtCausalVerdict } from './helpers/jwt-causal-pin.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const KEY = 'loopback-custom-header-key-6c1f08'
const SID = 'member-session-5b8e2d7f4a1c9036'
const seg = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
const jws = (alg: string, claims: object, key: string | null): string => {
  const head = `${seg({ alg, typ: 'JWT' })}.${seg(claims)}`
  return `${head}.${key === null ? '' : createHmac('sha256', key).update(head).digest('base64url')}`
}
const FORGED = jws('HS256', { sub: 'user-7' }, 'not-the-server-key')
const UNSECURED = jws('none', { sub: 'user-7' }, null)
const GENUINE = jws('HS256', { sub: 'user-7', iat: 1 }, KEY)
const GENUINE_UNSIGNED = jws('none', { sub: 'user-7', own: true }, null)
/** A second, server-signed JWS the app hands out for another purpose. */
const SESSION_JWS = jws('HS256', { sub: 'user-7', use: 'session' }, KEY)

const decodes = (token: string): boolean => /^eyJ[\w-]+\.eyJ[\w-]+\.[\w-]*$/.test(token)
const verifies = (token: string): boolean => {
  const [h, c, s] = token.split('.')
  return createHmac('sha256', KEY).update(`${h}.${c}`).digest('base64url') === s
}

/**
 * `vuln` trusts any decodable token; `clean` verifies it; `public` serves everyone; `decoy` only shape-checks the token
 * and authenticates the `X-Session-Jws` beside it; `unsigned` issues unsecured tokens by design.
 */
type Twin = 'vuln' | 'clean' | 'public' | 'decoy' | 'unsigned'
function admits(twin: Twin, token: string, second: string): boolean {
  switch (twin) {
    case 'vuln':
    case 'unsigned':
      return decodes(token)
    case 'clean':
      return verifies(token)
    case 'public':
      return true
    case 'decoy':
      return decodes(token) && verifies(second)
  }
}

const notes = new Map<string, string>()

/** `/<twin>/me`, `/<twin>/token` (issues `GENUINE`) and `/<twin>/notes[/<id>]`. */
async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  const [, twin, route, id] = (req.url ?? '/').split('/')
  const send = (status: number, v: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(v))
  }
  const header = (name: string) => String(req.headers[name] ?? '')
  const member = header('cookie').includes(`sid=${SID}`)
  if (!member && !admits(twin as Twin, header('x-app-token'), header('x-session-jws')))
    return send(401, { error: 'denied' })
  if (route === 'token') return send(200, { token: GENUINE })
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
  session = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas: { member: { tenant: 't1', role: 'member', cookies: { sid: SID } } },
  })
})
after(async () => {
  await session?.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

interface Round {
  readonly twin: Twin
  readonly forged: string
  /** The token the member's own read carries beside its session. */
  readonly own?: string
  /** Headers every arm carries. */
  readonly beside?: Readonly<Record<string, string>>
  /** The token's header name. */
  readonly name?: string
}

const READ = `
const { base, name, own, beside, forged } = kovo.args
const me = (who, token) => kovo.user(who).fetch(base + '/me',
  { headers: token === null ? beside : { ...beside, [name]: token } })
await kovo.control('baseline', () => me('member', own))
await kovo.control(() => me('anonymous', 'kovo-invalid-jws-control'))
await kovo.control('unauthControl', () => me('anonymous', null))
await kovo.probe(() => me('anonymous', forged))`
const REPLAY = READ.replace(
  'await kovo.probe(() => me(',
  `const issued = (await (await kovo.user('member').fetch(base + '/token')).json()).token
await kovo.probe(() => me(`,
).replace("me('anonymous', forged)", "me('anonymous', issued)")
const WRITE = `
const { base, name, forged } = kovo.args
const title = kovo.mint('mutationCanary', { format: 'slug' })
const member = kovo.user('member')
const { id } = await (await member.fetch(base + '/notes', { method: 'POST', json: { title: 'draft' } })).json()
const put = headers => kovo.users.anon.fetch(base + '/notes/' + id, { method: 'PUT', json: { title }, headers })
await kovo.control(() => put({ [name]: 'kovo-invalid-jws-control' }))
await kovo.control('unauthControl', () => put({}))
await kovo.control('baseline', () => member.fetch(base + '/me'))
await member.fetch(base + '/notes/' + id)
await kovo.probe(() => put({ [name]: forged }))
await member.fetch(base + '/notes/' + id)`

const prove = (r: Round, script: string): Promise<ProofScriptOutcome> =>
  session!.kernel.runProofScript({
    oracle: 'jwt_oauth_bypass',
    script,
    args: {
      ...{ base: `/${r.twin}`, forged: r.forged, own: r.own ?? null },
      ...{ beside: r.beside ?? {}, name: r.name ?? 'X-App-Token' },
    },
  })
const confirms = async (r: Round, script = READ) => {
  const out = await prove(r, script)
  assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
  assert.ok(out.receiptId)
}
const refuses = async (r: Round, why: RegExp, script = READ) => {
  const out = await prove(r, script)
  assert.equal(out.confirmed, false, JSON.stringify(r))
  assert.equal(out.receiptId, undefined)
  assert.match(out.hint ?? '', why, `${out.reasonCode}: ${out.hint}`)
}

describe('S3-D real entrypoint: a forged JWS in a custom header', () => {
  it('TP: a read confirms on the vulnerable app, and the signature-verifying twin is refused', async () => {
    await confirms({ twin: 'vuln', forged: FORGED })
    await refuses({ twin: 'clean', forged: FORGED }, /probe_not_served/)
  })

  it('TP: noisy app headers beside the token change nothing', async () => {
    const beside = { 'X-Client-Version': '4.2.1', 'X-Device-Id': 'd-91.b.c' }
    await confirms({ twin: 'vuln', forged: FORGED, beside })
    await refuses({ twin: 'clean', forged: FORGED, beside }, /probe_not_served/)
  })

  it('TP: a dosed write confirms on the vulnerable app, and the clean twin is refused', async () => {
    await confirms({ twin: 'vuln', forged: FORGED }, WRITE)
    await refuses({ twin: 'clean', forged: FORGED }, /field_mint_not_found/, WRITE)
  })

  it('TP: an unsecured forgery against a signed baseline token; 0 FP when the app issues unsecured ones', async () => {
    await confirms({ twin: 'vuln', forged: UNSECURED, own: GENUINE })
    await refuses({ twin: 'clean', forged: UNSECURED, own: GENUINE }, /probe_not_served/)
    await refuses(
      { twin: 'unsigned', forged: UNSECURED, own: GENUINE_UNSIGNED },
      /alg_none_baseline_unsigned/,
    )
  })

  it('0 FP: a route that serves the bare anonymous caller', () =>
    refuses({ twin: 'public', forged: FORGED }, /control_not_denied/))

  it('0 FP: a token the target issued in the round is genuine authentication', () =>
    refuses({ twin: 'clean', forged: FORGED }, /probe_token_target_served/, REPLAY))

  it('0 FP: a second JWS header is ambiguous for every carrier, and the refusal names the deciding round', async () => {
    const beside = { 'X-Session-Jws': SESSION_JWS }
    for (const name of ['X-App-Token', 'X-Auth-Token'])
      for (const twin of ['decoy', 'vuln'] as const)
        await refuses({ twin, forged: FORGED, beside, name }, /second_jws_in_request/)
    // The deciding round: the second JWS left out of every arm tells the two apps apart.
    await refuses({ twin: 'decoy', forged: FORGED }, /probe_not_served/)
  })

  it('0 FP: a request-shaping header never carries a credential', () =>
    refuses({ twin: 'vuln', forged: FORGED, name: 'X-Forwarded-User' }, /unarmed|not_served/))
})

const CASE = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/a2102-s3d-custom-header-jws-fp.json', import.meta.url),
    'utf8',
  ),
) as {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly causalSealerPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly request: Pick<JwtOauthBypassEvidence, 'carrier'>
    readonly expected: {
      readonly confirmed: boolean
      readonly rejectCode?: string
      readonly reason?: string
    }
  }[]
}

describe('corpus a2102-s3d-custom-header-jws-fp (real causal kernel)', () => {
  it('is a rejecting FP case with confirming twins', () => {
    assert.equal(CASE.side, 'fp')
    assert.equal(CASE.expected.confirmed, false)
    assert.deepEqual(new Set(CASE.causalSealerPins.map(p => p.side)), new Set(['tp', 'fp']))
    const confirming = CASE.causalSealerPins.filter(p => p.side === 'tp')
    for (const p of confirming) assert.equal(p.request.carrier.kind, 'custom_header', p.id)
  })
  for (const pin of CASE.causalSealerPins)
    it(`${pin.side}: ${pin.id}`, () => {
      const v = jwtCausalVerdict(pin.request)
      assert.equal(v.confirmed, pin.expected.confirmed, String(v.rejectedBy))
      if (pin.side === 'fp')
        assert.equal(v.rejectedBy, `${pin.expected.rejectCode}:${pin.expected.reason}`)
    })
})
