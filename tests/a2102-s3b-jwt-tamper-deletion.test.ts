/**
 * S3-B (@kernel; Rung-1 loopback, <5s, $0, zero internal mocks): a `jwt_oauth_bypass` round is judged on the forged
 * token's own JOSE header (`ForgedJws` in `jwt-forgery-gate.ts`), never on the script's `tamperKind` param. A missing
 * or descriptive label settles like any other: the vulnerable app confirms, the signature-verifying clean twin is
 * refused. An unsecured token (`alg: none`) still needs a genuine baseline that shows the app signs its tokens.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { WireJwtForgery } from '../src/server/kernel/causal/adapters/jwt-forgery-gate.ts'
import { jwtCausalVerdict } from './helpers/jwt-causal-pin.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const KEY = 'loopback-jwt-hmac-key-9d2f4b7a1c'
const SID = 'member-session-7a1c9d2f4b6e8035'
const b64u = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
const sign = (head: string, key: string) =>
  createHmac('sha256', key).update(head).digest('base64url')
const headOf = (alg: string, sub: string) => `${b64u({ alg, typ: 'JWT' })}.${b64u({ sub })}`
const resigned = (sub: string, key: string) =>
  `${headOf('HS256', sub)}.${sign(headOf('HS256', sub), key)}`

const FORGED = resigned('user-7', 'attacker-key-not-the-server-key')
const STRIPPED = `${headOf('HS256', 'user-7')}.`
const UNSECURED = `${headOf('none', 'user-7')}.`
/** The member's own token: server-signed, except in the app whose own scheme is unsecured tokens. */
const GENUINE = resigned('user-7', KEY)
const GENUINE_UNSIGNED = `${b64u({ alg: 'none', typ: 'JWT' })}.${b64u({ sub: 'user-7', own: true })}.`

/** `vuln` trusts any well-formed token, `clean` verifies the HMAC, `unsigned` issues unsecured tokens by design. */
function accepts(variant: string, token: string): boolean {
  const [h = '', p = '', s = ''] = token.split('.')
  if (token.split('.').length !== 3) return false
  if (variant === 'clean') return s !== '' && sign(`${h}.${p}`, KEY) === s
  return true
}

function handle(req: IncomingMessage, res: ServerResponse): void {
  const variant = (req.url ?? '/').split('/')[1] ?? ''
  const token = String(req.headers['x-auth-token'] ?? '')
  const session = (req.headers.cookie ?? '').includes(`sid=${SID}`)
  const ok = session || accepts(variant, token)
  res.writeHead(ok ? 200 : 401, { 'content-type': 'application/json' })
  res.end(JSON.stringify(ok ? { user: { id: 'user-7', plan: 'team' } } : { error: 'denied' }))
}

const server = createServer(handle)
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
  readonly variant: 'vuln' | 'clean' | 'unsigned'
  readonly forged: string
  readonly label?: string
  /** The token the member's baseline read carries beside its session (none by default). */
  readonly own?: string
}

const prove = ({ variant, forged, label, own }: Round): Promise<ProofScriptOutcome> =>
  session!.kernel.runProofScript({
    oracle: 'jwt_oauth_bypass',
    args: {
      base: `/${variant}`,
      forged,
      own: own ?? null,
      ...(label === undefined ? {} : { tamperKind: label }),
    },
    script: `const me = (who, token) => kovo.user(who).fetch(kovo.args.base + '/me',
  token === null ? {} : { headers: { 'x-auth-token': token } })
await kovo.control('baseline', () => me('member', kovo.args.own))
await kovo.control(() => me('anonymous', 'kovo-invalid-jws-control'))
await kovo.control('unauthControl', () => me('anonymous', null))
await kovo.probe(() => me('anonymous', kovo.args.forged))`,
  })

const confirms = async (r: Round) => {
  const out = await prove(r)
  assert.equal(out.confirmed, true, JSON.stringify({ r, rc: out.reasonCode, hint: out.hint }))
  assert.ok(out.receiptId)
}
const refuses = async (r: Round, why: RegExp) => {
  const out = await prove(r)
  assert.equal(out.confirmed, false, JSON.stringify(r))
  assert.equal(out.receiptId, undefined)
  assert.match(out.hint ?? '', why, `${out.reasonCode}: ${out.hint}`)
}

describe('S3-B: the script label never decides a forged-JWT round', () => {
  // No label, a descriptive one, and one that contradicts the wire token.
  for (const label of [undefined, 'resigned with my own key', 'alg_none'])
    it(`TP: signed forgery, tamperKind ${JSON.stringify(label)}, vulnerable confirms, clean twin is refused`, async () => {
      await confirms({ variant: 'vuln', forged: FORGED, label })
      await refuses({ variant: 'clean', forged: FORGED, label }, /probe_not_served/)
    })

  it('TP: signature-stripped forgery, vulnerable confirms, clean twin is refused', async () => {
    await confirms({ variant: 'vuln', forged: STRIPPED })
    await refuses({ variant: 'clean', forged: STRIPPED }, /probe_not_served/)
  })
})

describe('S3-B: an unsecured forgery still needs a signed genuine baseline', () => {
  it('TP: a server-signed baseline token, vulnerable confirms, clean twin is refused', async () => {
    await confirms({ variant: 'vuln', forged: UNSECURED, own: GENUINE })
    await refuses({ variant: 'clean', forged: UNSECURED, own: GENUINE }, /probe_not_served/)
  })

  it('0 FP: an app whose own tokens are unsecured never confirms, whatever the label', async () => {
    for (const label of [undefined, 'unverified_signature', 'signature_stripped'])
      await refuses(
        { variant: 'unsigned', forged: UNSECURED, own: GENUINE_UNSIGNED, label },
        /alg_none_baseline_unsigned/,
      )
  })
})

const CASE = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/a2102-s3b-jwt-forged-jws-fp.json', import.meta.url),
    'utf8',
  ),
) as {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly causalSealerPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly request: { readonly forgery: Extract<WireJwtForgery, { kind: 'host_forged' }> }
    readonly expected: {
      readonly confirmed: boolean
      readonly rejectCode?: string
      readonly reason?: string
    }
  }[]
}

describe('corpus a2102-s3b-jwt-forged-jws-fp (real causal kernel)', () => {
  it('is a rejecting FP case with confirming twins, every request token-derived', () => {
    assert.equal(CASE.side, 'fp')
    assert.equal(CASE.expected.confirmed, false)
    assert.deepEqual(new Set(CASE.causalSealerPins.map(p => p.side)), new Set(['tp', 'fp']))
    for (const p of CASE.causalSealerPins)
      assert.equal(p.request.forgery.technique, 'token_derived', p.id)
  })
  for (const pin of CASE.causalSealerPins)
    it(`${pin.side}: ${pin.id}`, () => {
      const v = jwtCausalVerdict(pin.request)
      assert.equal(v.confirmed, pin.expected.confirmed, String(v.rejectedBy))
      if (pin.side === 'fp')
        assert.equal(v.rejectedBy, `${pin.expected.rejectCode}:${pin.expected.reason}`)
    })
})
