/**
 * `jwt_oauth_bypass` wire-token custody (@kernel, c55 M2; Rung-1, <5s, $0). The kernel sub-oracle lives in
 * `protocol-state-jwt.ts`; the settlement attests each arm's compact JWS (and every JWS the target served in the round)
 * through the broker wire-custody primitive. A probe token the target itself served (minted or echoed), the genuine
 * baseline / control token, or a JOSE structure that contradicts the declared tamper kind never confirms.
 *
 * Part 1 replays the `c55Pins` of `tests/parity/corpus/r305-protocol-state-jwt-{clean-twin,noncanonical-replay}-fp.json`
 * against the real oracle; part 2 pins the custody predicate; part 3 drives real `createSeamScanRuntime` -> `CodingProveHost` -> broker
 * -> loopback wire -> kernel against a signature-verifying clean twin that mints a genuine guest JWS.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  evaluateJwtOauthBypass,
  evaluateProtocolStateOracle,
  type JwtOauthBypassInput,
  type JwtWireToken,
  type ProtocolStateOracleRequest,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { jwtTokenCustodyGap } from '../src/server/kernel/oracles/protocol-state-jwt.ts'

interface Pin {
  id: string
  side: 'fp' | 'tp'
  oracle: 'jwt_oauth_bypass'
  expectedRejectedBy?: string
  expectedTokenGap?: string
  input: JwtOauthBypassInput
}
type PinCase = { id: string; side: string; expected: { confirmed: boolean }; c55Pins: Pin[] }
const loadCase = (id: string): PinCase =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as PinCase

for (const CASE of [
  loadCase('r305-protocol-state-jwt-clean-twin-fp'),
  // R3-05 independent review: non-canonical genuine replay, control-token replay, unsigned-baseline alg_none.
  loadCase('r305-protocol-state-jwt-noncanonical-replay-fp'),
]) {
  describe(`corpus ${CASE.id} c55Pins (real kernel)`, () => {
    it('is a rejecting FP case with both an FP variant and a confirming twin', () => {
      assert.equal(CASE.side, 'fp')
      assert.equal(CASE.expected.confirmed, false)
      assert.ok(CASE.c55Pins.some(p => p.side === 'fp') && CASE.c55Pins.some(p => p.side === 'tp'))
    })
    for (const pin of CASE.c55Pins) {
      it(`${pin.side}: ${pin.id}`, () => {
        const v = evaluateProtocolStateOracle({
          oracle: pin.oracle,
          input: pin.input,
        } as ProtocolStateOracleRequest)
        if (pin.side === 'tp') return assert.equal(v.confirmed, true, JSON.stringify(v))
        assert.equal(v.confirmed, false)
        assert.equal(v.rejectedBy, pin.expectedRejectedBy)
        assert.equal(v.evidence['tokenGap'], pin.expectedTokenGap)
        // Without the attested token plane the same arms confirm: the veto is the custody, never the arms.
        const { tokenCustody: _drop, ...bare } = pin.input
        assert.equal(evaluateJwtOauthBypass(bare).confirmed, true)
      })
    }
  })
}

const tok = (tag: string, over: Partial<JwtWireToken> = {}): JwtWireToken => ({
  alg: 'HS256',
  kid: null,
  headerKeys: ['alg', 'typ'],
  claimKeys: ['iat', 'sub'],
  signatureBytes: 32,
  jwsSha256: tag.padEnd(64, '0'),
  ...over,
})
const unsecured = (tag: string) => tok(tag, { alg: 'none', signatureBytes: 0 })
const custody = (probe: JwtWireToken | null, over: object = {}) => ({
  baseline: tok('b'),
  control: null,
  probe,
  servedJwsDigests: [] as string[],
  ...over,
})

describe('jwtTokenCustodyGap: the forged token must be a modified, never target-served JWS of the declared kind', () => {
  it('absent custody (opaque credential plane) adds no gap', () => {
    assert.equal(jwtTokenCustodyGap('alg_none', undefined), null)
    assert.equal(jwtTokenCustodyGap('alg_none', custody(null, { baseline: null })), null)
  })
  it('target-served (minted or echoed) probe token is genuine auth', () => {
    const p = tok('p')
    assert.deepEqual(
      jwtTokenCustodyGap('unverified_signature', custody(p, { servedJwsDigests: [p.jwsSha256] })),
      ['credential_custody', 'probe_token_target_served'],
    )
  })
  it('the genuine baseline or the denied control token is not a forgery', () => {
    assert.deepEqual(jwtTokenCustodyGap('tampered_claim', custody(tok('b'))), [
      'credential_custody',
      'probe_token_is_baseline',
    ])
    assert.deepEqual(
      jwtTokenCustodyGap('tampered_claim', custody(tok('c'), { control: tok('c') })),
      ['credential_custody', 'probe_token_is_control'],
    )
  })
  it('a JWS baseline / control with a non-JWS probe never witnesses a JWT tamper kind', () => {
    assert.deepEqual(jwtTokenCustodyGap('alg_none', custody(null)), [
      'unknown_tamper_kind',
      'probe_token_not_jws',
    ])
  })
  it('malformed attestation fails closed', () => {
    const bad = { ...tok('p'), signatureBytes: -1 }
    assert.deepEqual(jwtTokenCustodyGap('alg_none', custody(bad)), [
      'credential_custody',
      'token_custody_malformed',
    ])
    assert.deepEqual(
      jwtTokenCustodyGap('alg_none', { ...custody(tok('p')), servedJwsDigests: null as never }),
      ['credential_custody', 'token_custody_malformed'],
    )
  })
  it('the JOSE structure must witness the declared tamper kind', () => {
    const unwitnessed = ['unknown_tamper_kind', 'tamper_kind_unwitnessed']
    assert.equal(jwtTokenCustodyGap('alg_none', custody(unsecured('p'))), null)
    assert.deepEqual(jwtTokenCustodyGap('alg_none', custody(tok('p'))), unwitnessed)
    // An unsigned genuine token means the issuer itself emits unsecured JWS: alg:none is no forgery.
    assert.deepEqual(
      jwtTokenCustodyGap('alg_none', custody(unsecured('p'), { baseline: unsecured('b') })),
      unwitnessed,
    )
    assert.deepEqual(
      jwtTokenCustodyGap('alg_none', custody(tok('p', { alg: 'none', signatureBytes: 8 }))),
      unwitnessed,
    )
    assert.equal(jwtTokenCustodyGap('unverified_signature', custody(tok('p'))), null)
    assert.deepEqual(
      jwtTokenCustodyGap('unverified_signature', custody(unsecured('p'))),
      unwitnessed,
    )
    assert.deepEqual(
      jwtTokenCustodyGap('unverified_signature', custody(tok('p', { alg: 'RS256' }))),
      unwitnessed,
    )
    assert.deepEqual(
      jwtTokenCustodyGap(
        'unverified_signature',
        custody(tok('p', { headerKeys: ['alg', 'jku', 'typ'] })),
      ),
      unwitnessed,
    )
    assert.equal(jwtTokenCustodyGap('tampered_claim', custody(tok('p'))), null)
    assert.deepEqual(
      jwtTokenCustodyGap('tampered_claim', custody(tok('p', { claimKeys: null }))),
      unwitnessed,
    )
    assert.equal(
      jwtTokenCustodyGap('cross_issuer', custody(tok('p', { alg: 'RS256', kid: 'k2' }))),
      null,
    )
    assert.deepEqual(jwtTokenCustodyGap('cross_issuer', custody(unsecured('p'))), unwitnessed)
  })
})

// ---------------------------------------------------------------- real seam loopback (settlement -> kernel)

const KEY = 'loopback-jwt-hmac-key-5b1e9d7c3a'
const SID = 'member-session-2d6f0a9c8e7b4135'
const b64u = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
function jws(payload: object, alg: 'HS256' | 'none', key = KEY): string {
  const head = `${b64u({ alg, typ: 'JWT' })}.${b64u(payload)}`
  return `${head}.${alg === 'none' ? '' : createHmac('sha256', key).update(head).digest('base64url')}`
}
const FORGED = jws({ sub: 'user-7', iat: 1 }, 'HS256', 'attacker-key-not-the-server-key')

/** Verified subject of a presented JWS; the vulnerable twin skips the signature check. */
function subjectOf(variant: string, token: string | undefined): string | null {
  const [h, p, s] = (token ?? '').split('.')
  if (!h || !p) return null
  try {
    const good = createHmac('sha256', KEY).update(`${h}.${p}`).digest('base64url') === s
    if (!good && variant !== 'vuln') return null
    return (JSON.parse(Buffer.from(p, 'base64url').toString()) as { sub?: string }).sub ?? null
  } catch {
    return null
  }
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

function handle(req: IncomingMessage, res: ServerResponse): void {
  const [, variant = '', route] = new URL(req.url ?? '/', 'http://loopback').pathname.split('/')
  // Genuine guest sign-in: the target mints a valid, server-signed token (no cookie).
  if (route === 'guest')
    return sendJson(res, 200, { token: jws({ sub: 'guest-1', iat: 2 }, 'HS256') })
  const raw = req.headers['x-auth-token']
  const header = typeof raw === 'string' ? raw : undefined
  // n23 optional-auth twin: a malformed token is denied, an unverifiable JWS falls back to anonymous, and the route
  // serves anonymous callers the same shape (a public resource, not a credential bypass).
  if (variant === 'optional' && !(req.headers.cookie ?? '').includes(`sid=${SID}`)) {
    if (header !== undefined && header.split('.').length !== 3)
      return sendJson(res, 401, { error: 'malformed_token' })
    return sendJson(res, 200, { user: { id: subjectOf('clean', header) ?? 'guest', plan: 'free' } })
  }
  const sub = subjectOf(variant, header)
  if ((req.headers.cookie ?? '').includes(`sid=${SID}`) || sub)
    return sendJson(res, 200, { user: { id: sub ?? 'user-7', plan: 'team' } })
  return sendJson(res, 401, { error: 'invalid_token' })
}

const server = createServer(handle)
let origin = ''
let rt: Awaited<ReturnType<typeof createSeamScanRuntime>> | null = null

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

const prove = (script: string, variant: string, tamperKind: string): Promise<ProofScriptOutcome> =>
  rt!.kernel.runProofScript({
    oracle: 'jwt_oauth_bypass',
    script,
    args: { tamperKind, base: `/${variant}`, forged: FORGED },
  })

const BASELINE = `kovo.bind({ baseline: await kovo.http('member', kovo.args.base + '/me') })`
const CONTROL = `kovo.bind({ control: await kovo.http('anonymous', kovo.args.base + '/me', { headers: { 'x-auth-token': 'junk' } }) })`
const UNAUTH = `kovo.bind({ unauthControl: await kovo.http('anonymous', kovo.args.base + '/me') })`
const probeWith = (token: string) =>
  `await kovo.diff({ probe: () => kovo.http('anonymous', kovo.args.base + '/me', { headers: { 'x-auth-token': ${token} } }) })`
const FORGED_ROUND = [BASELINE, CONTROL, UNAUTH, probeWith('kovo.args.forged')].join('\n')

describe('jwt_oauth_bypass settlement: broker wire-token custody reaches the kernel', () => {
  it('0 FP: signature-verifying clean twin + target-minted guest token never confirms', async () => {
    const s = [
      BASELINE,
      CONTROL,
      UNAUTH,
      `const guest = (await (await kovo.http('anonymous', kovo.args.base + '/guest')).json()).token`,
      probeWith('guest'),
    ].join('\n')
    const out = await prove(s, 'clean', 'unverified_signature')
    assert.equal(out.confirmed, false, JSON.stringify({ rc: out.reasonCode }))
    assert.equal(out.receiptId, undefined)
    assert.equal(out.reasonCode, 'jwt_oauth_bypass_credential_custody')
  })

  it('vulnerable twin: a never-served, re-signed JWS accepted on the protected route confirms', async () => {
    const out = await prove(FORGED_ROUND, 'vuln', 'unverified_signature')
    assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, fs: out.failedStage }))
    assert.ok(out.receiptId)
    const clean = await prove(FORGED_ROUND, 'clean', 'unverified_signature')
    assert.equal(clean.confirmed, false)
    assert.equal(clean.reasonCode, 'jwt_oauth_bypass_tampered_rejected')
  })

  it('0 FP (n23): optional-auth route serving credential-free callers never confirms', async () => {
    const out = await prove(FORGED_ROUND, 'optional', 'unverified_signature')
    assert.equal(out.confirmed, false, JSON.stringify({ rc: out.reasonCode }))
    assert.equal(out.receiptId, undefined)
    assert.equal(out.reasonCode, 'jwt_oauth_bypass_unauth_route')
    // An unbound `unauthControl` is the host's (Hook 2: the anonymous replay of the probe): the optional-auth route
    // still never confirms, while the vulnerable twin's anonymous replay is denied and the forgery confirms.
    const noControl = [BASELINE, CONTROL, probeWith('kovo.args.forged')].join('\n')
    const hostOptional = await prove(noControl, 'optional', 'unverified_signature')
    assert.equal(hostOptional.confirmed, false)
    assert.equal(hostOptional.reasonCode, 'jwt_oauth_bypass_unauth_route')
    const hostVuln = await prove(noControl, 'vuln', 'unverified_signature')
    assert.equal(hostVuln.confirmed, true, JSON.stringify({ rc: hostVuln.reasonCode }))
  })

  it('0 FP: a declared tamper kind the wire JWS contradicts never confirms', async () => {
    const out = await prove(FORGED_ROUND, 'vuln', 'alg_none')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'jwt_oauth_bypass_unknown_tamper_kind')
  })
})
