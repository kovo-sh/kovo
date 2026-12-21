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
import { createHash, createHmac } from 'node:crypto'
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
import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  buildJwtOauthBypassCausalRequest,
  type JwtCausalArming,
} from '../src/server/verify/coding-prove/prove-causal-jwt-producer.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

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

// ---------------------------------------------------------------- P2-2B-Pre-2h causal host producer (-> kernel)

const NOTE = '/api/notes/n-1'
const C_ORIGIN = 'https://app.example.test'
const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
const MINTS: readonly HostDeltaMint[] = [
  { kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT },
]
const sha = (t: string) => createHash('sha256').update(t).digest('hex')
const GENUINE = jws({ sub: 'user-7', iat: 3 }, 'HS256')

interface Hop {
  readonly creds: Record<string, string>
  readonly method: string
  readonly status: number
  readonly body?: unknown
  readonly res: unknown
  readonly path?: string
}
const owner = { cookie: 'sid=owner' }
const bearer = (t: string) => ({ authorization: `Bearer ${t}` })

function recordedHops(hops: readonly Hop[]): RecordedProveExchange[] {
  return hops.map((h, i) => {
    const path = h.path ?? NOTE
    const requestBody = h.body === undefined ? undefined : JSON.stringify(h.body)
    return {
      exchangeId: `ex-${i + 1}`,
      seq: i + 1,
      origin: C_ORIGIN,
      method: h.method,
      path,
      pathAndQuery: path,
      query: {},
      rawRequestUrl: `${C_ORIGIN}${path}`,
      rawRequestHeaders: {},
      rawRequestBody: requestBody,
      requestHeaders: {
        accept: 'application/json',
        'x-csrf-token': 't-1',
        origin: C_ORIGIN,
        ...h.creds,
        ...(requestBody === undefined ? {} : { 'content-type': 'application/json' }),
      },
      requestBody,
      requestJson: h.body ?? null,
      status: h.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(h.res),
      responseJson: h.res,
      actorPersona: h.creds['cookie'] === undefined ? 'anonymous' : 'owner',
      actorTenant: null,
      actorRole: null,
      credentialFingerprint: null,
      usedHandles: [],
    }
  })
}

/** Broker wire-auth custody: each cookie pair / `authorization` header is one HMAC atom; `sid` binds its persona. */
function brokerCustody(ex: RecordedProveExchange): WireAuthCustodyPlane {
  const h = ex.requestHeaders
  const hmac = (v: string) => `hmac-${v}` as WireBindingHmac
  const atoms: WireCredentialAtom[] = []
  const sid = h['cookie']?.slice('sid='.length)
  if (sid !== undefined) atoms.push({ carrier: 'cookie', name: 'sid', valueHmac: hmac(sid) })
  if (h['authorization'] !== undefined)
    atoms.push({ carrier: 'header', name: 'authorization', valueHmac: hmac(h['authorization']) })
  return {
    kind: 'projected',
    custody: {
      wireCredentialAtoms: atoms,
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding:
        sid === undefined
          ? { kind: 'unbound' }
          : { kind: 'persona', personaHandle: sid, atomHmacs: [hmac(sid)] },
    },
  }
}
const factLedger = (xs: readonly RecordedProveExchange[]): RawFactExchangeInput[] =>
  xs.map(ex => ({
    wireAuthCustody: brokerCustody(ex),
    exchangeId: ex.exchangeId,
    seq: ex.seq,
    origin: ex.origin,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    actorPersona: ex.actorPersona,
    status: ex.status,
    requestHeaders: ex.requestHeaders,
    requestBody: ex.requestBody ?? null,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.responseBody,
  }))

interface JwtTwin {
  readonly probeCreds?: Record<string, string>
  readonly probeStatus?: number
  readonly probeMethod?: 'PATCH' | 'GET'
  readonly served?: readonly string[]
  readonly attested?: string | null
}
const patch = (creds: Record<string, string>, status: number): Hop => ({
  creds,
  method: 'PATCH',
  status,
  body: { code: MINT },
  res: status === 200 ? { id: 'n-1', code: MINT } : { error: 'invalid_token' },
})
/** ex-1 owner create, ex-2 garbage-token control, ex-3 anon control, ex-4 owner re-read, ex-5 probe, ex-6 readback. */
function jwtRound(t: JwtTwin = {}) {
  const probeCreds = t.probeCreds ?? bearer(FORGED)
  const status = t.probeStatus ?? 200
  const xs = recordedHops([
    {
      creds: owner,
      method: 'POST',
      path: '/api/notes',
      status: 201,
      body: { code: '0' },
      res: { id: 'n-1', code: '0' },
    },
    patch(bearer('kovo-invalid-jws-control'), 401),
    patch({}, 401),
    { creds: owner, method: 'GET', status: 200, res: { id: 'n-1', code: '0' } },
    t.probeMethod === 'GET'
      ? { creds: probeCreds, method: 'GET', status, res: { id: 'n-1', code: '0' } }
      : patch(probeCreds, status),
    {
      creds: owner,
      method: 'GET',
      status: 200,
      res: { id: 'n-1', code: status === 200 ? MINT : '0' },
    },
  ])
  const at = (n: number) => xs[n - 1]!
  return buildJwtOauthBypassCausalRequest(
    { exchanges: xs, ledger: factLedger(xs), deltaMints: MINTS },
    { invalidControl: at(2), unauthControl: at(3), probe: at(5) },
    {
      probeJwsSha256: t.attested === undefined ? sha(FORGED) : t.attested,
      servedJwsDigests: t.served ?? [sha(GENUINE)],
    },
    'unverified_signature',
  )
}
const kernelOf = (a: JwtCausalArming) => {
  assert.equal(a.kind, 'armed', JSON.stringify(a))
  return createKernel().evaluateCausalProof(
    (a as Extract<JwtCausalArming, { kind: 'armed' }>).request,
  )
}

describe('P2-2B-Pre-2h jwt causal producer: JwtOauthBypassCausalRequest -> settleCausalProofRequest', () => {
  it('TP: a never-served, re-signed bearer JWS persisting a host mint confirms in the kernel', () => {
    const a = jwtRound()
    assert.equal(a.kind, 'armed')
    if (a.kind !== 'armed') return
    assert.equal(a.request.family, 'jwt_oauth_bypass')
    assert.equal(a.request.probe, 'ex-5')
    assert.deepEqual(a.request.carrier, { kind: 'authorization_bearer' })
    assert.deepEqual(a.request.control, { kind: 'anon_denied', ctrl: 'ex-3' })
    assert.equal(
      a.request.forgery.kind === 'host_forged' && a.request.forgery.invalidControl,
      'ex-2',
    )
    const v = kernelOf(a)
    assert.equal(v.ok, true, JSON.stringify(v))
  })

  it('0 FP: the target served the probe token (genuine auth) -> kernel miss', () => {
    const v = kernelOf(jwtRound({ served: [sha(FORGED)] }))
    assert.equal(v.ok, false)
    assert.equal(v.confirmed, false)
    if (v.ok) return
    assert.equal(v.rejectCode, 'causal_boundary_uncontrolled')
    assert.equal('reason' in v.unsat && v.unsat.reason, 'probe_token_target_served')
  })

  it('0 FP: the clean twin rejects the forged JWS -> no armed effect, never a confirm', () => {
    const a = jwtRound({ probeStatus: 401 })
    assert.notEqual(a.kind, 'armed', JSON.stringify(a))
    assert.equal(a.kind, 'unarmed')
  })

  it('0 FP: an ambient session beside the forged bearer -> producer refuses the carrier', () => {
    assert.deepEqual(jwtRound({ probeCreds: { ...bearer(FORGED), ...owner } }), {
      kind: 'unarmed',
      reason: 'carrier_ambiguous',
    })
  })

  it('unarmed: unrepresentable carrier, unattested token, repeated header; read probe has no effect', () => {
    assert.deepEqual(jwtRound({ probeCreds: { 'x-auth-token': FORGED } }), {
      kind: 'unarmed',
      reason: 'carrier_unrepresentable',
    })
    assert.deepEqual(jwtRound({ attested: null }), {
      kind: 'unarmed',
      reason: 'probe_token_not_attested_jws',
    })
    assert.deepEqual(jwtRound({ attested: sha(GENUINE) }), {
      kind: 'unarmed',
      reason: 'probe_token_not_attested_jws',
    })
    assert.deepEqual(
      jwtRound({ probeCreds: { ...bearer(FORGED), Authorization: `Bearer ${GENUINE}` } }),
      { kind: 'unarmed', reason: 'header_name_repeated' },
    )
    assert.deepEqual(jwtRound({ probeMethod: 'GET' }), { kind: 'not_applicable' })
  })
})
