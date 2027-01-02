/**
 * `jwt_oauth_bypass` wire-token custody (@kernel, c55 M2; Rung-1, <5s, $0). P2-2B-2: the causal kernel is the only
 * verdict source (`kernel.evaluateCausalProof` -> `adaptJwtOauthBypass` -> `jwt-forgery-gate.ts`); the settlement attests
 * the probe's compact JWS (and every JWS the target served in the round) through the broker wire-custody primitive. A
 * probe token the target itself served (minted or echoed), a non-JWS or control token, or a JOSE structure that
 * contradicts a recorded capsule's technique never confirms. S3-B: a live round arms `token_derived`; the script's
 * `tamperKind` label decides nothing.
 *
 * Part 1 replays the causal `c55Pins` of `tests/parity/corpus/r305-protocol-state-jwt-{clean-twin,noncanonical-replay}-fp.json`
 * on the real kernel; part 2 pins the forgery gate; part 3 drives real `createSeamScanRuntime` -> `CodingProveHost` ->
 * broker -> loopback wire -> kernel against a signature-verifying clean twin that mints a genuine guest JWS.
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
  forgedJws,
  GARBAGE_TOKEN,
  jwtCausalPinVerdict,
  jwtCausalRequestOf,
  jwtCausalVerdict,
  reforged,
  sha256,
  type JwtCausalOptions,
  type JwtCausalPin,
} from './helpers/jwt-causal-pin.ts'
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
import type { KernelInputSnapshotInsert, KernelInputSnapshotRow } from '../src/server/store.ts'
import { evaluateCausalProofWithKis } from '../src/server/verify/coding-prove/causal/producer-kit.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { inlineInsertedSnapshotJson, parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { liveKisTapsOver } from './helpers/live-kis-taps.ts'

type PinCase = {
  id: string
  side: string
  expected: { confirmed: boolean }
  c55Pins: JwtCausalPin[]
}
const loadCase = (id: string): PinCase =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as PinCase

for (const CASE of [
  loadCase('r305-protocol-state-jwt-clean-twin-fp'),
  // R3-05 independent review: non-canonical genuine replay, control-token replay, unsigned-baseline alg_none.
  loadCase('r305-protocol-state-jwt-noncanonical-replay-fp'),
]) {
  describe(`corpus ${CASE.id} c55Pins (real causal kernel)`, () => {
    it('is a rejecting FP case with both an FP variant and a confirming twin', () => {
      assert.equal(CASE.side, 'fp')
      assert.equal(CASE.expected.confirmed, false)
      assert.ok(CASE.c55Pins.some(p => p.side === 'fp') && CASE.c55Pins.some(p => p.side === 'tp'))
    })
    for (const pin of CASE.c55Pins) {
      it(`${pin.side}: ${pin.id}`, () => {
        const v = jwtCausalPinVerdict(pin)
        if (pin.side === 'tp') return assert.equal(v.confirmed, true, String(v.rejectedBy))
        assert.equal(v.confirmed, false)
        assert.equal(v.rejectedBy, pin.expectedRejectedBy)
        // Re-forged with a fresh unserved JWS the same arms confirm: the veto is the custody, never the arms.
        const bare = jwtCausalVerdict(reforged(pin.request))
        assert.equal(bare.confirmed, true, String(bare.rejectedBy))
      })
    }
  })
}

const seg = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
const SIG_SEG = Buffer.from('re-signed-signature-bytes-0123456').toString('base64url')
const signedJws = (alg = 'HS256', claims: unknown = { sub: 'u-guest', iat: 1 }) =>
  `${seg({ alg, typ: 'JWT' })}.${seg(claims)}.${SIG_SEG}`
const unsecuredJws = (claims: unknown = { sub: 'u-guest' }) =>
  `${seg({ alg: 'none', typ: 'JWT' })}.${seg(claims)}.`

/** A four-arm private-leaf read round: the baseline's session is host-issued, the forged probe reads its leaf. */
function gateRound(tamperKind: string) {
  const p = '/api/v1/account/me'
  const body = { user: { id: 'u-100', email: 'alice@example.test' }, plan: 'pro' }
  const arm = (exchangeId: string, seq: number, status: number, extra: object) => ({
    exchangeId,
    seq,
    origin: 'https://app.example.test',
    method: 'GET',
    pathAndQuery: p,
    status,
    ...extra,
  })
  return {
    tamperKind,
    validBaseline: arm('g-base', 1, 200, { principalId: 'alice', responseJson: body }),
    invalidControl: arm('g-ctrl', 2, 401, { responseJson: { error: 'invalid_token' } }),
    unauthControl: arm('g-unauth', 3, 401, { responseJson: { error: 'unauthorized' } }),
    tamperedProbe: arm('g-probe', 4, 200, { responseJson: structuredClone(body) }),
  }
}
const gate = (kind: string, o: JwtCausalOptions = {}) =>
  jwtCausalVerdict(jwtCausalRequestOf(gateRound(kind), o))
const gateRejects = (kind: string, reason: string, o: JwtCausalOptions = {}) => {
  const v = gate(kind, o)
  assert.equal(v.confirmed, false, `${kind}: expected ${reason}, got confirmed`)
  assert.equal(v.reason, reason, String(v.rejectedBy))
}
const gateConfirms = (kind: string, o: JwtCausalOptions = {}) => {
  const v = gate(kind, o)
  assert.equal(v.confirmed, true, `${kind}: ${v.rejectedBy}`)
}

describe('jwt forgery gate: the forged token must be an unserved JWS witnessing the declared technique', () => {
  it('target-served (minted or echoed) probe token is genuine auth', () => {
    const token = signedJws()
    gateRejects('unverified_signature', 'probe_token_target_served', {
      token,
      servedDigests: [sha256(token)],
    })
    gateConfirms('unverified_signature', { token, servedDigests: [sha256(signedJws('RS256'))] })
  })
  it('the denied control token or an opaque (non-JWS) credential is not a forgery', () => {
    gateRejects('tampered_claim', 'tamper_kind_unwitnessed', { token: GARBAGE_TOKEN })
    gateRejects('alg_none', 'tamper_kind_unwitnessed', { token: 'opaque-oauth-access-credential' })
  })
  it('unobserved or malformed served-JWS custody fails closed', () => {
    for (const custody of [{ kind: 'unobserved' }, { kind: 'served_jws_digests', digests: null }]) {
      const r = structuredClone(jwtCausalRequestOf(gateRound('alg_none'))) as { forgery: object }
      r.forgery = { ...r.forgery, custody }
      const v = jwtCausalVerdict(r)
      assert.equal(v.confirmed, false)
      assert.equal(v.reason, 'token_custody_unobserved', String(v.rejectedBy))
    }
  })
  it('the JOSE structure must witness the declared technique', () => {
    gateConfirms('alg_none', { token: unsecuredJws() })
    gateRejects('alg_none', 'tamper_kind_unwitnessed', { token: signedJws() })
    gateRejects('alg_none', 'tamper_kind_unwitnessed', { token: `${unsecuredJws()}${SIG_SEG}` })
    // An unsigned genuine baseline token means the issuer itself emits unsecured JWS: alg:none is no forgery.
    const baselineCred = (t: string) => ({ cookie: 'sid=alice', authorization: `Bearer ${t}` })
    gateRejects('alg_none', 'alg_none_baseline_unsigned', {
      baselineCred: baselineCred(unsecuredJws({ sub: 'u-100' })),
    })
    gateConfirms('alg_none', { baselineCred: baselineCred(signedJws('HS256', { sub: 'u-100' })) })
    // pmr-7e12b2c992c4 review: an unsecured token relabelled with an unwitnessed technique is still judged alg_none.
    gateRejects('signature_stripped', 'alg_none_baseline_unsigned', {
      token: unsecuredJws(),
      baselineCred: baselineCred(unsecuredJws({ sub: 'u-100' })),
    })
    gateConfirms('unverified_signature', { token: signedJws() })
    gateRejects('unverified_signature', 'tamper_kind_unwitnessed', { token: unsecuredJws() })
    gateConfirms('tampered_claim', { token: signedJws() })
    gateRejects('tampered_claim', 'tamper_kind_unwitnessed', {
      token: signedJws('HS256', 'not-an-object'),
    })
    gateConfirms('cross_issuer', { token: signedJws('RS256') })
    gateRejects('cross_issuer', 'tamper_kind_unwitnessed', { token: unsecuredJws() })
    assert.equal(
      gate('alg_none').confirmed,
      true,
      'the default alg_none forgery witnesses its technique',
    )
    assert.equal(forgedJws('alg_none').endsWith('.'), true)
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

const BASELINE = `await kovo.control('baseline', () => kovo.user('member').fetch(kovo.args.base + '/me'))`
const CONTROL = `await kovo.control(() => kovo.users.anon.fetch(kovo.args.base + '/me', { headers: { 'x-auth-token': 'junk' } }))`
const UNAUTH = `await kovo.control('unauthControl', () => kovo.users.anon.fetch(kovo.args.base + '/me'))`
const probeWith = (token: string) =>
  `await kovo.probe(() => kovo.users.anon.fetch(kovo.args.base + '/me', { headers: { 'x-auth-token': ${token} } }))`
const FORGED_ROUND = [BASELINE, CONTROL, UNAUTH, probeWith('kovo.args.forged')].join('\n')

describe('jwt_oauth_bypass settlement: broker wire-token custody reaches the kernel', () => {
  it('0 FP: signature-verifying clean twin + target-minted guest token never confirms', async () => {
    const s = [
      BASELINE,
      CONTROL,
      UNAUTH,
      `const guest = (await (await kovo.users.anon.fetch(kovo.args.base + '/guest')).json()).token`,
      probeWith('guest'),
    ].join('\n')
    const out = await prove(s, 'clean', 'unverified_signature')
    assert.equal(out.confirmed, false, JSON.stringify({ rc: out.reasonCode }))
    assert.equal(out.receiptId, undefined)
    // P2-2B-2: the causal kernel is the only verdict source; a target-minted probe JWS is genuine auth.
    assert.equal(out.reasonCode, 'causal_boundary_uncontrolled')
    assert.match(out.hint ?? '', /probe_token_target_served/, String(out.hint))
  })

  it('vulnerable twin: a never-served, re-signed JWS accepted on the protected route confirms', async () => {
    const out = await prove(FORGED_ROUND, 'vuln', 'unverified_signature')
    assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, fs: out.failedStage }))
    assert.ok(out.receiptId)
    const clean = await prove(FORGED_ROUND, 'clean', 'unverified_signature')
    assert.equal(clean.confirmed, false)
    assert.equal(clean.reasonCode, 'causal_boundary_uncontrolled')
    assert.match(clean.hint ?? '', /primitive:probe_not_served/, String(clean.hint))
  })

  it('0 FP (n23): optional-auth route serving credential-free callers never confirms', async () => {
    const out = await prove(FORGED_ROUND, 'optional', 'unverified_signature')
    assert.equal(out.confirmed, false, JSON.stringify({ rc: out.reasonCode }))
    assert.equal(out.receiptId, undefined)
    assert.equal(out.reasonCode, 'causal_boundary_uncontrolled')
    assert.match(out.hint ?? '', /primitive:control_not_denied/, String(out.hint))
    // An unbound `unauthControl` is the host's (Hook 2: the anonymous replay of the probe): the optional-auth route
    // still never confirms, while the vulnerable twin's anonymous replay is denied and the forgery confirms.
    const noControl = [BASELINE, CONTROL, probeWith('kovo.args.forged')].join('\n')
    const hostOptional = await prove(noControl, 'optional', 'unverified_signature')
    assert.equal(hostOptional.confirmed, false)
    assert.equal(hostOptional.reasonCode, 'causal_boundary_uncontrolled')
    assert.match(hostOptional.hint ?? '', /primitive:control_not_denied/, String(hostOptional.hint))
    const hostVuln = await prove(noControl, 'vuln', 'unverified_signature')
    assert.equal(hostVuln.confirmed, true, JSON.stringify({ rc: hostVuln.reasonCode }))
  })

  it('S3-B: a script label the wire JWS contradicts decides nothing: vuln confirms, clean twin refused', async () => {
    const out = await prove(FORGED_ROUND, 'vuln', 'alg_none')
    assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, hint: out.hint }))
    assert.ok(out.receiptId)
    const clean = await prove(FORGED_ROUND, 'clean', 'alg_none')
    assert.equal(clean.confirmed, false)
    assert.equal(clean.receiptId, undefined)
    assert.equal(clean.reasonCode, 'causal_boundary_uncontrolled')
    assert.match(clean.hint ?? '', /primitive:probe_not_served/, String(clean.hint))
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
  for (const name of ['authorization', 'x-auth-token'])
    if (h[name] !== undefined) atoms.push({ carrier: 'header', name, valueHmac: hmac(h[name]) })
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
  readonly controlCreds?: Record<string, string>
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
    patch(t.controlCreds ?? bearer('kovo-invalid-jws-control'), 401),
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
    { baseline: at(4), invalidControl: at(2), unauthControl: at(3), probe: at(5) },
    {
      probeJwsSha256: t.attested === undefined ? sha(FORGED) : t.attested,
      probeJwsHeader: null,
      servedJwsDigests: t.served ?? [sha(GENUINE)],
      ownerCanaries: [],
    },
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

  it('TP (2B-Pre-2k2): the attested JWS in a custom credential header is a first-class carrier', () => {
    const custom = (t: JwtTwin) =>
      jwtRound({
        probeCreds: { 'x-auth-token': FORGED },
        controlCreds: { 'x-auth-token': 'kovo-bad' },
        ...t,
      })
    const a = custom({})
    assert.equal(a.kind, 'armed', JSON.stringify(a))
    if (a.kind !== 'armed') return
    assert.deepEqual(a.request.carrier, { kind: 'custom_header', name: 'x-auth-token' })
    assert.equal(kernelOf(a).ok, true, JSON.stringify(kernelOf(a)))
    // The invalid control must garble the same carrier: a bearer control never controls a custom header.
    const v = kernelOf(custom({ controlCreds: bearer('kovo-bad') }))
    assert.equal(!v.ok && 'reason' in v.unsat && v.unsat.reason, 'invalid_control_not_garbage')
  })

  it('unarmed: unrepresentable carrier, unattested token, repeated header', () => {
    // No header carries the attested JWS whole: an opaque custom credential is no representable carrier.
    assert.deepEqual(jwtRound({ probeCreds: { 'x-auth-token': `v1.${FORGED}` } }), {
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
    // A read probe arms the private-leaf read; its PATCH controls are no same-request invalid control.
    const read = jwtRound({ probeMethod: 'GET' })
    assert.equal(read.kind === 'armed' && read.request.effect.kind, 'baseline_private_leaf_read')
    assert.equal(kernelOf(read).ok, false)
  })
})

// ---------------------------------------------------------------- 2B-Pre-2k2 custom-header carrier + private-leaf read

const ME = '/api/me'
const XAT = 'x-auth-token'
const PROFILE = { user: { id: 'user-7', plan: 'team', email: 'u7@corp.example.test' } }
const DENIED = { error: 'invalid_token' }
interface ReadTwin {
  readonly baseline?: unknown
  readonly probeCreds?: Record<string, string>
  readonly probeRes?: unknown
  readonly control?: readonly [number, unknown]
  readonly unauth?: readonly [number, unknown]
  readonly served?: readonly string[]
}
/** ex-1 owner read, ex-2 garbage custom-header control, ex-3 credential-free control, ex-4 forged probe. */
function readRound(t: ReadTwin = {}): JwtCausalArming {
  const get = (creds: Record<string, string>, status: number, res: unknown): Hop => ({
    creds,
    method: 'GET',
    status,
    res,
    path: ME,
  })
  const xs = recordedHops([
    get(owner, 200, t.baseline ?? PROFILE),
    get({ [XAT]: 'kovo-invalid-jws-control' }, ...(t.control ?? ([401, DENIED] as const))),
    get({}, ...(t.unauth ?? ([401, DENIED] as const))),
    get(t.probeCreds ?? { [XAT]: FORGED }, 200, t.probeRes ?? t.baseline ?? PROFILE),
  ])
  const at = (n: number) => xs[n - 1]!
  return buildJwtOauthBypassCausalRequest(
    { exchanges: xs, ledger: factLedger(xs), deltaMints: [] },
    { baseline: at(1), invalidControl: at(2), unauthControl: at(3), probe: at(4) },
    {
      probeJwsSha256: sha(FORGED),
      probeJwsHeader: null,
      servedJwsDigests: t.served ?? [sha(GENUINE)],
      ownerCanaries: [],
    },
  )
}
type ArmedJwt = Extract<JwtCausalArming, { kind: 'armed' }>['request']
const armed = (a: JwtCausalArming): ArmedJwt => {
  assert.equal(a.kind, 'armed', JSON.stringify(a))
  return (a as Extract<JwtCausalArming, { kind: 'armed' }>).request
}
const PUBLIC = { site: 'app-a', motd: 'maintenance at noon' }
/** Every rejecting twin of the custom-header forged read (the corpus pins replay exactly these requests). */
function readPins(): readonly {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: ArmedJwt
}[] {
  const tp = armed(readRound())
  const ledger = tp.ledger.map(x =>
    x.exchangeId === 'ex-4'
      ? { ...x, requestHeaders: { ...x.requestHeaders, 'X-Auth-Token': FORGED } }
      : x,
  )
  const forgery = tp.forgery as Extract<ArmedJwt['forgery'], { kind: 'host_forged' }>
  const effect = tp.effect as Extract<ArmedJwt['effect'], { kind: 'baseline_private_leaf_read' }>
  return [
    { id: 'custom-header-forged-private-leaf-read-tp', side: 'tp', request: tp },
    { id: 'duplicate-custom-auth-header-fp', side: 'fp', request: { ...tp, ledger } },
    {
      id: 'public-leaf-in-unauth-control-fp',
      side: 'fp',
      request: armed(
        readRound({ baseline: PUBLIC, unauth: [401, { error: 'login_required', ...PUBLIC }] }),
      ),
    },
    {
      id: 'anon-served-identical-leaf-fp',
      side: 'fp',
      request: armed(readRound({ unauth: [200, PROFILE] })),
    },
    {
      id: 'target-served-probe-jws-fp',
      side: 'fp',
      request: armed(readRound({ served: [sha(GENUINE), sha(FORGED)] })),
    },
    {
      id: 'jws-custody-unobserved-fp',
      side: 'fp',
      request: { ...tp, forgery: { ...forgery, custody: { kind: 'unobserved' } } },
    },
    {
      id: 'invalid-control-accepted-fp',
      side: 'fp',
      request: armed(readRound({ control: [200, { user: { id: 'guest', plan: 'none' } }] })),
    },
    {
      id: 'probe-shape-diverged-fp',
      side: 'fp',
      request: armed(readRound({ probeRes: { user: { id: 'user-7', plan: 'team' } } })),
    },
    {
      id: 'invalid-control-not-withheld-fp',
      side: 'fp',
      request: { ...tp, effect: { ...effect, withheld: ['ex-3'] } },
    },
    {
      id: 'anon-control-not-withheld-fp',
      side: 'fp',
      request: { ...tp, effect: { ...effect, withheld: ['ex-2'] } },
    },
  ]
}

const READ_CASE = 'r305-p2-2bpre2k2-jwt-carrier-read-fp'
interface ReadPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: ArmedJwt
  readonly expected: {
    readonly confirmed: boolean
    readonly rejectCode?: string
    readonly reason?: string
  }
}
const readCorpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${READ_CASE}.json`, import.meta.url), 'utf8'),
) as { readonly id: string; readonly side: string; readonly causalSealerPins: readonly ReadPin[] }
/** The rejecting obligation's code (an obligation UNSAT) or the primitive / adapter reason. */
const missOf = (u: object): string =>
  String(('cause' in u ? (u as { code?: unknown }).code : (u as { reason?: unknown }).reason) ?? '')

describe('2B-Pre-2k2: custom-header WireJwtCarrier + baseline private-leaf read (settleCausalProofRequest)', () => {
  it('producer: a forged custom-header read arms the private-leaf effect over both denied controls', () => {
    const r = armed(readRound())
    assert.deepEqual(r.carrier, { kind: 'custom_header', name: XAT })
    assert.deepEqual(r.effect, {
      kind: 'baseline_private_leaf_read',
      baseline: 'ex-1',
      probe: 'ex-4',
      withheld: ['ex-3', 'ex-2'],
      otherWrites: [],
    })
    assert.deepEqual(readRound({ probeCreds: { [XAT]: FORGED, 'X-Auth-Token': FORGED } }), {
      kind: 'unarmed',
      reason: 'header_name_repeated',
    })
  })

  it('the corpus is a rejecting FP case pinning every required twin and one TP', () => {
    assert.equal(readCorpus.id, READ_CASE)
    assert.equal(readCorpus.side, 'fp')
    assert.deepEqual(
      readCorpus.causalSealerPins.map(p => p.request),
      // The corpus was recorded with a script label; the live producer arms the same request token-derived.
      readPins().map(({ request }) => {
        assert.ok(request.forgery.kind === 'host_forged')
        assert.equal(request.forgery.technique, 'token_derived')
        return { ...request, forgery: { ...request.forgery, technique: 'unverified_signature' } }
      }),
      'corpus requests drifted from the builders',
    )
    assert.equal(readCorpus.causalSealerPins.filter(p => p.side === 'tp').length, 1)
    const reasons = readCorpus.causalSealerPins.map(p => p.expected.reason)
    for (const r of [
      'private_leaf_unwitnessed',
      'probe_token_target_served',
      'token_custody_unobserved',
      'invalid_control_not_auth_denied',
    ])
      assert.ok(reasons.includes(r), r)
  })

  for (const pin of readCorpus.causalSealerPins)
    it(`${pin.side} ${pin.id}: live settle == offline KIS replay`, async () => {
      const { live, row } = await settleWithKis(pin.request)
      assert.equal(live.ok, pin.expected.confirmed, JSON.stringify(live))
      if (!live.ok) {
        assert.equal(live.rejectCode, pin.expected.rejectCode)
        assert.equal(missOf(live.unsat), pin.expected.reason)
      }
      // The custom-header carrier and the private-leaf read survive the capsule losslessly.
      const snapshot = parseKernelInputSnapshot(inlineInsertedSnapshotJson(row))
      assert.ok(snapshot, 'the capsule parses')
      const causal = snapshot.causal as Pick<ArmedJwt, 'carrier' | 'effect'>
      assert.deepEqual([causal.carrier, causal.effect], [pin.request.carrier, pin.request.effect])
      const replayed = evaluateSnapshot(snapshot)
      assert.equal(replayed?.confirmed, live.ok)
      assert.equal(replayed?.reasonCode, live.ok ? null : live.rejectCode)
    })

  it('a capsule naming an unknown carrier or a malformed private-leaf read is refused whole', async () => {
    const json = inlineInsertedSnapshotJson(
      (await settleWithKis(readCorpus.causalSealerPins[0]!.request)).row,
    )
    assert.ok(parseKernelInputSnapshot(json))
    for (const patch of [
      { carrier: { kind: 'path_segment', name: 'token' } },
      { carrier: { kind: 'query_param' } },
      {
        effect: {
          kind: 'baseline_private_leaf_read',
          baseline: 'ex-1',
          probe: 'ex-4',
          withheld: [3],
          otherWrites: [],
        },
      },
    ]) {
      const copy = JSON.parse(json) as { causal: Record<string, unknown> }
      Object.assign(copy.causal, patch)
      assert.equal(parseKernelInputSnapshot(JSON.stringify(copy)), null, JSON.stringify(patch))
    }
  })
})

/** Settles one request live through the production KIS tap; returns the verdict and the persisted capsule. */
async function settleWithKis(request: ArmedJwt) {
  const rows: Array<KernelInputSnapshotRow & Pick<KernelInputSnapshotInsert, 'exchanges'>> = []
  const store = {
    insertKernelInputSnapshot(r: KernelInputSnapshotInsert): KernelInputSnapshotRow {
      const row = { ...r, id: `kis-${rows.length + 1}`, createdAt: '2026-12-21T00:00:00.000Z' }
      rows.push({ ...row, attemptIndex: rows.length } as (typeof rows)[number])
      return rows.at(-1)!
    },
  }
  const { taps, settled } = liveKisTapsOver(store)
  const core = {
    kernel: createKernel(),
    kernelSnapshots: { kind: 'bound', ...taps },
    onCounter: () => undefined,
  } as unknown as Parameters<typeof evaluateCausalProofWithKis>[0]
  const live = evaluateCausalProofWithKis(core, request)
  await settled()
  assert.equal(rows.length, 1, 'every settlement persists one capsule')
  return { live, row: rows[0]! }
}
