/**
 * P2-2B-Pre-2k: the three remaining legacy `protocol-state-jwt.ts` tamper kinds (`unverified_signature`,
 * `cross_issuer`, `tampered_claim`) settle through `adaptJwtOauthBypass` as host-forged techniques. Each kind has a
 * positive parity case and rejecting clean-twin pins: the legacy `witnessesKind` JOSE structure (a signed JWS; a
 * JSON-object claims set for claim / issuer tampers; canonical, unambiguous segments), the 2A-6 seals
 * (`servedJwsDigests` custody, `invalidControl` denial / binding / garbage, `repeatsHeaderName` at the facade), and a
 * target that rejects the forged token (no effect, never a confirm).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  adaptJwtOauthBypass,
  type JwtOauthBypassEvidence,
  type LegacyJwtTamperKind,
} from '../src/server/kernel/causal/adapters/auth-lifecycle-causal-adapter.ts'
import type { CausalAdapterEvaluation } from '../src/server/kernel/causal/adapters/non-authz-causal-adapter.ts'
import type { CausalEffect, CausalRejectCode } from '../src/server/kernel/causal/evaluator.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
const POLL = '/api/polls/p-7'
const DOSE = 3
const GARBAGE = 'Bearer kovo-invalid-jws-control'
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Forged = Extract<JwtOauthBypassEvidence['forgery'], { kind: 'host_forged' }>

const b64u = (v: unknown) =>
  Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url')
const sha = (t: string) => createHash('sha256').update(t).digest('hex')
const SIG = Buffer.from('forged-signature-bytes-0123456789').toString('base64url')
const jws = (header: unknown, claims: unknown, sig = SIG) =>
  `${b64u(header)}.${b64u(claims)}.${sig}`
const HS = { alg: 'HS256', typ: 'JWT' }
const CLAIMS = { sub: 'u-v', iss: 'https://idp-b.example.test', role: 'admin' }
const KINDS: readonly LegacyJwtTamperKind[] = [
  'unverified_signature',
  'cross_issuer',
  'tampered_claim',
]

const plane = (extra: Record<string, string> = {}): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  ...extra,
})
const jsonRes = (status: number, body: unknown) => ({
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
})
const vote = (headers: Record<string, string>, status: number): Raw => ({
  method: 'POST',
  pathAndQuery: `${POLL}/vote`,
  requestHeaders: { ...headers, 'content-type': 'application/json' },
  requestBody: '{}',
  ...jsonRes(status, status === 200 ? { ok: true } : { error: 'denied' }),
})
const tally = (count: number): Raw => ({
  method: 'GET',
  pathAndQuery: POLL,
  requestHeaders: plane({ cookie: 'sid=owner' }),
  ...jsonRes(200, { id: 'p-7', votes: { count } }),
})

/** Broker wire-auth custody: each cookie pair / `authorization` header is one HMAC atom; `sid` binds its persona. */
function brokerCustody(r: Raw): Raw {
  const h = r.requestHeaders ?? {}
  const hmac = (v: string) => `hmac-${v}` as WireBindingHmac
  const cookies = (h['cookie'] ?? '')
    .split(';')
    .map(c => c.trim())
    .filter(c => c !== '')
    .map(c => [c.slice(0, c.indexOf('=')), c.slice(c.indexOf('=') + 1)] as const)
  const atoms: WireCredentialAtom[] = cookies.map(([name, v]) => ({
    carrier: 'cookie',
    name,
    valueHmac: hmac(v),
  }))
  if (h['authorization'] !== undefined)
    atoms.push({ carrier: 'header', name: 'authorization', valueHmac: hmac(h['authorization']) })
  const sid = cookies.find(([name]) => name === 'sid')?.[1]
  const custody: HostWireAuthCustody = {
    wireCredentialAtoms: atoms,
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding:
      sid === undefined
        ? { kind: 'unbound' }
        : { kind: 'persona', personaHandle: sid, atomHmacs: [hmac(sid)] },
  }
  return { ...r, wireAuthCustody: { kind: 'projected', custody } }
}
const ledgerOf = (raws: readonly Raw[]) =>
  raws.map((r, i) => ({
    origin: ORIGIN,
    ...brokerCustody(r),
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
  }))

/** Anonymous vote denied (ex-1), owner tally (ex-2), `DOSE` forged votes, owner tally, the invalid control (last). */
function rows(token: string, o: { invalid?: Raw; probeStatus?: number } = {}): Raw[] {
  const accepted = (o.probeStatus ?? 200) === 200
  return [
    vote(plane(), 401),
    tally(10),
    ...Array.from({ length: DOSE }, () =>
      vote(plane({ authorization: `Bearer ${token}` }), o.probeStatus ?? 200),
    ),
    tally(accepted ? 10 + DOSE : 10),
    o.invalid ?? vote(plane({ authorization: GARBAGE }), 401),
  ]
}

function jwt(
  technique: LegacyJwtTamperKind,
  token = jws(HS, CLAIMS),
  o: { invalid?: Raw; probeStatus?: number } = {},
) {
  const facts = buildEvidenceFactGraph({ exchanges: ledgerOf(rows(token, o)) }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arms = facts.map(f => {
    const a = p.arm(f)
    assert.ok(a)
    return a
  })
  const effect: CausalEffect = {
    kind: 'count_dose',
    witness: {
      baseline: arms[1]!,
      readback: arms[2 + DOSE]!,
      doses: facts.slice(2, 2 + DOSE).map(f => f.exchangeId),
      otherWrites: [],
      magnitude: { kind: 'host_randomized', dose: DOSE, lo: 1, hi: 16 },
      counter: ['votes', 'count'],
      direction: 'increase',
    },
  }
  const forgery: Forged = {
    kind: 'host_forged',
    technique,
    token,
    custody: { kind: 'served_jws_digests', digests: [sha(jws(HS, { sub: 'u-genuine' }))] },
    invalidControl: facts[facts.length - 1]!.exchangeId,
  }
  const e: JwtOauthBypassEvidence = {
    family: 'jwt_oauth_bypass',
    probe: arms[2]!,
    baseline: arms[1]!,
    carrier: { kind: 'authorization_bearer' },
    forgery,
    control: { kind: 'anon_denied', ctrl: arms[0]! },
    effect,
    premises: [],
  }
  return { p, e, forgery, run: () => adaptJwtOauthBypass(e, p) }
}

function rejected(r: CausalAdapterEvaluation, code: CausalRejectCode, reason: string): void {
  assert.ok(!r.ok, `expected a reject, got ${JSON.stringify(r)}`)
  assert.equal(r.confirmed, false)
  assert.equal(r.rejectCode, code, JSON.stringify(r.unsat))
  const u = r.unsat
  const why =
    'kind' in u && (u.kind === 'adapter' || u.kind === 'primitive') ? u.reason : String(u.code)
  assert.equal(why, reason, JSON.stringify(u))
}
const unwitnessed = (r: CausalAdapterEvaluation) =>
  rejected(r, 'causal_boundary_uncontrolled', 'tamper_kind_unwitnessed')

for (const kind of KINDS) {
  describe(`P2-2B-Pre-2k jwt_oauth_bypass ${kind}: legacy tamper-kind parity`, () => {
    test('TP: a signed, unserved forged JWS is accepted; a garbage bearer is auth-denied', () => {
      const r = jwt(kind).run()
      assert.ok(r.ok, JSON.stringify(r))
    })

    test('FP clean twin: the target rejects the forged JWS (no counted effect)', () => {
      const r = jwt(kind, jws(HS, CLAIMS), { probeStatus: 401 }).run()
      rejected(r, 'causal_boundary_uncontrolled', 'probe_not_served')
    })

    test('FP witnessesKind: an unsecured, unsigned, or malformed token witnesses no signed tamper', () => {
      const tokens = [
        jws({ alg: 'none' }, CLAIMS),
        jws({ alg: ' NONE ' }, CLAIMS),
        jws(HS, CLAIMS, ''),
        jws({ typ: 'JWT' }, CLAIMS),
        jws({ alg: '' }, CLAIMS),
        jws(['HS256'], CLAIMS),
        `${b64u('not json')}.${b64u(CLAIMS)}.${SIG}`,
        `${b64u(HS)}.${b64u(CLAIMS)}`,
        `${b64u(HS)}.${b64u(CLAIMS)}.${SIG}.extra`,
        // Non-canonical base64url (padding / a non-alphabet byte): the decoded bytes are not the wire segment.
        `${Buffer.from(JSON.stringify(HS)).toString('base64')}=.${b64u(CLAIMS)}.${SIG}`,
        `${b64u(HS)}.${b64u(CLAIMS)}.${SIG}*`,
        // A repeated `alg` member: last-wins `JSON.parse` reads HS256, a first-wins verifier reads `none`.
        `${b64u('{"alg":"none","alg":"HS256"}')}.${b64u(CLAIMS)}.${SIG}`,
      ]
      for (const t of tokens) unwitnessed(jwt(kind, t).run())
    })

    test('FP jwtTokenCustodyGap: a target-served JWS or unobserved custody', () => {
      const { e, p, forgery } = jwt(kind)
      const run = (custody: Forged['custody']) =>
        adaptJwtOauthBypass({ ...e, forgery: { ...forgery, custody } }, p)
      rejected(
        run({ kind: 'served_jws_digests', digests: [sha(forgery.token).toUpperCase()] }),
        'causal_boundary_uncontrolled',
        'probe_token_target_served',
      )
      rejected(
        run({ kind: 'unobserved' }),
        'causal_boundary_uncontrolled',
        'token_custody_unobserved',
      )
    })

    test('FP invalidControl: served (open endpoint), not garbage, unbound, or unsealed', () => {
      const token = jws(HS, CLAIMS)
      const open = jwt(kind, token, { invalid: vote(plane({ authorization: GARBAGE }), 200) })
      rejected(open.run(), 'causal_boundary_uncontrolled', 'invalid_control_not_auth_denied')
      const echo = jwt(kind, token, {
        invalid: vote(plane({ authorization: `Bearer ${token}x` }), 401),
      })
      rejected(echo.run(), 'causal_boundary_uncontrolled', 'invalid_control_not_garbage')
      const elsewhere = jwt(kind, token, {
        invalid: { ...vote(plane({ authorization: GARBAGE }), 401), pathAndQuery: '/api/admin' },
      })
      rejected(elsewhere.run(), 'causal_boundary_uncontrolled', 'invalid_control_unbound')
      const { e, p, forgery } = jwt(kind, token)
      const self = { ...e, forgery: { ...forgery, invalidControl: e.probe.fact.exchangeId } }
      rejected(adaptJwtOauthBypass(self, p), 'causal_spec_malformed', 'invalid_control_unsealed')
    })

    test('FP model_supplied: a token the host did not forge never confirms', () => {
      const { e, p } = jwt(kind)
      rejected(
        adaptJwtOauthBypass({ ...e, forgery: { kind: 'model_supplied' } }, p),
        'causal_boundary_uncontrolled',
        'jwt_not_host_forged',
      )
    })

    test('FP repeatsHeaderName: a case-folded duplicate probe header fails graph integrity', () => {
      const { forgery } = jwt(kind)
      const req: CausalProofRequest = {
        family: 'jwt_oauth_bypass',
        ledger: ledgerOf(rows(forgery.token)),
        premises: [],
        probe: 'ex-3',
        baseline: 'ex-2',
        carrier: { kind: 'authorization_bearer' },
        forgery: { ...forgery, invalidControl: 'ex-7' },
        control: { kind: 'anon_denied', ctrl: 'ex-1' },
        effect: {
          kind: 'count_dose',
          witness: {
            baseline: 'ex-2',
            readback: 'ex-6',
            doses: ['ex-3', 'ex-4', 'ex-5'],
            otherWrites: [],
            magnitude: { kind: 'host_randomized', dose: DOSE, lo: 1, hi: 16 },
            counter: ['votes', 'count'],
            direction: 'increase',
          },
        },
      }
      const kernel = createKernel()
      const ok = kernel.evaluateCausalProof(req)
      assert.equal(ok.ok, true, JSON.stringify(ok))
      const ledger = req.ledger.map(row =>
        row.exchangeId === 'ex-3'
          ? { ...row, requestHeaders: { ...row.requestHeaders, 'x-mode': 'a', 'X-Mode': 'b' } }
          : row,
      )
      const r = kernel.evaluateCausalProof({ ...req, ledger })
      assert.ok(!r.ok)
      assert.equal(r.rejectCode, 'causal_spec_malformed')
      assert.ok(
        'reason' in r.unsat && r.unsat.reason === 'ledger_unsealed',
        JSON.stringify(r.unsat),
      )
    })
  })
}

describe('P2-2B-Pre-2k jwt_oauth_bypass: claim-bearing kinds need a JSON-object claims set', () => {
  const tokens = [
    `${b64u(HS)}.${b64u('opaque-claims')}.${SIG}`,
    jws(HS, ['sub', 'u-v']),
    `${b64u(HS)}.${b64u('{"sub":"u-v","sub":"u-admin"}')}.${SIG}`,
    `${b64u(HS)}..${SIG}`,
  ]
  for (const kind of ['cross_issuer', 'tampered_claim'] as const)
    test(`FP ${kind}: opaque, array, repeated-key, or empty claims`, () => {
      for (const t of tokens) unwitnessed(jwt(kind, t).run())
    })

  test('TP unverified_signature: a signed JWS needs no claims object (legacy parity)', () => {
    const r = jwt('unverified_signature', `${b64u(HS)}.${b64u('opaque-claims')}.${SIG}`).run()
    assert.ok(r.ok, JSON.stringify(r))
  })
})
