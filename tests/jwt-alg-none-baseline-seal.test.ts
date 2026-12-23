/**
 * `alg_none` baseline seal (@kernel; Rung-1, <3s, $0, zero internal mocks): an unsecured forged JWS confirms only
 * against a genuine baseline whose credential in the carrier is a fully witnessed signed JWS, or a host-issued session
 * that the sealed broker wire-auth custody attests carried nothing in that carrier. A missing, unattested, scrubbed,
 * redacted, opaque or already-unsigned baseline fails closed (`jwt-forgery-gate.ts` `baselineSignedGap`). Every verdict
 * runs the real kernel (`createKernel().evaluateCausalProof` -> `adaptJwtOauthBypass` -> `jwtForgeryGate`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  jwtCausalRequestOf,
  jwtCausalVerdict,
  type JwtCausalOptions,
} from './helpers/jwt-causal-pin.ts'

const seg = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
const SIG_SEG = Buffer.from('genuine-issuer-signature-bytes-01').toString('base64url')
const signedJws = (alg: string) => `${seg({ alg, typ: 'JWT' })}.${seg({ sub: 'u-100' })}.${SIG_SEG}`
const unsecuredJws = (sub = 'u-guest') => `${seg({ alg: 'none', typ: 'JWT' })}.${seg({ sub })}.`

/** A four-arm private-leaf read: genuine baseline, garbage-bearer control, credential-free control, forged probe. */
function round(tamperKind: string) {
  const body = { user: { id: 'u-100', email: 'alice@example.test' }, plan: 'pro' }
  const arm = (exchangeId: string, seq: number, status: number, extra: object) => ({
    exchangeId,
    seq,
    origin: 'https://app.example.test',
    method: 'GET',
    pathAndQuery: '/api/v1/account/me',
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

type Ledger = Array<{
  exchangeId: string
  requestHeaders: Record<string, string>
  wireAuthCustody: unknown
}>
type Req = { ledger: Ledger; effect: { baseline: string } }

const request = (kind: string, o: JwtCausalOptions, edit: (r: Req) => void = () => {}) => {
  const r = structuredClone(jwtCausalRequestOf(round(kind), o)) as unknown as Req
  edit(r)
  return r
}
const baselineOf = (r: Req) => r.ledger.find(e => e.exchangeId === 'g-base')!
const bearer = (t: string) => ({ cookie: 'sid=alice', authorization: `Bearer ${t}` })

const confirms = (r: Req) => {
  const v = jwtCausalVerdict(r)
  assert.equal(v.confirmed, true, String(v.rejectedBy))
}
const rejects = (r: Req, reason?: string) => {
  const v = jwtCausalVerdict(r)
  assert.equal(v.confirmed, false, `expected a refusal (${reason ?? 'any'}), got confirmed`)
  if (reason !== undefined) assert.equal(v.reason, reason, String(v.rejectedBy))
}

describe('alg_none baseline seal: TP preserved', () => {
  it('a signed genuine baseline bearer JWS (HS256 / RS256) vs an accepted unsecured probe confirms', () => {
    confirms(
      request('alg_none', { token: unsecuredJws(), baselineCred: bearer(signedJws('HS256')) }),
    )
    confirms(
      request('alg_none', { token: unsecuredJws(), baselineCred: bearer(signedJws('RS256')) }),
    )
  })
  it('a host-issued session baseline the sealed custody attests carried no bearer confirms', () => {
    confirms(request('alg_none', { token: unsecuredJws() }))
  })
})

describe('alg_none baseline seal: FP fails closed', () => {
  it('a missing baseline (an unsealed or absent cited arm) never confirms', () => {
    rejects(
      request('alg_none', {}, r => (r.effect.baseline = 'g-missing')),
      'arm_uncited',
    )
    rejects(
      request('alg_none', {}, r => {
        r.ledger = r.ledger.filter(e => e.exchangeId !== 'g-base')
      }),
    )
  })
  it('an absent baseline bearer with unattested custody never confirms (the evaluator refuses it first)', () => {
    const unprojected = { kind: 'unprojected', reason: 'broker_unprojected' }
    rejects(
      request('alg_none', {}, r => (baselineOf(r).wireAuthCustody = unprojected)),
      'baseline_not_host_issued',
    )
  })
  it('a scrubbed baseline bearer (custody atom, no header) is unattested', () => {
    const scrubbed = request('alg_none', { baselineCred: bearer(signedJws('HS256')) }, r => {
      const b = baselineOf(r)
      b.requestHeaders = Object.fromEntries(
        Object.entries(b.requestHeaders).filter(([k]) => k.toLowerCase() !== 'authorization'),
      )
    })
    rejects(scrubbed, 'alg_none_baseline_unattested')
  })
  it('a redacted, opaque or non-bearer baseline credential in the carrier is unwitnessed', () => {
    for (const authorization of [
      'Bearer [REDACTED]',
      'Bearer ***',
      'Bearer opaque-session-ref',
      'Basic YWxpY2U6cHc=',
    ]) {
      rejects(
        request('alg_none', { baselineCred: { cookie: 'sid=alice', authorization } }),
        'alg_none_baseline_unwitnessed',
      )
    }
    // A non-canonical (re-padded) signature segment is never read as signed.
    const padded = `${signedJws('HS256')}==`
    rejects(request('alg_none', { baselineCred: bearer(padded) }), 'alg_none_baseline_unsigned')
  })
  it('an already-unsigned baseline JWS makes alg:none the app scheme', () => {
    rejects(
      request('alg_none', { baselineCred: bearer(unsecuredJws('u-100')) }),
      'alg_none_baseline_unsigned',
    )
  })
  it('a relabelled unsecured forgery is held to the same baseline seal', () => {
    for (const kind of ['signature_stripped', 'alg_confusion']) {
      rejects(
        request(kind, {
          token: unsecuredJws(),
          baselineCred: { cookie: 'sid=alice', authorization: 'Bearer [REDACTED]' },
        }),
        'alg_none_baseline_unwitnessed',
      )
    }
  })
})

type CorpusPin = {
  id: string
  side: 'tp' | 'fp'
  request: unknown
  expected: { confirmed: boolean; rejectCode?: string; reason?: string }
}
const CASE = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-jwt-alg-none-missing-or-unparsed-baseline-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { side: string; expected: { confirmed: boolean }; causalSealerPins: CorpusPin[] }

describe('corpus r305-jwt-alg-none-missing-or-unparsed-baseline-fp (real causal kernel)', () => {
  it('is a rejecting FP case pinning both sides', () => {
    assert.equal(CASE.side, 'fp')
    assert.equal(CASE.expected.confirmed, false)
    assert.ok(CASE.causalSealerPins.some(p => p.side === 'tp'))
    assert.ok(CASE.causalSealerPins.some(p => p.side === 'fp'))
  })
  for (const pin of CASE.causalSealerPins) {
    it(`${pin.side}: ${pin.id}`, () => {
      const v = jwtCausalVerdict(pin.request)
      assert.equal(v.confirmed, pin.expected.confirmed, String(v.rejectedBy))
      if (pin.side === 'fp')
        assert.equal(v.rejectedBy, `${pin.expected.rejectCode}:${pin.expected.reason}`)
    })
  }
})
