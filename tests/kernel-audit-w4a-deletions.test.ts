/**
 * @kernel
 * KERNEL-AUDIT-WIDE W0-A1: what stays true after the dead `stream_wire_event` and `policy_toggle_diff` families are gone.
 *  - DEL-15: the forgery gate alone refuses a write forged with an unsecured JWS, whatever technique labels it, and a
 *    signed forgery on the same round still confirms;
 *  - DEL-02: `isCreditedForbidden` reads a wire `403` and nothing else;
 *  - DEL-01 / DEL-02: a recorded request of a retired family or control never parses and never confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import {
  isCreditedForbidden,
  projectFactEvidence,
} from '../src/server/kernel/support/typed-outcome.ts'
import { isKisCausalCapsule } from '../src/server/verify/replay/kis-causal-capsule.ts'

const kernel = createKernel()
type Jwt = Extract<CausalProofRequest, { readonly family: 'jwt_oauth_bypass' }>
interface Pinned {
  readonly id: string
  readonly request: CausalProofRequest
}
function pinned(caseId: string, pinId: string): CausalProofRequest {
  const url = new URL(`./parity/corpus/${caseId}.json`, import.meta.url)
  const { causalSealerPins } = JSON.parse(readFileSync(url, 'utf8')) as {
    readonly causalSealerPins: readonly Pinned[]
  }
  const pin = causalSealerPins.find(p => p.id === pinId)
  assert.ok(pin, pinId)
  return pin.request
}
function verdictOf(req: CausalProofRequest): string {
  const r = kernel.evaluateCausalProof(req)
  if (r.ok) return 'confirmed'
  return 'reason' in r.unsat ? r.unsat.reason : r.unsat.code
}

describe('DEL-15: one gate refuses an unsecured JWS on a write', () => {
  const signed = pinned('a2102-s3b-jwt-forged-jws-fp', 's3b-signed-write-tp') as Jwt
  assert.ok(signed.forgery.kind === 'host_forged')
  const { forgery } = signed
  const seg = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
  const unsecured = `${seg({ alg: 'none', typ: 'JWT' })}.${forgery.token.split('.')[1]}.`
  /** The pinned round with `token` forged in place of its own, on every sealed plane that carried it. */
  const forgedWith = (token: string, technique: typeof forgery.technique): Jwt => {
    const round = JSON.parse(JSON.stringify(signed).replaceAll(forgery.token, token)) as Jwt
    return { ...round, forgery: { ...forgery, token, technique } } as Jwt
  }

  test('TP: the signed forgery of the same write confirms', () => {
    assert.equal(verdictOf(signed), 'confirmed')
    assert.equal(verdictOf(forgedWith(forgery.token, 'alg_confusion')), 'confirmed')
  })
  for (const technique of [
    'token_derived',
    'alg_none',
    'alg_confusion',
    'signature_stripped',
  ] as const)
    test(`FP: an unsecured token labelled ${technique} is refused`, () => {
      assert.equal(verdictOf(forgedWith(unsecured, technique)), 'alg_none_baseline_uncited')
    })
  test('FP: a signed token labelled alg_none is refused', () => {
    assert.equal(verdictOf(forgedWith(forgery.token, 'alg_none')), 'tamper_kind_unwitnessed')
  })
})

describe('DEL-02: isCreditedForbidden', () => {
  const JSON_HDR = { 'content-type': 'application/json' }
  const readsForbidden = (
    status: number,
    responseBody = '{"error":"denied"}',
    responseHeaders: Record<string, string> = JSON_HDR,
  ): boolean => {
    const { exchanges } = buildEvidenceFactGraph({
      exchanges: [
        {
          ...{ exchangeId: 'ex-1', seq: 1, origin: 'https://app.example.test' },
          ...{ method: 'GET', pathAndQuery: '/api/notes/n-1', requestHeaders: {} },
          ...{ status, responseHeaders, responseBody },
        },
      ],
    })
    const p = projectFactEvidence(exchanges, sealLiveEvidenceView)
    const arm = p?.arm(exchanges[0]!)
    assert.ok(p && arm)
    return isCreditedForbidden(p, arm)
  }

  test('a wire 403 is a credited denial', () => assert.equal(readsForbidden(403), true))
  test('no other answer is one', () => {
    for (const status of [200, 204, 400, 401, 404, 409, 500])
      assert.equal(readsForbidden(status), false, String(status))
    assert.equal(readsForbidden(302, '', { location: '/login' }), false, 'a login redirect')
    const envelope = '{"errors":[{"message":"Forbidden","extensions":{"code":"FORBIDDEN"}}]}'
    assert.equal(readsForbidden(200, envelope), false, 'an error envelope under a 200')
  })
})

describe('DEL-01 / DEL-02: retired shapes fail closed', () => {
  const rbac = pinned(
    'r305-qa-36471066e-sealer-integrity-and-spans-fp',
    'sealer-intra-rbac-sealed-tp',
  )
  const retired = {
    stream_wire_event: { ...rbac, family: 'stream_wire_event', kind: 'async_poll' },
    policy_toggle_diff: { ...rbac, control: { kind: 'policy_toggle_diff', toggle: {} } },
  }
  test('the unchanged request parses and confirms', () => {
    assert.equal(isKisCausalCapsule(rbac), true)
    assert.equal(verdictOf(rbac), 'confirmed')
  })
  for (const [name, request] of Object.entries(retired))
    test(`${name}: no capsule parses, and the kernel throws instead of settling`, () => {
      assert.equal(isKisCausalCapsule(request), false)
      assert.throws(
        () => kernel.evaluateCausalProof(request as unknown as CausalProofRequest),
        TypeError,
      )
    })
})
