/**
 * @kernel
 * C104a W1: the authn `credential_custody` entitlement is re-derived from the probe's sealed broker wire-auth custody
 * (`kernel/causal/credential-custody.ts`), never an adapter's self-certified label. Replays the R3-05 corpus case's
 * `causalSealerPins` through the facade (`kernel.evaluateCausalProof`): the custody-attested revoked grant and the
 * unbound forged bearer confirm; an unattested ledger, a replayed G0 the host never issued, G0's effect arm on a
 * re-minted session, and a "forged" bearer that is the vault's own credential all reject.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { CausalRejectCode } from '../src/server/kernel/causal/evaluator.ts'
import { createKernel } from '../src/server/kernel/index.ts'

const kernel = createKernel()
const CASE = 'r305-c104a-w1-credential-custody-fp'
const FORBIDDEN_CASE = 'r305-c104a-w1-revoked-grant-forbidden-effect-fp'

interface CustodyCorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly causalSealerPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly request: CausalProofRequest
    readonly expected: {
      readonly confirmed: boolean
      readonly rejectCode?: CausalRejectCode
      readonly reason?: string
    }
  }[]
}

const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as CustodyCorpusCase

/** The rejecting obligation's code (an obligation UNSAT) or the primitive / adapter reason. */
const missOf = (u: object): string =>
  'cause' in u
    ? String((u as { readonly code?: unknown }).code)
    : String((u as { readonly reason?: unknown }).reason)

describe('C104a W1: authn credential custody is derived from sealed broker wire custody', () => {
  test('the corpus case is a rejecting FP pin covering the custody judge and both authn adapters', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    for (const f of [
      'src/server/kernel/causal/credential-custody.ts',
      'src/server/kernel/causal/adapters/auth-lifecycle-causal-adapter.ts',
    ])
      assert.ok(corpus.covers.files.includes(f), f)
    assert.ok(corpus.causalSealerPins.some(p => p.side === 'tp'))
    assert.deepEqual(
      corpus.causalSealerPins.filter(p => p.side === 'fp').map(p => p.expected.reason),
      [
        'probe_credential_unattested',
        'revoked_credential_not_host_issued',
        'effect_witness_unbound',
        'probe_credential_host_issued',
      ],
    )
  })

  for (const pin of corpus.causalSealerPins)
    test(`${pin.side} ${pin.id}`, () => {
      const r = kernel.evaluateCausalProof(pin.request)
      assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r))
      if (r.ok) return
      assert.equal(r.rejectCode, pin.expected.rejectCode)
      assert.equal(missOf(r.unsat), pin.expected.reason)
    })

  // R3-05 review: G0's effect arm refused `forbidden` (resource authz) never witnesses a revoked grant.
  const forbidden = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${FORBIDDEN_CASE}.json`, import.meta.url), 'utf8'),
  ) as CustodyCorpusCase
  test('the forbidden-effect review case is a rejecting FP pin over the custody judge', () => {
    assert.equal(forbidden.side, 'fp')
    assert.equal(forbidden.expected.confirmed, false)
    assert.ok(forbidden.covers.files.includes('src/server/kernel/causal/credential-custody.ts'))
    assert.deepEqual(
      forbidden.causalSealerPins.map(p => p.expected.reason ?? p.side),
      ['tp', 'revocation_effect_authz_only'],
    )
  })
  for (const pin of forbidden.causalSealerPins)
    test(`${FORBIDDEN_CASE} ${pin.side} ${pin.id}`, () => {
      const r = kernel.evaluateCausalProof(pin.request)
      assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r))
      if (r.ok) return
      assert.equal(r.rejectCode, pin.expected.rejectCode)
      assert.equal(missOf(r.unsat), pin.expected.reason)
    })

  test('replayable: the same request always yields the same frozen verdict', () => {
    for (const pin of corpus.causalSealerPins)
      assert.deepEqual(
        kernel.evaluateCausalProof(pin.request),
        kernel.evaluateCausalProof(pin.request),
      )
  })
})
