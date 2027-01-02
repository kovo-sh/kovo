// @kernel
/**
 * C84-W2 outcome sweep D: `anti_abuse_parity`, `economic_conservation`, `header_contract` (CORS credentialed read) and
 * `sca_corroborated_cve` classify exchanges through `TypedOutcome` (`foldStatus` wire classes, `foldSealedOutcome`
 * sealed readings) instead of raw HTTP status literals.
 *
 * The rejecting corpus case `r305-c84-w2-outcome-d-fp` carries the FP variants (each confirmed before the sweep) and the
 * confirming clean twins; this file is its `c84Pins` runner. The `sca_corroborated_cve` and `anti_abuse_parity`
 * (FP41B-ANTI-ABUSE: a) evaluators are deleted since: their pins, and the burst / control status rows at the end, assert
 * that no kernel path confirms them.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import type { AntiAbuseExchange } from '../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { assertAntiAbuseUnconfirmable } from './helpers/anti-abuse-negative-control.ts'
import { assertScaCaseUnconfirmable } from './helpers/unregistered-sca-pointer.ts'

const CASE_ID = 'r305-c84-w2-outcome-d-fp'
const KERNEL_FILES = [
  'src/server/kernel/oracles/anti-abuse-parity.ts',
  'src/server/kernel/oracles/conservation.ts',
  'src/server/kernel/oracles/header-contract.ts',
  'src/server/kernel/oracles/sca-corroborated-cve.ts',
]

interface Expected {
  readonly confirmed: boolean
  readonly rejectedBy: string | null
  readonly subRule?: string
}
interface CustodySpec {
  readonly attestedPrincipalValues: readonly string[]
  readonly authLifecycleNamespaces: readonly string[]
  readonly verifiedLoginTargets: readonly { origin: string; method: string; path: string }[]
  readonly idpOrigins: readonly string[]
  readonly publicRoutes: readonly { origin: string; method: string; path: string }[]
}
type Pin =
  | {
      readonly id: string
      readonly side: 'fp' | 'tp'
      readonly oracle: 'anti_abuse_parity'
      readonly input: {
        readonly invalidBurst: readonly AntiAbuseExchange[]
        readonly validControl: AntiAbuseExchange
        readonly authCustody: CustodySpec
      }
      readonly expected: Expected
    }
  | {
      readonly id: string
      readonly side: 'fp' | 'tp'
      readonly oracle: 'sca_corroborated_cve'
      readonly input: Record<string, unknown>
      readonly expected: Expected
    }
  | {
      readonly id: string
      readonly side: 'fp' | 'tp'
      readonly oracle: 'header_contract' | 'economic_conservation'
      readonly request: UniversalImpactInput
      readonly expected: Expected
    }
interface PinCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c84Pins: readonly Pin[]
}

const pinCase = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as PinCase
/** R3-05 review case: a non-200 `2xx` SPA catch-all answer must never credit SCA live reachability. */
const REVIEW_CASE_ID = 'r305-c84-w2-review-sca-byteranges-2xx-fp'
const reviewCase = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${REVIEW_CASE_ID}.json`, import.meta.url), 'utf8'),
) as PinCase
/** R3-05 review case: response-plane seal ambiguities (`header_repeated` / `json_duplicate_key`) never blind denial vetoes. */
const AMBIGUITY_REVIEW_CASE_ID = 'r305-c84-w2-review-unsealed-denial-ambiguity-fp'
const ambiguityReviewCase = JSON.parse(
  readFileSync(
    new URL(`./parity/corpus/${AMBIGUITY_REVIEW_CASE_ID}.json`, import.meta.url),
    'utf8',
  ),
) as PinCase

/** Replace every JSON `witness` handle with a host witness; `seal` also host-seals a witnessed wire exchange. */
function brand<V>(v: V, seal: boolean): V {
  if (Array.isArray(v)) return v.map(x => brand(x, seal)) as V
  if (!v || typeof v !== 'object') return v
  const out: Record<string, unknown> = {}
  const id = (v as Record<string, unknown>).witness
  for (const [k, x] of Object.entries(v)) {
    if (k === 'witness') {
      if (typeof x === 'string') out.hostWitness = createHostVerifiedExchangeWitness(x)
      continue
    }
    out[k] = brand(x, seal)
  }
  return (
    seal && typeof id === 'string' && typeof out.seq === 'number'
      ? sealWitnessedWireExchange(out as unknown as WitnessedWireExchange)
      : out
  ) as V
}

const custodyOf = (c: CustodySpec) =>
  freezeObservedAuthCustodyFacts({
    ...c,
    attestedPrincipalValues: c.attestedPrincipalValues.map(attestPrincipalValue),
  })

type AbusePin = Extract<Pin, { readonly oracle: 'anti_abuse_parity' }>
const abuseUnconfirmable = (input: AbusePin['input'], label: string): void =>
  assertAntiAbuseUnconfirmable({ ...input, authCustody: custodyOf(input.authCustody) }, label)

describe('C84-W2 outcome sweep D: corpus pins (@kernel)', () => {
  it('the corpus case is a rejecting FP case over the four oracles with FP variants and clean twins', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.deepEqual([...pinCase.covers.files].sort(), KERNEL_FILES)
    assert.equal(reviewCase.id, REVIEW_CASE_ID)
    assert.equal(reviewCase.side, 'fp')
    assert.equal(reviewCase.expected.confirmed, false)
    assert.deepEqual([...reviewCase.covers.files].sort(), KERNEL_FILES)
    assert.ok(reviewCase.c84Pins.some(p => p.side === 'fp' && p.oracle === 'sca_corroborated_cve'))
    assert.equal(ambiguityReviewCase.id, AMBIGUITY_REVIEW_CASE_ID)
    assert.equal(ambiguityReviewCase.side, 'fp')
    assert.equal(ambiguityReviewCase.expected.confirmed, false)
    assert.deepEqual([...ambiguityReviewCase.covers.files].sort(), KERNEL_FILES)
    assert.ok(
      ambiguityReviewCase.c84Pins.some(p => p.side === 'fp' && p.oracle === 'header_contract') &&
        ambiguityReviewCase.c84Pins.some(
          p => p.side === 'fp' && p.oracle === 'sca_corroborated_cve',
        ),
    )
    for (const oracle of [
      'anti_abuse_parity',
      'header_contract',
      'sca_corroborated_cve',
      'economic_conservation',
    ]) {
      const pins = pinCase.c84Pins.filter(p => p.oracle === oracle)
      assert.ok(pins.some(p => p.side === 'fp') && pins.some(p => p.side === 'tp'), oracle)
    }
  })
  for (const p of [...pinCase.c84Pins, ...reviewCase.c84Pins, ...ambiguityReviewCase.c84Pins]) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      if (p.oracle === 'sca_corroborated_cve') return assertScaCaseUnconfirmable(p.input)
      if (p.oracle === 'anti_abuse_parity') return abuseUnconfirmable(p.input, p.id)
      const v: { confirmed: boolean; rejectedBy: string | null; subRule?: string | null } =
        evaluateUniversalImpact(brand(p.request, true))
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${String(v.rejectedBy)}`)
      assert.equal(v.rejectedBy ?? null, p.expected.rejectedBy, p.id)
      if (p.expected.subRule) assert.equal(v.subRule, p.expected.subRule, p.id)
    })
  }
})

const abusePin = pinCase.c84Pins.find(p => p.id === 'clean-twin-abuse-control-session-body')

describe('C84-W2 outcome sweep D: anti_abuse_parity wire classes are unconfirmable (@kernel)', () => {
  it('no burst status confirms', () => {
    assert.ok(abusePin?.oracle === 'anti_abuse_parity')
    const { input } = abusePin
    for (const status of [401, 403, 422, 500, 503, 599, 429, 423, 400, 404, 409, 200])
      abuseUnconfirmable(
        { ...input, invalidBurst: input.invalidBurst.map(ex => ({ ...ex, status })) },
        String(status),
      )
  })

  it('a throttled control and a repeated content-type control never confirm', () => {
    assert.ok(abusePin?.oracle === 'anti_abuse_parity')
    const { input } = abusePin
    const withControl = (over: Partial<AntiAbuseExchange>, label: string) =>
      abuseUnconfirmable({ ...input, validControl: { ...input.validControl, ...over } }, label)
    withControl({ status: 429 }, 'throttled control')
    withControl(
      {
        responseHeaders: {
          'content-type': 'application/json',
          'Content-Type': 'text/html',
          'set-cookie': 'sid=valid-session; HttpOnly',
        },
      },
      'repeated content-type',
    )
  })
})
