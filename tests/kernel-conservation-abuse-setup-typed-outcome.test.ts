// @kernel
/**
 * C84-W2 outcome sweep D: `anti_abuse_parity`, `economic_conservation`, `header_contract` (CORS credentialed read) and
 * `sca_corroborated_cve` classify exchanges through `TypedOutcome` (`foldStatus` wire classes, `foldSealedOutcome`
 * sealed readings) instead of raw HTTP status literals.
 *
 * The rejecting corpus case `r305-c84-w2-outcome-d-fp` carries the FP variants (each confirmed before the sweep) and the
 * confirming clean twins; this file is its `c84Pins` runner. The remaining rows pin the typed wire classes the sweep
 * substituted for raw status comparisons (same verdicts as before).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import {
  evaluateAntiAbuseParity,
  type AntiAbuseExchange,
  type AntiAbuseParityInput,
} from '../src/server/kernel/oracles/anti-abuse-parity.ts'
import {
  createHostVerifiedExchangeWitness,
  evaluateScaCorroboratedCve,
  type ScaCorroboratedCveInput,
} from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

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

function runPin(p: Pin): {
  confirmed: boolean
  rejectedBy: string | null
  subRule?: string | null
} {
  switch (p.oracle) {
    case 'anti_abuse_parity':
      return evaluateAntiAbuseParity({
        ...p.input,
        authCustody: custodyOf(p.input.authCustody),
      } as AntiAbuseParityInput)
    case 'sca_corroborated_cve':
      return evaluateScaCorroboratedCve(brand(p.input, false) as unknown as ScaCorroboratedCveInput)
    case 'header_contract':
    case 'economic_conservation':
      return evaluateUniversalImpact(brand(p.request, true))
  }
}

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
      const v = runPin(p)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${String(v.rejectedBy)}`)
      assert.equal(v.rejectedBy ?? null, p.expected.rejectedBy, p.id)
      if (p.expected.subRule) assert.equal(v.subRule, p.expected.subRule, p.id)
    })
  }
})

const abusePin = pinCase.c84Pins.find(p => p.id === 'clean-twin-abuse-control-session-body')
const scaPin = pinCase.c84Pins.find(p => p.id === 'clean-twin-sca-live-validation-refusal')

describe('C84-W2 outcome sweep D: typed wire classes keep the raw-status verdicts (@kernel)', () => {
  it('anti_abuse_parity: burst 5xx / 429 / non-auth 4xx reject; 401, 403 and well-formed 422 bursts confirm', () => {
    assert.ok(abusePin?.oracle === 'anti_abuse_parity')
    const withBurstStatus = (status: number) =>
      runPin({
        ...abusePin,
        input: {
          ...abusePin.input,
          invalidBurst: abusePin.input.invalidBurst.map(ex => ({ ...ex, status })),
        },
      })
    for (const status of [401, 403, 422]) assert.equal(withBurstStatus(status).confirmed, true)
    const rows: [number, string][] = [
      [500, 'anti_abuse_server_error_in_burst'],
      [503, 'anti_abuse_throttled_503'],
      [599, 'anti_abuse_server_error_in_burst'],
      [429, 'anti_abuse_throttled_429'],
      [423, 'anti_abuse_lockout_detected'],
      [400, 'anti_abuse_non_auth_failure_in_burst'],
      [404, 'anti_abuse_non_auth_failure_in_burst'],
      [409, 'anti_abuse_non_auth_failure_in_burst'],
      [200, 'anti_abuse_non_auth_failure_in_burst'],
    ]
    for (const [status, code] of rows)
      assert.equal(withBurstStatus(status).rejectedBy, code, String(status))
  })

  it('anti_abuse_parity: a throttled control and a repeated content-type control never pass', () => {
    assert.ok(abusePin?.oracle === 'anti_abuse_parity')
    const withControl = (over: Partial<AntiAbuseExchange>) =>
      runPin({
        ...abusePin,
        input: { ...abusePin.input, validControl: { ...abusePin.input.validControl, ...over } },
      })
    assert.equal(withControl({ status: 429 }).rejectedBy, 'anti_abuse_valid_control_failed')
    const repeated = withControl({
      responseHeaders: {
        'content-type': 'application/json',
        'Content-Type': 'text/html',
        'set-cookie': 'sid=valid-session; HttpOnly',
      },
    })
    assert.equal(repeated.confirmed, false)
  })

  it('sca_corroborated_cve: 200 / 201 and 400 / 422 validation refusals are reachable; other 2xx and classes are not', () => {
    assert.ok(scaPin?.oracle === 'sca_corroborated_cve')
    const live = scaPin.input.exchange as Record<string, unknown>
    const withLive = (over: Record<string, unknown>) =>
      runPin({ ...scaPin, input: { ...scaPin.input, exchange: { ...live, ...over } } })
    for (const status of [200, 201, 400, 422]) assert.equal(withLive({ status }).confirmed, true)
    for (const status of [202, 204, 206, 207, 301, 401, 403, 404, 409, 429, 500])
      assert.equal(withLive({ status }).rejectedBy, 'sca_endpoint_not_reachable', String(status))
    assert.equal(withLive({ status: null }).rejectedBy, 'sca_endpoint_not_reachable')
  })

  it('sca_corroborated_cve: the negative control status must be an integer HTTP status (100..599)', () => {
    assert.ok(scaPin?.oracle === 'sca_corroborated_cve')
    const neg = scaPin.input.negativeControl as Record<string, unknown>
    const withNeg = (status: number) =>
      runPin({ ...scaPin, input: { ...scaPin.input, negativeControl: { ...neg, status } } })
    for (const status of [99, 600, -404, 404.5])
      assert.equal(
        withNeg(status).rejectedBy,
        'sca_invalid_negative_control_status',
        String(status),
      )
    for (const status of [100, 404, 599])
      assert.equal(withNeg(status).confirmed, true, String(status))
  })
})
