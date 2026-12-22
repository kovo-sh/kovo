/**
 * DJBLH W1-A1 projector parity, KIS scenario shard: every `header_contract` / `economic_conservation` `c23Pins` entry
 * and every `refusedThenDonePins` entry of `tests/parity/corpus/*.json` settles through its
 * `oracles/<family>.projector.ts` to the Kernel-Input Snapshot the incumbent capture writes for the same kernel input:
 *   - `header_contract`: `captureHeaderContractSnapshot(input, evaluateHeaderContract(input))`, byte-identical (the
 *     codec rebuilds the capsule field by field);
 *   - `economic_conservation`: `captureScenarioSnapshot` over `kernel.evaluateUniversalImpact`, byte-identical (the
 *     graph builder hands the sealed input over verbatim);
 *   - `same_tenant_refused_then_done`: `captureScenarioSnapshot` over `kernel.evaluateSameTenantRefusedThenDone`; every
 *     claim, canary and verdict byte identical, and the captured input value identical key-order-insensitively (the
 *     exchange-id builder rebuilds the input object; every value, transcript order included, must match).
 * Each reference verdict is pinned to the corpus pin's expectation.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  evaluateHeaderContract,
  type EconomicConservationInput,
  type HeaderContractInput,
  type RefusedThenDoneInput,
} from '../src/server/kernel/index.ts'
import {
  captureHeaderContractSnapshot,
  inlineKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureScenarioSnapshot } from '../src/server/verify/replay/kis-extended-capsules.ts'
import { brandWitnessed } from './helpers/parity-universal-impact-pin.ts'
import {
  assertBothSides,
  assertFailsClosedLike,
  assertKisParity,
  graphRequest,
  idSlotRequest,
  kernel,
  META,
  prove,
  settled,
} from './helpers/projector-parity-harness.ts'

interface C23Pin {
  readonly id: string
  readonly request: { readonly oracle: string; readonly input: unknown }
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
  readonly tamperAfterBrand?: readonly TamperStep[]
}
interface TamperStep {
  readonly at: readonly string[]
  readonly set: Readonly<Record<string, unknown>>
}
interface RtdPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy: string | null
  readonly input: RefusedThenDoneInput
}
interface CorpusDoc {
  readonly id: string
  readonly c23Pins?: readonly C23Pin[]
  readonly refusedThenDonePins?: readonly RtdPin[]
}

const CORPUS = new URL('./parity/corpus/', import.meta.url)
const docs: readonly CorpusDoc[] = readdirSync(CORPUS)
  .filter(f => f.endsWith('.json'))
  .sort()
  .map(f => JSON.parse(readFileSync(new URL(f, CORPUS), 'utf8')) as CorpusDoc)
const c23 = (oracle: string): C23Pin[] =>
  docs.flatMap(d => d.c23Pins ?? []).filter(p => p.request.oracle === oracle)

/**
 * The pin's branded input with its `tamperAfterBrand` steps applied as the incumbent gate does
 * (`kernel-wire-leaves-and-impact-oracles.test.ts`): a spread copy with one field rewritten that carries the original
 * seal along, so the kernel must refuse the forged arm.
 */
function pinInput(pin: C23Pin): unknown {
  const input = brandWitnessed(pin.request.input) as Record<string, unknown>
  for (const { at, set } of pin.tamperAfterBrand ?? []) {
    let parent = input
    for (const k of at.slice(0, -1)) parent = parent[k] as Record<string, unknown>
    const sealed = parent[at.at(-1)!] as object
    const forged: Record<PropertyKey, unknown> = { ...sealed, ...set }
    for (const sym of Object.getOwnPropertySymbols(sealed))
      Object.defineProperty(forged, sym, Object.getOwnPropertyDescriptor(sealed, sym)!)
    parent[at.at(-1)!] = Object.freeze(forged)
  }
  return input
}

/** Deep key-sorted copy (array order kept): a record's value independent of its key insertion order. */
function canonical(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(canonical)
  if (v === null || typeof v !== 'object') return v
  return Object.fromEntries(
    Object.keys(v)
      .sort()
      .map(k => [k, canonical((v as Record<string, unknown>)[k])]),
  )
}

describe('DJBLH W1-A1 KIS scenario projector parity', () => {
  test('header_contract: every c23 corpus pin projects to a byte-identical KIS', () => {
    const pins = c23('header_contract')
    assert.ok(pins.length > 0)
    const outcomes = pins.map(pin => {
      const input = pinInput(pin) as HeaderContractInput
      const verdict = evaluateHeaderContract(input)
      assert.equal(verdict.confirmed, pin.expected.confirmed, `${pin.id}: reference drifted`)
      assert.equal(verdict.rejectedBy, pin.expected.rejectedBy, `${pin.id}: reference drifted`)
      const req = graphRequest('header_contract', input)
      const reference = settled(() => captureHeaderContractSnapshot(input, verdict, META))
      if (reference.kind === 'threw') assertFailsClosedLike(pin.id, req, reference.error)
      else assertKisParity(pin.id, req, reference.value)
      return { confirmed: verdict.confirmed }
    })
    assertBothSides(outcomes)
  })

  test('economic_conservation: every c23 corpus pin projects to a byte-identical KIS', () => {
    const pins = c23('economic_conservation')
    assert.ok(pins.length > 0)
    const outcomes = pins.map(pin => {
      const input = pinInput(pin) as EconomicConservationInput
      const verdict = kernel.evaluateUniversalImpact({ oracle: 'economic_conservation', input })
      assert.equal(verdict.confirmed, pin.expected.confirmed, `${pin.id}: reference drifted`)
      assert.equal(verdict.rejectedBy, pin.expected.rejectedBy, `${pin.id}: reference drifted`)
      const req = graphRequest('economic_conservation', input)
      const reference = settled(() =>
        captureScenarioSnapshot({ family: 'economic_conservation', input, verdict }, META),
      )
      if (reference.kind === 'threw') assertFailsClosedLike(pin.id, req, reference.error)
      else assertKisParity(pin.id, req, reference.value)
      return { confirmed: verdict.confirmed }
    })
    assertBothSides(outcomes)
  })

  test('same_tenant_refused_then_done: every corpus pin projects to the reference scenario KIS', () => {
    const pins = docs.flatMap(d => (d.refusedThenDonePins ?? []).map(pin => ({ doc: d.id, pin })))
    assert.ok(pins.length > 0)
    const outcomes = pins.map(({ doc, pin }) => {
      const verdict = kernel.evaluateSameTenantRefusedThenDone(pin.input)
      assert.equal(verdict.confirmed, pin.side === 'tp', `${doc}/${pin.id}: reference drifted`)
      // The incumbent gate (`kernel-same-tenant-refused-then-done.test.ts`) pins one case's retired denial-flip twins
      // as `malformed_input`; every other pin keeps its recorded reject code.
      const retired = pin.input.effect.kind !== 'canary_readback' && pin.side === 'fp'
      if (!(retired && verdict.rejectedBy === 'malformed_input'))
        assert.equal(
          verdict.rejectedBy,
          pin.expectedRejectedBy,
          `${doc}/${pin.id}: reference drifted`,
        )
      const reference = captureScenarioSnapshot(
        { family: 'same_tenant_refused_then_done', input: pin.input, verdict },
        META,
      )
      const result = prove(idSlotRequest('same_tenant_refused_then_done', pin.input, 'transcript'))
      assert.equal(result.kind, 'kis', `${pin.id}: settled a direct verdict, not a KIS`)
      assert.ok(result.kind === 'kis')
      const { scenario: gotScenario, ...got } = inlineKernelInputSnapshot(
        result.snapshot,
      ) as Record<string, unknown>
      const { scenario: refScenario, ...ref } = inlineKernelInputSnapshot(reference) as Record<
        string,
        unknown
      >
      assert.equal(JSON.stringify(got), JSON.stringify(ref), `${doc}/${pin.id}: KIS bytes differ`)
      assert.equal(
        JSON.stringify(canonical(gotScenario)),
        JSON.stringify(canonical(refScenario)),
        `${doc}/${pin.id}: captured input differs`,
      )
      return { confirmed: verdict.confirmed }
    })
    assertBothSides(outcomes)
  })
})
