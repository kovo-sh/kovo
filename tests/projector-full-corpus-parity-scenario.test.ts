/**
 * DJBLH W1-A1 projector parity, KIS scenario shard: every `header_contract` `c23Pins` entry of
 * `tests/parity/corpus/*.json` settles through `oracles/header_contract.projector.ts` to the Kernel-Input Snapshot the
 * incumbent capture (`captureHeaderContractSnapshot(input, evaluateHeaderContract(input))`) writes for the same kernel
 * input, byte-identical (the codec rebuilds the capsule field by field). Each reference verdict is pinned to the corpus
 * pin's expectation.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { evaluateHeaderContract, type HeaderContractInput } from '../src/server/kernel/index.ts'
import { captureHeaderContractSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { brandWitnessed } from './helpers/parity-universal-impact-pin.ts'
import {
  assertBothSides,
  assertFailsClosedLike,
  assertKisParity,
  graphRequest,
  META,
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
interface CorpusDoc {
  readonly id: string
  readonly c23Pins?: readonly C23Pin[]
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
})
