/**
 * Corpus pin replay on the untouched kernel, auto-discovered over every `tests/parity/corpus/*.json` file whatever its
 * name: each `header_contract` `c23Pins` entry and each `causalSealerPins` entry of a disclosure / execution family
 * reaches its pinned verdict, and a header confirmation or any causal verdict is captured unchanged as its Kernel-Input
 * Snapshot (a malformed header FP input has no capturable snapshot). Several FP cases are replayed only here (no suite names them), so a family losing its clean twins or its confirming pins fails.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  createKernel,
  evaluateHeaderContract,
  type CausalProofRequest,
  type HeaderContractInput,
} from '../src/server/kernel/index.ts'
import {
  captureCausalProofSnapshot,
  captureHeaderContractSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { withSinkCustody } from './helpers/browser-sink-custody.ts'
import { brandWitnessed } from './helpers/parity-universal-impact-pin.ts'

interface HeaderPin {
  readonly id: string
  readonly request: { readonly oracle: string; readonly input: unknown }
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
  readonly tamperAfterBrand?: readonly {
    readonly at: readonly string[]
    readonly set: Readonly<Record<string, unknown>>
  }[]
}
interface SealerPin {
  readonly id: string
  readonly request: CausalProofRequest
  readonly expected: { readonly confirmed: boolean }
}
interface CorpusDoc {
  readonly c23Pins?: readonly HeaderPin[]
  readonly causalSealerPins?: readonly SealerPin[]
}

const CORPUS = new URL('./parity/corpus/', import.meta.url)
const docs = readdirSync(CORPUS)
  .filter(f => f.endsWith('.json'))
  .sort()
  .map(f => JSON.parse(readFileSync(new URL(f, CORPUS), 'utf8')) as CorpusDoc)
const kernel = createKernel()

/** The branded input; a tamper step rewrites one field of a sealed arm and carries the original seal along. */
function headerInput(pin: HeaderPin): HeaderContractInput {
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
  return input as unknown as HeaderContractInput
}

function assertBothSides(pins: readonly { readonly expected: { confirmed: boolean } }[]): void {
  assert.ok(
    pins.some(p => p.expected.confirmed),
    'no confirming pin',
  )
  assert.ok(
    pins.some(p => !p.expected.confirmed),
    'no clean-twin pin',
  )
}

describe('corpus pins replay on the untouched kernel', () => {
  test('header_contract', () => {
    const pins = docs
      .flatMap(d => d.c23Pins ?? [])
      .filter(p => p.request.oracle === 'header_contract')
    assertBothSides(pins)
    for (const pin of pins) {
      const input = headerInput(pin)
      const verdict = evaluateHeaderContract(input)
      assert.equal(verdict.confirmed, pin.expected.confirmed, pin.id)
      assert.equal(verdict.rejectedBy, pin.expected.rejectedBy, pin.id)
      if (!verdict.confirmed) continue
      assert.equal(captureHeaderContractSnapshot(input, verdict).verdict.confirmed, true, pin.id)
    }
  })

  for (const family of ['sensitive_disclosure', 'browser_exec'] as const)
    test(family, () => {
      const pins = docs
        .flatMap(d => d.causalSealerPins ?? [])
        .filter(p => p.request.family === family)
      assertBothSides(pins)
      for (const pin of pins) {
        const request = withSinkCustody(pin.request)
        const result = kernel.evaluateCausalProof(request)
        assert.equal(result.ok, pin.expected.confirmed, pin.id)
        const snapshot = captureCausalProofSnapshot(request, result)
        assert.equal(snapshot.verdict.confirmed, pin.expected.confirmed, pin.id)
      }
    })
})
