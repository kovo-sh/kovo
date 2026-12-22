/**
 * DJBLH W1-A1 causal projector parity (shared by the `tests/projector-full-corpus-parity-causal*.test.ts` shards): every `causalSealerPins` entry of `tests/parity/corpus/*.json` (TP and
 * clean-twin / FP pins of every `kernel.evaluateCausalProof` family) settles through its `oracles/<family>.projector.ts`
 * to the same causal Kernel-Input Snapshot the incumbent capture writes for the pin's request.
 *
 * REFERENCE: `captureCausalProofSnapshot(pin.request, kernel.evaluateCausalProof(pin.request))` (its verdict pinned to
 * `pin.expected.confirmed`). PROJECTOR: the request's ledger as host facts in host order, each tagged only with the id
 * slots naming it, plus the sealed custody half, through `MINIMAL_KOVO_SDK.prove`. The settled snapshots must be
 * identical: every claim, canary, persona and verdict byte, and the captured request value. The request is compared
 * key-order-insensitively (the exchange-id builder rebuilds the request object, so its own key order is the
 * builder's; every value, array order included, must match).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { CausalProofRequest } from '../../src/server/kernel/index.ts'
import {
  captureCausalProofSnapshot,
  inlineKernelInputSnapshot,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  assertBothSides,
  idSlotRequest,
  kernel,
  META,
  prove,
  type Family,
} from './projector-parity-harness.ts'

interface SealerPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected: { readonly confirmed: boolean }
}

const CORPUS = new URL('../parity/corpus/', import.meta.url)
const pins: readonly SealerPin[] = readdirSync(CORPUS)
  .filter(f => f.endsWith('.json'))
  .sort()
  .flatMap(f => {
    const doc = JSON.parse(readFileSync(new URL(f, CORPUS), 'utf8')) as {
      readonly causalSealerPins?: readonly SealerPin[]
    }
    return doc.causalSealerPins ?? []
  })

/** The projector family each request family settles through (one projector per `CausalProofRequest` variant). */
const PROJECTOR_OF: Readonly<Record<CausalProofRequest['family'], Family>> = {
  tenancy_canary: 'cross_tenant_causal',
  field_scope_rls: 'cross_tenant_causal',
  tenancy_numeric_delta: 'cross_tenant_causal',
  intra_tenant_rbac: 'intra_tenant_role_causal',
  repeated_transition: 'intra_tenant_role_causal',
  small_domain_transition: 'small_domain_transition',
  sensitive_disclosure: 'sensitive_disclosure',
  stream_wire_event: 'stream_wire_event',
  browser_exec: 'browser_exec',
  oob_custody: 'oob_custody',
  blind_exec: 'blind_exec',
  temporal_revocation: 'temporal_revocation',
  jwt_oauth_bypass: 'jwt_oauth_bypass',
  mixed_op_race: 'mixed_op_race',
  missing_authentication: 'missing_authentication',
}

/** Deep key-sorted copy (array order kept): the value of a record, independent of its key insertion order. */
function canonical(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(canonical)
  if (v === null || typeof v !== 'object') return v
  return Object.fromEntries(
    Object.keys(v)
      .sort()
      .map(k => [k, canonical((v as Record<string, unknown>)[k])]),
  )
}

type Settled<T> = { readonly kind: 'ok'; readonly value: T } | { readonly kind: 'threw'; readonly error: string }
function settled<T>(f: () => T): Settled<T> {
  try {
    return { kind: 'ok', value: f() }
  } catch (e) {
    return { kind: 'threw', error: e instanceof Error ? `${e.name}: ${e.message}` : String(e) }
  }
}

/**
 * One pin: the projector's causal KIS equals the reference capture; returns the reference verdict, or `null` for a
 * pin the incumbent path itself throws on (a retired shape), which the projector path must fail on identically.
 */
function assertPinParity(pin: SealerPin): boolean | null {
  const req = idSlotRequest(PROJECTOR_OF[pin.request.family], pin.request, 'ledger')
  const capture = settled(() =>
    captureCausalProofSnapshot(pin.request, kernel.evaluateCausalProof(pin.request), META),
  )
  if (capture.kind === 'threw') {
    const got = settled(() => prove(req))
    assert.equal(got.kind === 'threw' ? got.error : 'settled', capture.error, `${pin.id}: failure differs`)
    return null
  }
  const reference = capture.value
  assert.equal(reference.verdict.confirmed, pin.expected.confirmed, `${pin.id}: reference drifted`)
  const result = prove(req)
  assert.equal(result.kind, 'kis', `${pin.id}: settled a direct verdict, not a KIS`)
  assert.ok(result.kind === 'kis')
  const { causal: gotRequest, ...got } = inlineKernelInputSnapshot(result.snapshot) as Record<
    string,
    unknown
  >
  const { causal: refRequest, ...ref } = inlineKernelInputSnapshot(reference) as Record<
    string,
    unknown
  >
  assert.equal(JSON.stringify(got), JSON.stringify(ref), `${pin.id}: KIS bytes differ`)
  assert.equal(
    JSON.stringify(canonical(gotRequest)),
    JSON.stringify(canonical(refRequest)),
    `${pin.id}: captured request differs`,
  )
  return reference.verdict.confirmed
}

/** Register one shard: every corpus pin of the projector families `shard` keeps, one test per family. */
export function describeCausalParity(shard: (family: Family) => boolean): void {
  const families = [...new Set(pins.map(p => PROJECTOR_OF[p.request.family]))].filter(shard).sort()
  describe('DJBLH W1-A1 causal projector parity (causalSealerPins corpus)', () => {
    test('every corpus pin names a request family with a projector; the shard is not empty', () => {
      assert.ok(families.length > 0)
      for (const pin of pins)
        assert.ok(PROJECTOR_OF[pin.request.family] !== undefined, `${pin.id}: unmapped family`)
    })

    for (const family of families)
      test(`${family}: every corpus pin projects to the reference causal KIS`, () => {
        const outcomes = pins
          .filter(p => PROJECTOR_OF[p.request.family] === family)
          .map(assertPinParity)
          .filter(confirmed => confirmed !== null)
          .map(confirmed => ({ confirmed }))
        assert.ok(outcomes.length > 0, `${family}: no settled corpus pin`)
        if (outcomes.length > 1) assertBothSides(outcomes)
      })
  })
}
