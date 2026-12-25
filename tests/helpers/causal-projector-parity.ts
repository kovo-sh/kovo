/**
 * DJBLH W1-A1 causal projector parity (`tests/projector-full-corpus-parity-causal.test.ts`): every `causalSealerPins`
 * entry of `tests/parity/corpus/*.json` (TP and clean-twin / FP pins) whose family has a host projector settles through its `oracles/<family>.projector.ts`
 * to the same causal Kernel-Input Snapshot the incumbent capture writes for the pin's request.
 *
 * REFERENCE: `captureCausalProofSnapshot(pin.request, kernel.evaluateCausalProof(pin.request))` (its verdict pinned to
 * `pin.expected.confirmed`). PROJECTOR: the request's ledger as host facts in host order, each tagged only with the id
 * slots naming it, plus the sealed custody half, through `proveMinimal`. The settled snapshots must be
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
  assertFailsClosedLike,
  idSlotRequest,
  kernel,
  META,
  prove,
  settled,
  type Family,
} from './projector-parity-harness.ts'

export interface SealerPin {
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

/**
 * The projector family each request family settles through (`null`: no host projector; the kernel sealer suites replay
 * that family's `causalSealerPins` directly).
 */
const PROJECTOR_OF: Readonly<Record<CausalProofRequest['family'], Family | null>> = {
  tenancy_canary: null,
  field_scope_rls: null,
  tenancy_numeric_delta: null,
  intra_tenant_rbac: null,
  repeated_transition: null,
  small_domain_transition: null,
  sensitive_disclosure: 'sensitive_disclosure',
  stream_wire_event: null,
  browser_exec: 'browser_exec',
  oob_custody: null,
  blind_exec: 'blind_exec',
  temporal_revocation: null,
  jwt_oauth_bypass: null,
  mixed_op_race: null,
  missing_authentication: 'missing_authentication',
  exported_artifact_read: 'exported_artifact_read',
}
function projectorOf(pin: SealerPin): Family {
  const family = PROJECTOR_OF[pin.request.family]
  assert.ok(family !== null && family !== undefined, `${pin.id}: unmapped family`)
  return family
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

/**
 * One pin: the projector's causal KIS equals the reference capture; returns the reference verdict, or `null` for a
 * pin the incumbent path itself throws on (a retired shape), which the projector path must fail on identically.
 */
export function assertCausalPinParity(pin: SealerPin): boolean | null {
  const req = idSlotRequest(projectorOf(pin), pin.request, 'ledger')
  const capture = settled(() =>
    captureCausalProofSnapshot(pin.request, kernel.evaluateCausalProof(pin.request), META),
  )
  if (capture.kind === 'threw') {
    assertFailsClosedLike(pin.id, req, capture.error)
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

/** Register the gate: every corpus pin of a family with a host projector, one test per family. */
export function describeCausalParity(): void {
  const projected = pins.filter(p => PROJECTOR_OF[p.request.family] !== null)
  const families = [...new Set(projected.map(projectorOf))].sort()
  describe('DJBLH W1-A1 causal projector parity (causalSealerPins corpus)', () => {
    test('every corpus pin names a known request family; the projected set is not empty', () => {
      for (const pin of pins) assert.ok(Object.hasOwn(PROJECTOR_OF, pin.request.family), pin.id)
      assert.ok(families.length > 0)
    })

    for (const family of families)
      test(`${family}: every corpus pin projects to the reference causal KIS`, () => {
        const outcomes = projected
          .filter(p => projectorOf(p) === family)
          .map(assertCausalPinParity)
          .filter(confirmed => confirmed !== null)
          .map(confirmed => ({ confirmed }))
        assert.ok(outcomes.length > 0, `${family}: no settled corpus pin`)
        assertBothSides(outcomes)
      })
  })
}
