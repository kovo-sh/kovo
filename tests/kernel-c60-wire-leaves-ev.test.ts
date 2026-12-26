// @kernel
/**
 * C60-FINAL-WIRE-LEAVES: `wire-leaves.ts` reads witnessed-exchange bodies only through sealed `EvidenceView`s, and the
 * `seal.ts <-> wire-leaves.ts` import cycle is broken by the leaf `evidence-view/wire-leaf-primitives.ts`.
 *   - The host seal digest and `witnessedExchangeError`'s custody checks (witness, seal, `seq`) live in the seal, the one
 *     raw-custody reader; envelope-shape checks live in the primitives; `wire-leaves.ts` re-exports both unchanged.
 *   - Request bodies: request-plane-only `outcome_oracle_exchanges` view (every record the codec read before).
 *   - Response bodies: witnessed-exchange view, complete envelope only; a cut / binary-only body keeps header leaves but
 *     marks the set truncated, and `privateWireLeaves` rejects a cut anonymous control.
 * The rejecting corpus case `r305-c60-wire-leaves-ev-cut-anon-control-fp` carries the cut-control variants and confirming
 * clean twins; this file is its `c23Pins` runner.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import * as seal from '../src/server/kernel/evidence-view/seal.ts'
import {
  evaluateHeaderContract,
  type HeaderContractInput,
} from '../src/server/kernel/oracles/header-contract.ts'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  exchangeSurface,
  privateWireLeaves,
  responseWireLeaves,
  sealWitnessedWireExchange,
  witnessedExchangeError,
  witnessedExchangesError,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-c60-wire-leaves-ev-cut-anon-control-fp'
const CORPUS = join(ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`)

interface C23Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: UniversalImpactInput
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
interface PinCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c23Pins: readonly C23Pin[]
}

/** Replace every JSON `witness` handle with a host-sealed witnessed exchange (the c23 corpus convention). */
function brand<V>(v: V): V {
  if (Array.isArray(v)) return v.map(brand) as V
  if (!v || typeof v !== 'object') return v
  const out: Record<string, unknown> = {}
  const id = (v as Record<string, unknown>).witness
  for (const [k, x] of Object.entries(v)) {
    if (k === 'witness') {
      if (typeof x === 'string') out.hostWitness = createHostVerifiedExchangeWitness(x)
      continue
    }
    out[k] = brand(x)
  }
  return (
    typeof id === 'string' && typeof out.seq === 'number'
      ? sealWitnessedWireExchange(out as unknown as WitnessedWireExchange)
      : out
  ) as V
}

const pinCase = JSON.parse(readFileSync(CORPUS, 'utf8')) as PinCase

describe('C60 wire-leaves EvidenceView response planes (@kernel)', () => {
  it('the corpus case is a rejecting FP case over wire-leaves with FP variants and confirming clean twins', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    for (const f of [
      'src/server/kernel/wire-leaves.ts',
      'src/server/kernel/evidence-view/seal.ts',
      'src/server/kernel/evidence-view/wire-leaf-primitives.ts',
    ])
      assert.ok(pinCase.covers.files.includes(f), f)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 3)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 2)
  })
  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = brand(p.request)
      const v = evaluateUniversalImpact(req)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      const direct = evaluateHeaderContract(req.input as HeaderContractInput)
      assert.equal(direct.confirmed, v.confirmed, `${p.id}: direct oracle parity`)
      assert.equal(direct.rejectedBy, v.rejectedBy, `${p.id}: direct oracle parity`)
      assert.equal(evaluateUniversalImpact(p.request).confirmed, false, `${p.id}: unbranded JSON`)
    })
  }
})

const T = 'https://app.target.test'
const xch = (id: string, o: Partial<WitnessedWireExchange> = {}): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(`c60wl-${id}`),
    seq: 1,
    origin: T,
    method: 'GET',
    path: '/api/item',
    status: 200,
    principal: 'anonymous',
    credentialFingerprint: '',
    ...o,
  })
const JSON_CT = { 'content-type': 'application/json' }

describe('C60 wire-leaves sealed body reads (@kernel)', () => {
  it('a complete response decodes every leaf; a cut one keeps header leaves and fails closed', () => {
    const body = '{"a":"alpha-value"}'
    const whole = responseWireLeaves(xch('whole', { responseHeaders: JSON_CT, responseBody: body }))
    assert.equal(whole.truncated, false)
    assert.deepEqual(
      whole.leaves.filter(l => l.format === 'json').map(l => [l.path, l.value]),
      [['json:$.a', 'alpha-value']],
    )
    const cut = responseWireLeaves(
      xch('cut', { responseHeaders: { ...JSON_CT, 'content-length': '99' }, responseBody: body }),
    )
    assert.equal(cut.truncated, true)
    assert.equal(
      cut.leaves.some(l => l.format === 'json'),
      false,
    )
    assert.ok(cut.leaves.some(l => l.path === 'hdr:content-length'))
  })
  it('status-less and unsealed exchanges never yield a response body reading', () => {
    const body = '{"a":"alpha-value"}'
    const open = xch('open', { status: null, responseHeaders: JSON_CT, responseBody: body })
    assert.equal(responseWireLeaves(open).truncated, true)
    const unsealed = { ...xch('u', { responseHeaders: JSON_CT, responseBody: body }) }
    assert.equal(responseWireLeaves(unsealed).truncated, true)
  })
  it('the request plane admits status-less records and keeps the surface digest', () => {
    const post = (id: string, requestBody: string, status: number | null) =>
      xch(id, { method: 'POST', status, requestHeaders: JSON_CT, requestBody })
    assert.equal(
      exchangeSurface(post('p1', '{"op":"a"}', null)),
      exchangeSurface(post('p2', '{"op":"a"}', 201)),
    )
    assert.notEqual(
      exchangeSurface(post('p3', '{"op":"a"}', 201)),
      exchangeSurface(post('p4', '{"op":"b"}', 201)),
    )
    // A record the seal refuses (non-integer host seq) never folds into a readable surface.
    const badSeq = { ...post('p5', '{"op":"a"}', 201), seq: 1.5 }
    assert.notEqual(exchangeSurface(badSeq), exchangeSurface(post('p6', '{"op":"a"}', 201)))
  })
  it('a cut anonymous control rejects the private-leaf diff instead of reading its prefix as whole', () => {
    const victim = xch('victim', {
      principal: 'victim',
      credentialFingerprint: 'fp-v',
      responseHeaders: JSON_CT,
      responseBody: '{"email":"alice.victim@corp.test"}',
    })
    const cutAnon = xch('anon', {
      responseHeaders: { ...JSON_CT, 'x-kovo-truncated': '1' },
      responseBody: '{"email":"alic',
    })
    assert.equal(privateWireLeaves(victim, cutAnon).reason, 'anonymous_control_leaves_truncated')
    const anon = xch('anon2', { status: 401, responseHeaders: JSON_CT, responseBody: '{}' })
    assert.deepEqual(
      privateWireLeaves(victim, anon).leaves.map(l => l.value),
      ['alice.victim@corp.test'],
    )
  })
})

describe('C60 wire-leaves custody seam (@kernel)', () => {
  it('the seal owns the witnessed-exchange seal and validation; wire-leaves re-exports them unchanged', () => {
    assert.equal(sealWitnessedWireExchange, seal.sealWitnessedWireExchange)
    assert.equal(witnessedExchangeError, seal.witnessedExchangeError)
  })
  it('reason codes keep their custody-then-envelope order', () => {
    assert.equal(witnessedExchangeError(null, 'x'), 'x_missing')
    assert.equal(witnessedExchangeError({ ...xch('s') }, 'x'), 'x_not_sealed')
    assert.equal(witnessedExchangeError(xch('q', { seq: -1 }), 'x'), 'x_invalid_seq')
    assert.equal(witnessedExchangeError(xch('o', { origin: 'ftp://a' }), 'x'), 'x_invalid_origin')
    assert.equal(witnessedExchangeError(xch('st', { status: 600 }), 'x'), 'x_invalid_status')
    const cut = { responseBodyBase64: 'YQ', responseBodyTruncated: true }
    assert.equal(witnessedExchangeError(xch('b', cut), 'x'), 'x_invalid_binary_custody')
    assert.equal(witnessedExchangeError(xch('ok'), 'x'), null)
    const one = xch('dup')
    assert.equal(
      witnessedExchangesError([
        [one, 'a'],
        [one, 'b'],
      ]),
      'host_witness_reused_across_roles',
    )
  })
  it('the primitives leaf imports neither the seal nor wire-leaves, and the seal never imports wire-leaves', () => {
    const src = (rel: string) => readFileSync(join(ROOT, rel), 'utf8')
    const specifiers = (rel: string) =>
      [...src(rel).matchAll(/^(?:import|export)\b[^;]*?from '([^']+)'/gms)].map(m => m[1]!)
    const prim = specifiers('src/server/kernel/evidence-view/wire-leaf-primitives.ts')
    assert.ok(
      prim.every(s => !s.endsWith('/seal.ts') && !s.endsWith('wire-leaves.ts')),
      String(prim),
    )
    const sealSpecs = specifiers('src/server/kernel/evidence-view/seal.ts')
    assert.ok(sealSpecs.includes('./wire-leaf-primitives.ts'))
    assert.ok(
      sealSpecs.every(s => !s.endsWith('wire-leaves.ts')),
      String(sealSpecs),
    )
  })
})

const REVIEW_ID = 'r305-c60-wire-leaves-review-conflicting-length-anon-fp'
const review = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${REVIEW_ID}.json`), 'utf8'),
) as PinCase

describe('C60 wire-leaves independent review: control framing that hides a cut capture (@kernel)', () => {
  it('the review case is a rejecting FP case over the three kernel-lane files', () => {
    assert.equal(review.id, REVIEW_ID)
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    for (const f of [
      'src/server/kernel/wire-leaves.ts',
      'src/server/kernel/evidence-view/seal.ts',
      'src/server/kernel/evidence-view/wire-leaf-primitives.ts',
    ])
      assert.ok(review.covers.files.includes(f), f)
    assert.ok(review.c23Pins.filter(p => p.side === 'fp').length >= 3)
    assert.ok(review.c23Pins.filter(p => p.side === 'tp').length >= 1)
  })
  for (const p of review.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = brand(p.request)
      const v = evaluateUniversalImpact(req)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      const direct = evaluateHeaderContract(req.input as HeaderContractInput)
      assert.equal(direct.confirmed, v.confirmed, `${p.id}: direct oracle parity`)
      assert.equal(evaluateUniversalImpact(p.request).confirmed, false, `${p.id}: unbranded JSON`)
    })
  }
})
