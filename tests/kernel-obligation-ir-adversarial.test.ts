// @kernel
/**
 * C78-W0 K2 adversarial clean-twin suite for the proof-obligation IR evaluator.
 *
 * One readback-delta spec (baseline -> probe -> readback, same reader, whole bodies, quiet writer window) is
 * discharged on a clean capture (positive control, `ok: true`) and on six adversarial twins of the Council c78
 * checklist, each an F1 replay of a past QA failure class: a concurrent straddle, a mismatched reader principal, a
 * truncated body, forged / stale proof reuse, an intervening mutation inside the window, and a missing arm. Every
 * twin must fail closed (`ok === false`, or a thrown foreign-handle error, never `ok: true`): 0 clean-twin FP.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import {
  EvidenceViewForeignRefError,
  type EvidenceView,
  type SealInput,
  type WireBody,
} from '../src/server/kernel/evidence-view/types.ts'
import {
  all,
  evaluateObligationTree,
  need,
  quiet,
  type ObligationContext,
  type ObligationUnsat,
  type ObligationView,
  type ReadbackPair,
  type Whole,
} from '../src/server/kernel/primitives/index.ts'

const ORIGIN = 'https://app.example.test'
const OWNER = 'Bearer reader-owner'

const rawBody = (text: string, over: Partial<Extract<WireBody, { kind: 'raw_wire' }>> = {}) =>
  ({
    kind: 'raw_wire',
    text,
    wireBytes: new TextEncoder().encode(text).length,
    declaredBytes: null,
    captureTruncated: false,
    ...over,
  }) as const

interface Arm {
  readonly id: string
  readonly seq: number
  readonly sent: number | null
  readonly done: number | null
  readonly method?: 'GET' | 'POST'
  readonly auth?: string
  readonly body?: WireBody
}
const exchange = (a: Arm, epoch: { readonly id: string }): SealInput => ({
  exchangeId: a.id,
  epoch,
  seq: a.seq,
  sent: a.sent,
  done: a.done,
  target: '/api/settings',
  status: 200,
  responseBody: a.body ?? rawBody('{"id":"obj-1","state":"before"}'),
  request: {
    origin: ORIGIN,
    method: a.method ?? 'GET',
    headers: { authorization: a.auth ?? OWNER, accept: 'application/json' },
    attestedAuthHeaders: ['authorization'],
    body: a.method === 'POST' ? '{"state":"after"}' : null,
  },
})
const seal = (arms: readonly Arm[], epoch = 'adversarial-epoch'): EvidenceView =>
  sealLiveEvidenceView(arms.map(a => exchange(a, { id: epoch })))

// Clean capture: baseline read (10-20), probe write (30-40), readback (60-70); an earlier writer settled before.
const EARLY_WRITE: Arm = { id: 'x-early', seq: 1, sent: 1, done: 5, method: 'POST' }
const BASE: Arm = { id: 'x-base', seq: 2, sent: 10, done: 20 }
const PROBE: Arm = { id: 'x-probe', seq: 3, sent: 30, done: 40, method: 'POST' }
const AFTER: Arm = { id: 'x-after', seq: 6, sent: 60, done: 70 }
const CLEAN = [EARLY_WRITE, BASE, PROBE, AFTER] as const

const SPEC = all(
  need({ kind: 'before', a: 'base', b: 'probe' }, 'base_not_before_probe'),
  need({ kind: 'before', a: 'probe', b: 'after' }, 'probe_not_before_readback'),
  need(
    { kind: 'same', a: 'base', b: 'after', axis: ['origin', 'operation', 'requestPlane'] },
    'readback_unbound',
  ),
  need({ kind: 'same', a: 'base', b: 'after', axis: ['principal'] }, 'reader_principal_mismatch'),
  need({ kind: 'whole', a: 'base' }, 'baseline_not_whole'),
  need({ kind: 'whole', a: 'after' }, 'readback_not_whole'),
  quiet('probe', 'after', 'writers', 'window_unquiet'),
)
type Code =
  | 'base_not_before_probe'
  | 'probe_not_before_readback'
  | 'readback_unbound'
  | 'reader_principal_mismatch'
  | 'baseline_not_whole'
  | 'readback_not_whole'
  | 'window_unquiet'

const ctx = (
  arms: Partial<Record<'base' | 'probe' | 'after', string>> = {},
  writers: readonly string[] = [EARLY_WRITE.id],
): ObligationContext<typeof SPEC> => ({
  arms: { base: BASE.id, probe: PROBE.id, after: AFTER.id, ...arms },
  groups: { writers },
})
const unsat = (r: { readonly ok: boolean }): ObligationUnsat<Code> => {
  assert.equal(r.ok, false, 'adversarial twin discharged (clean-twin FP)')
  return r as ObligationUnsat<Code>
}

describe('clean twin: the readback-delta spec discharges on an untampered capture', () => {
  it('mints a ReadbackPair plus Whole readback for the clean capture', () => {
    const r = evaluateObligationTree(SPEC, seal(CLEAN), ctx())
    assert.equal(r.ok, true)
    if (!r.ok) return
    const [b1, b2, same, , , whole] = r.proofs
    const pair: ReadbackPair<'base', 'probe', 'after'> = [b1, b2, same]
    const readback: Whole<'after'> = whole
    assert.equal(pair.length, 3)
    assert.deepEqual(Object.keys(readback), [])
  })
})

describe('row 1: concurrent straddle', () => {
  it('fails closed when the probe is still in flight as the readback is sent', () => {
    const view = seal([EARLY_WRITE, BASE, { ...PROBE, done: 65 }, AFTER])
    const u = unsat(evaluateObligationTree(SPEC, view, ctx()))
    assert.equal(u.code, 'probe_not_before_readback')
    assert.deepEqual(u.cause, { kind: 'not_before', relation: 'concurrent' })
    assert.deepEqual(u.citations.exchangeIds, [PROBE.id, AFTER.id])
  })
  it('fails closed when the baseline straddles the probe', () => {
    const view = seal([EARLY_WRITE, { ...BASE, done: 35 }, PROBE, AFTER])
    const u = unsat(evaluateObligationTree(SPEC, view, ctx()))
    assert.equal(u.code, 'base_not_before_probe')
    assert.deepEqual(u.cause, { kind: 'not_before', relation: 'concurrent' })
  })
  it('fails closed when an unstamped readback cannot be ordered at all', () => {
    const view = seal([EARLY_WRITE, BASE, PROBE, { ...AFTER, sent: null, done: null }])
    const u = unsat(evaluateObligationTree(SPEC, view, ctx()))
    assert.equal(u.code, 'probe_not_before_readback')
    assert.deepEqual(u.cause, { kind: 'not_before', relation: 'unordered' })
  })
})

describe('row 2: mismatched reader principal', () => {
  it('fails closed when the readback is read by another principal than the baseline', () => {
    const view = seal([EARLY_WRITE, BASE, PROBE, { ...AFTER, auth: 'Bearer reader-other' }])
    const u = unsat(evaluateObligationTree(SPEC, view, ctx()))
    assert.equal(u.code, 'reader_principal_mismatch')
    assert.ok(u.cause.kind === 'unbound' && u.cause.miss.dimension === 'principal')
    assert.equal(u.nextMove, 'bind_arms')
    assert.deepEqual(u.core, ['reader_principal_mismatch'])
  })
  it('fails closed when the readback carries no credential at all', () => {
    const view = seal([EARLY_WRITE, BASE, PROBE, { ...AFTER, auth: '' }])
    const u = unsat(evaluateObligationTree(SPEC, view, ctx()))
    assert.equal(u.code, 'reader_principal_mismatch')
    assert.equal(u.cause.kind, 'unbound')
  })
})

describe('row 3: truncated body', () => {
  for (const [label, body] of [
    ['capture-flagged truncation', rawBody('{"id":"obj-1","sta', { captureTruncated: true })],
    ['declared-length mismatch', rawBody('{"id":"obj-1","sta', { declaredBytes: 4096 })],
    ['an absent body', { kind: 'absent' } as const],
    ['a pre-parsed lossy body', { kind: 'pre_parsed_lossy' } as const],
  ] as const) {
    it(`fails closed on a readback with ${label}`, () => {
      const view = seal([EARLY_WRITE, BASE, PROBE, { ...AFTER, body }])
      const u = unsat(evaluateObligationTree(SPEC, view, ctx()))
      assert.equal(u.code, 'readback_not_whole')
      assert.ok(u.cause.kind === 'not_whole' && u.cause.envelope !== 'complete')
      assert.equal(u.nextMove, 'capture_whole_body')
    })
  }
  it('fails closed on a truncated baseline even when the readback is whole', () => {
    const body = rawBody('{"id":"obj', { captureTruncated: true })
    const view = seal([EARLY_WRITE, { ...BASE, body }, PROBE, AFTER])
    const u = unsat(evaluateObligationTree(SPEC, view, ctx()))
    assert.equal(u.code, 'baseline_not_whole')
  })
})

describe('row 4: forged / stale proof reuse', () => {
  it('does not carry a clean discharge over to a later tampered capture', () => {
    const clean = evaluateObligationTree(SPEC, seal(CLEAN), ctx())
    assert.equal(clean.ok, true)
    // The minted proofs are value-less: nothing in them can be replayed into a later evaluation.
    if (clean.ok) for (const p of clean.proofs) assert.deepEqual(Object.keys(p), [])
    const tampered = seal([EARLY_WRITE, BASE, { ...PROBE, done: 65 }, AFTER])
    unsat(evaluateObligationTree(SPEC, tampered, ctx()))
  })
  it('fails closed on exchange ids cited from a stale capture the current view never sealed', () => {
    const current = seal([
      EARLY_WRITE,
      { ...BASE, id: 'x-base-2' },
      { ...PROBE, id: 'x-probe-2' },
      { ...AFTER, id: 'x-after-2' },
    ])
    const u = unsat(evaluateObligationTree(SPEC, current, ctx()))
    assert.equal(u.code, 'base_not_before_probe')
    assert.deepEqual(u.cause, {
      kind: 'arm_unsealed',
      arm: 'base',
      fact: { kind: 'unobserved', suffix: 'exchange_not_in_view' },
    })
    assert.equal(u.nextMove, 'cite_sealed_arm')
  })
  it('throws (never discharges) when a forged view hands out handles another view sealed', () => {
    const stale = seal(CLEAN, 'stale-epoch')
    const current = seal(CLEAN)
    // Off-type forgery: the type suite pins that no structural object satisfies ObligationView.
    const forged = {
      ...current,
      ref: (id: string) => stale.ref(id),
      order: current.order.bind(current),
      placeIn: current.placeIn.bind(current),
      envelope: current.envelope.bind(current),
      rawBodyText: current.rawBodyText.bind(current),
      bind: current.bind.bind(current),
    } as unknown as ObligationView
    assert.throws(() => evaluateObligationTree(SPEC, forged, ctx()), EvidenceViewForeignRefError)
  })
})

describe('row 5: intervening mutation in the window', () => {
  for (const [label, writer, placement] of [
    ['inside the window', { id: 'x-mid', seq: 5, sent: 45, done: 50 }, 'inside'],
    ['straddling the readback', { id: 'x-mid', seq: 5, sent: 55, done: 65 }, 'overlapping'],
    ['straddling the probe', { id: 'x-mid', seq: 5, sent: 35, done: 45 }, 'overlapping'],
    ['unstamped', { id: 'x-mid', seq: 5, sent: null, done: null }, 'unplaced'],
  ] as const) {
    it(`fails closed on a writer ${label}`, () => {
      const view = seal([...CLEAN, { ...writer, method: 'POST' }])
      const u = unsat(evaluateObligationTree(SPEC, view, ctx({}, [EARLY_WRITE.id, writer.id])))
      assert.equal(u.code, 'window_unquiet')
      assert.deepEqual(u.cause, { kind: 'intruder', member: writer.id, placement })
      assert.equal(u.citations.role, 'intervening')
      assert.equal(u.nextMove, 'quiesce_window')
    })
  }
  it('fails closed on a listed writer the view never sealed', () => {
    const u = unsat(evaluateObligationTree(SPEC, seal(CLEAN), ctx({}, ['x-unsealed-writer'])))
    assert.deepEqual(u.cause, {
      kind: 'intruder',
      member: 'x-unsealed-writer',
      placement: 'unsealed',
    })
  })
})

describe('row 6: missing arm', () => {
  it('fails closed when the context omits the readback arm (off-type context)', () => {
    const arms: { base: string; probe: string; after: string } = Object.create(null)
    arms.base = BASE.id
    arms.probe = PROBE.id
    const u = unsat(
      evaluateObligationTree(SPEC, seal(CLEAN), { arms, groups: { writers: [EARLY_WRITE.id] } }),
    )
    assert.equal(u.code, 'probe_not_before_readback')
    assert.deepEqual(u.cause, {
      kind: 'arm_unsealed',
      arm: 'after',
      fact: { kind: 'unobserved', suffix: 'exchange_not_in_view' },
    })
    assert.deepEqual(u.citations.exchangeIds, [])
    // Every leaf citing the missing arm is in the UNSAT core.
    assert.deepEqual(u.core, [
      'probe_not_before_readback',
      'readback_unbound',
      'reader_principal_mismatch',
      'readback_not_whole',
      'window_unquiet',
    ])
  })
  it('fails closed when the readback was never captured', () => {
    const u = unsat(evaluateObligationTree(SPEC, seal([EARLY_WRITE, BASE, PROBE]), ctx()))
    assert.equal(u.code, 'probe_not_before_readback')
    assert.deepEqual(u.citations.exchangeIds, [AFTER.id])
  })
  it('fails closed when the writer group itself is omitted', () => {
    const groups: { writers: readonly string[] } = Object.create(null)
    const u = unsat(evaluateObligationTree(SPEC, seal(CLEAN), { arms: ctx().arms, groups }))
    assert.equal(u.code, 'window_unquiet')
    assert.equal(u.cause.kind, 'arm_unsealed')
  })
})
