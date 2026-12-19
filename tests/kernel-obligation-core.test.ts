// @kernel
/**
 * C78-W0 K1 proof-obligation IR core contract: the four value-less tokens (`Before`, `Same`, `Whole`, `Quiet`) mint
 * only from their sealed `EvidenceView` readings, the three combinators (`need`, `all`, `quiet`) compose a flat
 * conjunction, and every concurrent / unordered / unsealed / unbound / truncated / intruder input fails closed with a
 * typed UNSAT (`code` = first unmet leaf in declared order, `core` = every unmet leaf code).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type {
  EvidenceView,
  SealInput,
  SealInputRequest,
  WireBody,
} from '../src/server/kernel/evidence-view/types.ts'
import {
  all,
  evaluateObligationTree,
  need,
  quiet,
  type Before,
  type ObligationUnsat,
  type Quiet,
  type ReadbackPair,
  type Same,
  type Whole,
} from '../src/server/kernel/primitives/index.ts'

const ORIGIN = 'https://app.example.test'
const EPOCH = { id: 'obligation-epoch' }

const request = (headers: Record<string, string> = {}): SealInputRequest => ({
  origin: ORIGIN,
  method: 'GET',
  headers: { authorization: 'Bearer obligation-owner', accept: 'text/csv', ...headers },
  attestedAuthHeaders: ['authorization'],
  body: null,
})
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
  readonly headers?: Record<string, string>
  readonly body?: WireBody
}
const exchange = (a: Arm): SealInput => ({
  exchangeId: a.id,
  epoch: EPOCH,
  seq: a.seq,
  sent: a.sent,
  done: a.done,
  target: '/api/report.csv',
  status: 200,
  responseBody: a.body ?? rawBody('id,name\nrow-1,alpha\n'),
  request: request(a.headers),
})
const seal = (arms: readonly Arm[]): EvidenceView => sealLiveEvidenceView(arms.map(exchange))
const unsat = <C extends string>(r: { readonly ok: boolean }): ObligationUnsat<C> => {
  assert.equal(r.ok, false, 'expected a typed UNSAT')
  return r as ObligationUnsat<C>
}

// Host event order: `a` completes (done 20) before `b` is sent (30); `c` straddles `b`; `u` is unstamped.
const A: Arm = { id: 'x-a', seq: 1, sent: 10, done: 20 }
const B: Arm = { id: 'x-b', seq: 2, sent: 30, done: 40 }
const C: Arm = { id: 'x-c', seq: 3, sent: 35, done: 50 }
const D: Arm = { id: 'x-d', seq: 4, sent: 60, done: 70 }
const U: Arm = { id: 'x-u', seq: 5, sent: null, done: null }

const BEFORE = need({ kind: 'before', a: 'first', b: 'second' }, 'arm_not_before')

describe('Before: minted only from sealed host order `before`', () => {
  const view = seal([A, B, C, D, U])

  it('mints a frozen value-less token for a strictly ordered pair', () => {
    const r = evaluateObligationTree(BEFORE, view, {
      arms: { first: A.id, second: B.id },
      groups: {},
    })
    assert.equal(r.ok, true)
    if (!r.ok) return
    const proof: Before<'first', 'second'> = r.proofs
    assert.ok(Object.isFrozen(proof))
    assert.deepEqual(Object.keys(proof), [])
  })

  for (const [label, first, second, relation] of [
    ['concurrent (straddling)', B, C, 'concurrent'],
    ['after', B, A, 'after'],
    ['unordered (unstamped arm)', A, U, 'unordered'],
    ['self-cited', A, A, 'concurrent'],
  ] as const) {
    it(`fails closed when the pair is ${label}`, () => {
      const r = evaluateObligationTree(BEFORE, view, {
        arms: { first: first.id, second: second.id },
        groups: {},
      })
      const u = unsat<'arm_not_before'>(r)
      assert.equal(u.code, 'arm_not_before')
      assert.deepEqual(u.cause, { kind: 'not_before', relation })
      assert.deepEqual(u.citations, {
        exchangeIds: [first.id, second.id],
        scope: 'in_window',
        role: 'obligation_arm',
      })
      assert.equal(u.nextMove, 'sequence_arms')
      assert.deepEqual(u.edit, { path: [], rewitness: ['first', 'second'] })
      assert.deepEqual(u.core, ['arm_not_before'])
    })
  }

  it('fails closed on an arm the view never sealed or the context never named', () => {
    const missing = unsat(
      evaluateObligationTree(BEFORE, view, {
        arms: { first: 'x-ghost', second: B.id },
        groups: {},
      }),
    )
    assert.deepEqual(missing.cause, {
      kind: 'arm_unsealed',
      arm: 'first',
      fact: { kind: 'unobserved', suffix: 'exchange_not_in_view' },
    })
    assert.equal(missing.nextMove, 'cite_sealed_arm')
    assert.deepEqual(missing.citations.exchangeIds, ['x-ghost'])
    // A context built off-type (prototype keys never count as named arms).
    const unnamed: { first: string; second: string } = Object.create({ first: A.id })
    unnamed.second = B.id
    const u = unsat(evaluateObligationTree(BEFORE, view, { arms: unnamed, groups: {} }))
    assert.equal(u.cause.kind, 'arm_unsealed')
    assert.deepEqual(u.citations.exchangeIds, [])
  })
})

describe('Same: minted only from a view-minted bind', () => {
  const SAME = need(
    { kind: 'same', a: 'priv', b: 'probe', axis: ['origin', 'operation', 'requestPlane'] },
    'arms_unbound',
  )
  it('binds two reads on the same origin, operation and request plane', () => {
    const view = seal([A, B])
    const r = evaluateObligationTree(SAME, view, { arms: { priv: A.id, probe: B.id }, groups: {} })
    assert.equal(r.ok, true)
    if (r.ok) {
      const proof: Same<'priv', 'probe', 'origin' | 'operation' | 'requestPlane'> = r.proofs
      assert.ok(Object.isFrozen(proof))
    }
  })
  it('fails closed on request-plane drift, self-citation and an empty axis', () => {
    const view = seal([A, { ...B, headers: { 'x-report-view': 'summary' } }])
    const drift = unsat(
      evaluateObligationTree(SAME, view, { arms: { priv: A.id, probe: B.id }, groups: {} }),
    )
    assert.equal(drift.code, 'arms_unbound')
    assert.ok(drift.cause.kind === 'unbound' && drift.cause.miss.dimension === 'requestPlane')
    assert.equal(drift.nextMove, 'bind_arms')
    const self = unsat(
      evaluateObligationTree(SAME, view, { arms: { priv: A.id, probe: A.id }, groups: {} }),
    )
    assert.equal(self.cause.kind, 'unbound')
    const empty = need({ kind: 'same', a: 'priv', b: 'probe', axis: [] }, 'no_axis')
    const none = unsat(
      evaluateObligationTree(empty, seal([A, B]), {
        arms: { priv: A.id, probe: B.id },
        groups: {},
      }),
    )
    assert.equal(none.cause.kind, 'unbound')
  })
})

describe('Whole: minted only from attested complete raw response text', () => {
  const WHOLE = need({ kind: 'whole', a: 'arm' }, 'body_not_whole')
  it('mints for a complete raw-wire body', () => {
    const r = evaluateObligationTree(WHOLE, seal([A]), { arms: { arm: A.id }, groups: {} })
    assert.equal(r.ok, true)
    if (r.ok) {
      const proof: Whole<'arm'> = r.proofs
      assert.ok(Object.isFrozen(proof))
    }
  })
  for (const [label, body] of [
    ['capture-flagged truncation', rawBody('id,name\nrow-1', { captureTruncated: true })],
    ['declared-length mismatch', rawBody('id,name\nrow-1', { declaredBytes: 4096 })],
    ['an absent body', { kind: 'absent' } as const],
    ['a pre-parsed lossy body', { kind: 'pre_parsed_lossy' } as const],
  ] as const) {
    it(`fails closed on ${label}`, () => {
      const view = seal([{ ...A, body }])
      const u = unsat(evaluateObligationTree(WHOLE, view, { arms: { arm: A.id }, groups: {} }))
      assert.equal(u.code, 'body_not_whole')
      assert.ok(u.cause.kind === 'not_whole' && u.cause.envelope !== 'complete')
      assert.ok(u.cause.kind === 'not_whole' && u.cause.body !== 'observed')
      assert.equal(u.nextMove, 'capture_whole_body')
    })
  }
})

describe('Quiet: every group member placed outside the window on both arms', () => {
  const QUIET = quiet('open', 'close', 'writers', 'window_unquiet')
  const view = seal([A, B, C, D, U])
  const run = (open: Arm, close: Arm, writers: readonly string[]) =>
    evaluateObligationTree(QUIET, view, {
      arms: { open: open.id, close: close.id },
      groups: { writers },
    })

  it('mints when members lie before or after the window, and for an empty group', () => {
    const r = run(B, C, [A.id, D.id])
    assert.equal(r.ok, true)
    if (r.ok) {
      const proof: Quiet<'open', 'close', 'writers'> = r.proofs
      assert.ok(Object.isFrozen(proof))
    }
    assert.equal(run(B, C, []).ok, true)
  })
  for (const [label, open, close, member, placement] of [
    ['inside', A, D, B.id, 'inside'],
    ['straddling the open arm', B, D, C.id, 'overlapping'],
    ['unstamped', A, D, U.id, 'unplaced'],
    ['never sealed', A, D, 'x-ghost', 'unsealed'],
    ['a window arm itself', A, D, A.id, 'overlapping'],
  ] as const) {
    it(`fails closed on an intruder ${label}`, () => {
      const u = unsat(run(open, close, [member]))
      assert.equal(u.code, 'window_unquiet')
      assert.deepEqual(u.cause, { kind: 'intruder', member, placement })
      assert.deepEqual(u.citations, {
        exchangeIds: [member],
        scope: 'in_window',
        role: 'intervening',
      })
      assert.equal(u.nextMove, 'quiesce_window')
    })
  }
  it('fails closed on an inverted window (placed before the open arm but after the close arm)', () => {
    // Window D -> A is inverted: B is after A (the close) yet before D (the open).
    const u = unsat(run(D, A, [B.id]))
    assert.equal(u.cause.kind, 'intruder')
  })
  it('fails closed on a group the context never listed', () => {
    const groups: { writers: readonly string[] } = Object.create({ writers: [] })
    const u = unsat(
      evaluateObligationTree(QUIET, view, { arms: { open: A.id, close: D.id }, groups }),
    )
    assert.deepEqual(u.cause, {
      kind: 'arm_unsealed',
      arm: 'writers',
      fact: { kind: 'unobserved', suffix: 'exchange_not_in_view' },
    })
  })
})

describe('all: flat conjunction with a declared-order UNSAT core', () => {
  const view = seal([A, B, C, D, { ...U, body: rawBody('x', { captureTruncated: true }) }])
  const SPEC = all(
    need({ kind: 'before', a: 'base', b: 'probe' }, 'base_not_before_probe'),
    need({ kind: 'before', a: 'probe', b: 'after' }, 'probe_not_before_after'),
    need(
      { kind: 'same', a: 'base', b: 'after', axis: ['origin', 'operation', 'requestPlane'] },
      'readback_unbound',
    ),
    need({ kind: 'whole', a: 'after' }, 'readback_not_whole'),
    quiet('probe', 'after', 'others', 'readback_unquiet'),
  )

  it('returns one proof per leaf, typed as a ReadbackPair plus Whole and Quiet', () => {
    const r = evaluateObligationTree(SPEC, view, {
      arms: { base: A.id, probe: B.id, after: D.id },
      groups: { others: [A.id] },
    })
    assert.equal(r.ok, true)
    if (!r.ok) return
    const [b1, b2, same, whole, q] = r.proofs
    const pair: ReadbackPair<'base', 'probe', 'after'> = [b1, b2, same]
    const rest: readonly [Whole<'after'>, Quiet<'probe', 'after', 'others'>] = [whole, q]
    assert.equal(pair.length + rest.length, 5)
    assert.ok(Object.isFrozen(r.proofs))
  })

  it('reports the first unmet leaf in declared order and every unmet leaf in the core', () => {
    const r = evaluateObligationTree(SPEC, view, {
      arms: { base: A.id, probe: C.id, after: U.id },
      groups: { others: [B.id] },
    })
    const u = unsat(r)
    assert.equal(u.code, 'probe_not_before_after')
    assert.deepEqual(u.edit, { path: [1], rewitness: ['probe', 'after'] })
    assert.deepEqual(u.core, ['probe_not_before_after', 'readback_not_whole', 'readback_unquiet'])
  })
})
