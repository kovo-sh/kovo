/**
 * EvidenceView core contract (C60 Wave 0): closure-keyed ownership, host-window order and placement, lossless
 * query / raw-wire JSON decode, envelope completeness, the unpruned walk, and claim taint boxes.
 * The registered-ceiling equality pins live here because the kernel leaf mirrors them (it cannot import budgets).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  BROKER_RESPONSE_BODY_HARD_MAX_BYTES,
  WITNESS_FLIGHT_MAX_STRUCTURAL_NODES,
} from '../src/server/run-safety-budgets.ts'
import {
  assessViewOwnership,
  corroborateClaim,
  EXACT_WIRE_SCALAR,
  foldPlacementForCredit,
  foldPlacementForVeto,
  sealLiveEvidenceView,
  sealOfflineSnapshotForTests,
  vetoFromClaim,
  wrapClaim,
} from '../src/server/kernel/evidence-view/seal.ts'
import {
  EvidenceViewForeignRefError,
  type EvidenceView,
  type SealInputExchange,
  type WireBody,
  type WireScalar,
} from '../src/server/kernel/evidence-view/types.ts'
import {
  assessEnvelopeCompleteness,
  walkPayload,
} from '../src/server/kernel/evidence-view/wire-completeness.ts'
import type { Attested, AttestedExchangeRef } from '../src/shared/brands.ts'

const rawBody = (
  text: string,
  extra: Partial<Extract<WireBody, { kind: 'raw_wire' }>> = {},
): WireBody => ({
  kind: 'raw_wire',
  text,
  wireBytes: new TextEncoder().encode(text).length,
  declaredBytes: null,
  captureTruncated: false,
  ...extra,
})

const exchange = (
  exchangeId: string,
  seq: number,
  stamps: readonly [number, number] | null,
  over: Partial<SealInputExchange> = {},
): SealInputExchange => ({
  exchangeId,
  epoch: { id: 'epoch-1' },
  seq,
  sent: stamps?.[0] ?? null,
  done: stamps?.[1] ?? null,
  target: `/api/items/${exchangeId}`,
  status: 200,
  responseBody: rawBody('{"id":"item-1","owner":"tenant-a","tags":["x"]}'),
  ...over,
})

function refOf(view: EvidenceView, id: string): AttestedExchangeRef {
  const ref = view.ref(id)
  if ('kind' in ref) throw new Error(`no ref ${id}`)
  return ref
}

function jsonOf(view: EvidenceView, id: string): Attested<unknown> {
  const att = view.responseJson(refOf(view, id))
  if ('kind' in att) throw new Error(`no json ${id}: ${att.suffix}`)
  return att
}

const isForeign = (err: unknown): boolean => err instanceof EvidenceViewForeignRefError

describe('EvidenceView ownership is identity, never structure', () => {
  const a = sealLiveEvidenceView([exchange('prb', 1, [1, 2])])
  const b = sealLiveEvidenceView([exchange('prb', 1, [1, 2])])

  it('reads its own attested value and rejects a foreign view or a spread clone', () => {
    const att = jsonOf(a, 'prb')
    assert.deepEqual(a.read(att), { id: 'item-1', owner: 'tenant-a', tags: ['x'] })
    assert.throws(
      () => b.read(att),
      isForeign,
      'a structurally identical foreign view must not read it',
    )
    assert.throws(() => a.read({ ...att }), isForeign, 'a spread clone is a different identity')
    assert.throws(() => a.order(refOf(b, 'prb'), refOf(a, 'prb')), isForeign)
    assert.throws(() => a.read(Object.freeze({ ...att })), isForeign)
  })

  it('freezes attested JSON so a reader cannot rewrite it for the next reader', () => {
    const value = a.read(jsonOf(a, 'prb'))
    assert.ok(Object.isFrozen(value))
    assert.equal(Reflect.set(Object(value), 'owner', 'tenant-b'), false)
  })

  it('folds ownership over every cited handle without throwing', () => {
    const own = refOf(a, 'prb')
    assert.deepEqual(assessViewOwnership(a, [own, jsonOf(a, 'prb')]), { kind: 'owned' })
    assert.deepEqual(assessViewOwnership(a, [own, { ...own }]), { kind: 'foreign', index: 1 })
    assert.deepEqual(assessViewOwnership(a, [refOf(b, 'prb')]), { kind: 'foreign', index: 0 })
    assert.deepEqual(a.ref('missing'), { kind: 'unobserved', suffix: 'exchange_not_in_view' })
  })

  it('rejects duplicate or empty exchange ids at seal time', () => {
    assert.throws(
      () => sealLiveEvidenceView([exchange('x', 1, null), exchange('x', 2, null)]),
      TypeError,
    )
    assert.throws(() => sealLiveEvidenceView([exchange('', 1, null)]), TypeError)
  })
})

describe('order and window placement route through host-window stamps', () => {
  const live = sealLiveEvidenceView([
    exchange('open', 1, [1, 2]),
    exchange('mid', 2, [3, 4]),
    exchange('close', 3, [5, 6]),
    exchange('late', 4, [7, 8]),
    exchange('straddle', 5, [2, 6]),
    exchange('unstamped', 6, null),
    exchange('other-epoch', 7, [9, 10], { epoch: { id: 'epoch-2' } }),
  ])
  const r = (id: string) => refOf(live, id)
  const window = { open: r('open'), close: r('close') }

  it('orders stamped same-epoch arms and refuses seq-only order under live custody', () => {
    assert.equal(live.order(r('open'), r('mid')), 'before')
    assert.equal(live.order(r('late'), r('mid')), 'after')
    assert.equal(live.order(r('mid'), r('straddle')), 'concurrent')
    assert.equal(live.order(r('open'), r('unstamped')), 'unordered')
    assert.equal(live.order(r('open'), r('other-epoch')), 'unordered')
  })

  it('places arms inside, outside, overlapping or unplaced', () => {
    assert.equal(live.placeIn(r('mid'), window), 'inside')
    assert.equal(live.placeIn(r('late'), window), 'after')
    assert.equal(live.placeIn(r('open'), { open: r('mid'), close: null }), 'before')
    assert.equal(live.placeIn(r('straddle'), window), 'overlapping')
    assert.equal(live.placeIn(r('unstamped'), window), 'unplaced')
    assert.equal(live.placeIn(r('other-epoch'), { open: r('open'), close: null }), 'unplaced')
  })

  it('offline snapshots keep the seq-only fallback for wholly unstamped transcripts', () => {
    const offline = sealOfflineSnapshotForTests([exchange('a', 1, null), exchange('b', 2, null)])
    assert.equal(offline.order(refOf(offline, 'a'), refOf(offline, 'b')), 'before')
    const liveTwin = sealLiveEvidenceView([exchange('a', 1, null), exchange('b', 2, null)])
    assert.equal(liveTwin.order(refOf(liveTwin, 'a'), refOf(liveTwin, 'b')), 'unordered')
  })

  it('vetoes stand unless provably outside; credit needs provably inside', () => {
    assert.deepEqual(
      (['before', 'inside', 'overlapping', 'after', 'unplaced'] as const).map(foldPlacementForVeto),
      [false, true, true, false, true],
    )
    assert.deepEqual(foldPlacementForCredit('inside'), { credited: true })
    assert.deepEqual(foldPlacementForCredit('unplaced'), {
      kind: 'unobserved',
      suffix: 'window_unplaced',
    })
    assert.deepEqual(foldPlacementForCredit('overlapping'), {
      kind: 'unobserved',
      suffix: 'window_overlap',
    })
    assert.deepEqual(foldPlacementForCredit('after'), {
      kind: 'contradicted',
      suffix: 'placed_outside_window',
    })
  })
})

describe('lossless query multi-map', () => {
  const query = (target: string) => {
    const view = sealLiveEvidenceView([exchange('q', 1, [1, 2], { target })])
    const out = view.query(refOf(view, 'q'))
    return 'kind' in out ? out : Object.fromEntries(view.read(out))
  }

  it('attests a single-valued query and rejects repeated decoded keys or a second ?', () => {
    assert.deepEqual(query('/items?id=1&view=full+page'), { id: '1', view: 'full page' })
    assert.deepEqual(query('/items'), {})
    assert.deepEqual(query('/items?id=1&id=2'), {
      kind: 'contradicted',
      suffix: 'query_duplicate_key',
    })
    assert.deepEqual(query('/items?id=1&%69d=2'), {
      kind: 'contradicted',
      suffix: 'query_duplicate_key',
    })
    assert.deepEqual(query('/items?id=1?id=2'), {
      kind: 'contradicted',
      suffix: 'query_second_question_mark',
    })
    assert.deepEqual(query('/items?id=%E0%A4%A'), {
      kind: 'unobserved',
      suffix: 'query_undecodable',
    })
  })
})

describe('raw-wire JSON decode and envelope completeness', () => {
  const decode = (responseBody: WireBody) => {
    const view = sealLiveEvidenceView([exchange('j', 1, [1, 2], { responseBody })])
    return view.responseJson(refOf(view, 'j'))
  }

  it('never decodes a pre-parsed lossy, cut, absent or malformed body', () => {
    const fact = (suffix: string) => ({ kind: 'unobserved', suffix })
    assert.deepEqual(decode({ kind: 'pre_parsed_lossy' }), fact('pre_parsed_lossy'))
    assert.deepEqual(decode({ kind: 'absent' }), fact('envelope_absent'))
    assert.deepEqual(
      decode(rawBody('{"a":1}', { captureTruncated: true })),
      fact('envelope_truncated'),
    )
    assert.deepEqual(decode(rawBody('{"a":1}', { declaredBytes: 99 })), fact('envelope_truncated'))
    assert.deepEqual(decode(rawBody('{"a":1}', { wireBytes: 99 })), fact('envelope_truncated'))
    assert.deepEqual(decode(rawBody('{"a":')), fact('json_malformed'))
  })

  it('pins the envelope ceiling to the registered broker body ceiling', () => {
    const at = BROKER_RESPONSE_BODY_HARD_MAX_BYTES
    const body = (wireBytes: number): WireBody => ({
      kind: 'raw_wire',
      text: 'x'.repeat(wireBytes),
      wireBytes,
      declaredBytes: wireBytes,
      captureTruncated: false,
    })
    assert.deepEqual(assessEnvelopeCompleteness(body(at)), {
      kind: 'truncated',
      cause: 'at_registered_ceiling',
    })
    assert.deepEqual(assessEnvelopeCompleteness(body(at - 1)), {
      kind: 'complete',
      wireBytes: at - 1,
    })
  })
})

describe('unpruned payload walk', () => {
  const view = sealLiveEvidenceView([
    exchange('w', 1, [1, 2], { responseBody: rawBody('{"a":[{"b":{"secret-key":"v"}}],"n":0}') }),
  ])
  const payload = jsonOf(view, 'w')

  it('finds leaves and keys at any depth and mints an owned proof for an exhaustive absence', () => {
    assert.deepEqual(view.walk(payload, 'v'), {
      kind: 'present',
      needle: 'v',
      path: ['a', 0, 'b', 'secret-key'],
    })
    assert.equal(view.walk(payload, 'secret-key').kind, 'present')
    const absent = view.walk(payload, 'tenant-b')
    assert.equal(absent.kind, 'absent')
    assert.ok(absent.kind === 'absent' && view.owns(absent.proof))
    assert.ok(absent.kind === 'absent' && !view.owns({ ...absent.proof }))
    assert.throws(() => view.walk({ ...payload }, 'v'), isForeign)
  })

  it('pins the walk ceiling to the registered structural-node ceiling', () => {
    const fits = Array.from({ length: WITNESS_FLIGHT_MAX_STRUCTURAL_NODES - 1 }, () => 0)
    assert.deepEqual(walkPayload(fits, 'needle'), { kind: 'exhausted' })
    assert.deepEqual(walkPayload([...fits, 0], 'needle'), { kind: 'ceiling' })
  })

  it('never credits an absence over a non-JSON attested container (query map, Set, class instance)', () => {
    const q = sealLiveEvidenceView([exchange('q', 1, [1, 2], { target: '/x?canary=c4n4ry' })])
    const query = q.query(refOf(q, 'q'))
    assert.ok(q.owns(query as Attested<unknown>))
    const walked = q.walk(query as Attested<unknown>, 'c4n4ry')
    assert.deepEqual(walked, {
      kind: 'unwalked',
      fact: { kind: 'unobserved', suffix: 'walk_ceiling' },
    })
    assert.deepEqual(walkPayload({ a: [new Set(['x'])] }, 'x'), { kind: 'ceiling' })
    assert.deepEqual(walkPayload(Object.create(null), 'x'), { kind: 'exhausted' })
  })
})

describe('claims are taint boxes that only veto or corroborate the wire', () => {
  const view = sealLiveEvidenceView([exchange('c', 1, [1, 2], { status: 204 })])
  const status = view.status(refOf(view, 'c'))

  it('returns the attested wire handle on agreement, never the claim', () => {
    assert.equal(corroborateClaim(view, wrapClaim(204), status, EXACT_WIRE_SCALAR), status)
    assert.deepEqual(corroborateClaim(view, wrapClaim(200), status, EXACT_WIRE_SCALAR), {
      kind: 'contradicted',
      suffix: 'claim_contradicts_wire',
    })
  })

  it('fails closed on structured claims, forged checks and foreign observations', () => {
    // Untyped tool args reaching the kernel: the types say scalar, the runtime value is an args bag.
    const argsBag: WireScalar = JSON.parse('{"status":204}')
    const structured = wrapClaim(argsBag)
    assert.deepEqual(corroborateClaim(view, structured, status, EXACT_WIRE_SCALAR), {
      kind: 'unobserved',
      suffix: 'claim_unnarrowed_args',
    })
    assert.throws(
      () => corroborateClaim(view, wrapClaim(204), status, { ...EXACT_WIRE_SCALAR }),
      isForeign,
    )
    const other = sealLiveEvidenceView([exchange('c', 1, [1, 2], { status: 204 })])
    assert.throws(
      () => corroborateClaim(other, wrapClaim(204), status, EXACT_WIRE_SCALAR),
      isForeign,
    )
  })

  it('a present claim vetoes as unobserved; an absent claim is no veto', () => {
    assert.deepEqual(vetoFromClaim(wrapClaim('denied')), {
      kind: 'unobserved',
      suffix: 'claim_uncorroborated',
    })
    assert.equal(vetoFromClaim(wrapClaim(null)), null)
    assert.throws(() => vetoFromClaim(Object.freeze({}) as never), isForeign)
  })
})
