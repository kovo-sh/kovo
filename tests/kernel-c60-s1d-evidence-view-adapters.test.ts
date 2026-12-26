/**
 * C60-S1D: EvidenceView production seal adapters (witnessed / fact-graph / transcript sources) and request-plane
 * accessors. Pure, sync, <1s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import {
  assessDecodedValue,
  EvidenceViewForeignRefError,
  type EvidenceView,
  type SealInputRequestedExchange,
  type WalkPresence,
} from '../src/server/kernel/evidence-view/types.ts'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const epoch = { id: 'round-1' }
const isForeign = (err: unknown): boolean => err instanceof EvidenceViewForeignRefError

function refOf(view: EvidenceView, id: string): AttestedExchangeRef {
  const ref = view.ref(id)
  if ('kind' in ref) throw new Error(`no ref for ${id}: ${ref.suffix}`)
  return ref
}

const witnessed = (
  id: string,
  seq: number,
  over: Partial<WitnessedWireExchange> = {},
): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(id),
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/items/item-1',
    status: 200,
    principal: 'bob',
    requestHeaders: { authorization: 'Bearer s1d-bob', accept: ['application/json', 'text/plain'] },
    responseHeaders: { 'content-type': 'application/json', 'set-cookie': ['a=1', 'b=2'] },
    responseBody: '{"id":"item-1","tags":["x"]}',
    sentOrder: seq * 10,
    doneOrder: seq * 10 + 1,
    ...over,
  })

const fact = (
  id: string,
  seq: number,
  over: Partial<RawFactExchangeInput> = {},
): RawFactExchangeInput => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/items/item-1',
  status: 200,
  requestHeaders: { authorization: 'Bearer s1d-bob' },
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{"id":"item-1"}',
  ...over,
})

const entry = (
  id: string,
  seq: number | undefined,
  step: Partial<HydratableEntry['step']> = {},
): HydratableEntry => ({
  exchangeId: id,
  ...(seq === undefined ? {} : { seq }),
  origin: ORIGIN,
  step: {
    arm: 'probe',
    method: 'GET',
    pathAndQuery: '/api/items/item-1',
    status: 200,
    actor: { handle: 'bob' },
    requestHeaders: { authorization: 'Bearer s1d-bob' },
    body: '{"id":"item-1"}',
    ...step,
  },
})

/** A plain requested exchange (no wire carrier), sealed under live custody. */
const plain = (
  id: string,
  target: string,
  body: string | null,
  over: Partial<SealInputRequestedExchange> = {},
): SealInputRequestedExchange => ({
  exchangeId: id,
  epoch,
  seq: 1,
  sent: 1,
  done: 2,
  target,
  status: 200,
  responseBody: {
    kind: 'raw_wire',
    text: '{"ok":true}',
    wireBytes: 11,
    declaredBytes: null,
    captureTruncated: false,
  },
  request: {
    origin: ORIGIN,
    method: body === null ? 'GET' : 'POST',
    headers: { 'content-type': 'application/json' },
    attestedAuthHeaders: [],
    body,
  },
  ...over,
})

describe('witnessed-exchange adapter', () => {
  it('cites host-sealed exchanges by signed id and keeps multi-value headers in recorded order', () => {
    const view = sealLiveEvidenceView({
      kind: 'witnessed_exchanges',
      epoch,
      custody: 'live_custody',
      exchanges: [witnessed('w-a', 1), witnessed('w-b', 2)],
    })
    const [a, b] = [refOf(view, 'w-a'), refOf(view, 'w-b')]
    assert.equal(view.order(a, b), 'before')
    assert.equal(view.read(view.status(a)), 200)
    const accept = view.wireHeaders(a, 'request', 'Accept')
    assert.ok(Array.isArray(accept))
    assert.deepEqual(
      accept.map(h => view.read(h)),
      ['application/json', 'text/plain'],
    )
    const cookies = view.wireHeaders(a, 'response', 'set-cookie')
    assert.ok(Array.isArray(cookies))
    assert.deepEqual(
      cookies.map(h => view.read(h)),
      ['a=1', 'b=2'],
    )
    const raw = view.rawBodyText(a, 'response')
    assert.ok(!('kind' in raw))
    assert.equal(view.read(raw), '{"id":"item-1","tags":["x"]}')
  })

  it('leaves out unsealed, unanswered and binary-only exchanges as explicit facts', () => {
    const spread = { ...witnessed('w-spread', 1) } as WitnessedWireExchange
    const view = sealLiveEvidenceView({
      kind: 'witnessed_exchanges',
      epoch,
      custody: 'live_custody',
      exchanges: [
        spread,
        witnessed('w-null', 2, { status: null }),
        witnessed('w-bin', 3, {
          responseBody: null,
          responseBodyBase64: 'e30=',
          responseBodyTruncated: false,
        }),
      ],
    })
    assert.deepEqual(view.ref('w-spread'), { kind: 'unobserved', suffix: 'exchange_unsealable' })
    assert.deepEqual(view.ref('w-null'), { kind: 'unobserved', suffix: 'envelope_absent' })
    assert.deepEqual(view.ref('w-missing'), { kind: 'unobserved', suffix: 'exchange_not_in_view' })
    const bin = refOf(view, 'w-bin')
    assert.deepEqual(view.envelope(bin), { kind: 'truncated', cause: 'capture_flagged' })
    assert.deepEqual(view.rawBodyText(bin, 'response'), {
      kind: 'unobserved',
      suffix: 'envelope_truncated',
    })
  })

  it('a declared length that disagrees with the body is a truncated envelope', () => {
    const view = sealLiveEvidenceView({
      kind: 'witnessed_exchanges',
      epoch,
      custody: 'live_custody',
      exchanges: [
        witnessed('w-cl', 1, { responseHeaders: { 'content-length': ['5', '9'] } }),
        witnessed('w-gz', 2, {
          responseHeaders: { 'content-length': '3', 'content-encoding': 'gzip' },
        }),
      ],
    })
    assert.deepEqual(view.envelope(refOf(view, 'w-cl')), {
      kind: 'truncated',
      cause: 'declared_length_mismatch',
    })
    assert.equal(view.envelope(refOf(view, 'w-gz')).kind, 'complete')
  })
})

describe('fact-graph adapter', () => {
  it('orders by validated host order and never decodes a pre-parsed-only request body', () => {
    const graph = buildEvidenceFactGraph({
      exchanges: [
        fact('f-a', 1, { sentOrder: 1, doneOrder: 2 }),
        fact('f-b', 2, {
          sentOrder: 3,
          doneOrder: 4,
          method: 'POST',
          pathAndQuery: '/api/items',
          requestJson: { title: 'x' },
        }),
      ],
    })
    const view = sealLiveEvidenceView({
      kind: 'fact_exchanges',
      epoch,
      custody: 'live_custody',
      exchanges: graph.exchanges,
    })
    const [a, b] = [refOf(view, 'f-a'), refOf(view, 'f-b')]
    assert.equal(view.order(a, b), 'before')
    assert.deepEqual(view.decodedOperation(b), {
      ok: false,
      source: 'pre_parsed_lossy',
      reason: 'pre_parsed_lossy',
    })
    assert.deepEqual(view.rawBodyText(b, 'request'), {
      kind: 'unobserved',
      suffix: 'pre_parsed_lossy',
    })
    assert.equal(view.walkPayload(b, 'request', 'x').kind, 'unwalked')
    assert.equal(view.isUnnarrowedArgs(b), true)
    const op = view.decodedOperation(a)
    assert.ok(op.ok)
    assert.equal(op.value.transport, 'rest')
  })
})

describe('custody: live stamps, legacy host-window rule, mixed clocks', () => {
  const mixed = buildEvidenceFactGraph({
    exchanges: [
      fact('m-open', 1, { sentOrder: 1, doneOrder: 2 }),
      fact('m-x', 2),
      fact('m-close', 3, { sentOrder: 5, doneOrder: 6 }),
    ],
  }).exchanges

  it('live custody leaves an unstamped arm unordered and unplaced', () => {
    const view = sealLiveEvidenceView({
      kind: 'fact_exchanges',
      epoch,
      custody: 'live_custody',
      exchanges: mixed,
    })
    const [open, x, close] = ['m-open', 'm-x', 'm-close'].map(id => refOf(view, id))
    assert.equal(view.order(open, x), 'unordered')
    assert.equal(view.placeIn(x, { open, close }), 'unplaced')
    assert.equal(view.order(open, close), 'before')
  })

  it('legacy host-window custody fails closed on mixed clocks, never fabricating a stamp', () => {
    const view = sealLiveEvidenceView({
      kind: 'fact_exchanges',
      epoch,
      custody: 'legacy_host_window',
      exchanges: mixed,
    })
    const [open, x, close] = ['m-open', 'm-x', 'm-close'].map(id => refOf(view, id))
    assert.equal(view.order(open, x), 'unordered')
    assert.equal(view.placeIn(x, { open, close }), 'unplaced')
  })

  it('legacy host-window custody keeps the seq fallback for wholly unstamped transcripts', () => {
    const view = sealLiveEvidenceView({
      kind: 'hydratable_entries',
      epoch,
      custody: 'legacy_host_window',
      entries: [entry('h-open', 1), entry('h-x', 2), entry('h-close', 3)],
    })
    const [open, x, close] = ['h-open', 'h-x', 'h-close'].map(id => refOf(view, id))
    assert.equal(view.order(open, x), 'before')
    assert.equal(view.placeIn(x, { open, close }), 'inside')
    const live = sealLiveEvidenceView({
      kind: 'hydratable_entries',
      epoch,
      custody: 'live_custody',
      entries: [entry('h-open', 1), entry('h-x', 2)],
    })
    assert.equal(live.order(refOf(live, 'h-open'), refOf(live, 'h-x')), 'unordered')
  })
})

describe('hydratable-entry adapter', () => {
  it('admits only a recorded wire target and keeps a pre-parsed-only body lossy', () => {
    const view = sealLiveEvidenceView({
      kind: 'hydratable_entries',
      epoch,
      custody: 'legacy_host_window',
      entries: [
        entry('h-route', 1, { pathAndQuery: undefined, route: '/api/items/:id' }),
        entry('h-noseq', undefined),
        entry('h-json', 2, {
          method: 'POST',
          requestJson: { a: 1 },
          body: undefined,
          json: { ok: 1 },
        }),
      ],
    })
    assert.deepEqual(view.ref('h-route'), { kind: 'unobserved', suffix: 'exchange_unsealable' })
    assert.deepEqual(view.ref('h-noseq'), { kind: 'unobserved', suffix: 'exchange_unsealable' })
    const json = refOf(view, 'h-json')
    assert.equal(view.decodedOperation(json).source, 'pre_parsed_lossy')
    assert.deepEqual(view.envelope(json), { kind: 'pre_parsed_lossy' })
    assert.deepEqual(view.wireHeaders(json, 'response', 'content-type'), {
      kind: 'unobserved',
      suffix: 'headers_unrecorded',
    })
  })
})

describe('request-plane accessors', () => {
  const view = sealLiveEvidenceView([
    plain('ok', '/api/items?b=2&a=1', '{"title":"t","n":1}'),
    plain('dup-json', '/api/items', '{"title":"t","title":"u"}', {
      exchangeId: 'dup-json',
      seq: 2,
    }),
    plain('dup-query', '/api/items?id=x&id=y&a=1', null, { seq: 3 }),
    plain('second-q', '/api/items?a=1?b=2', null, { seq: 4 }),
    plain('bad-query', '/api/items?a=%E0%A4%A', null, { seq: 5 }),
    plain('nested', '/api/items', '{"filter":{"owner":"x"}}', { seq: 6 }),
    plain('opaque', '/graphql', '{"extensions":{"persistedQuery":{"version":1}}}', { seq: 7 }),
  ])
  const r = (id: string) => refOf(view, id)

  it('decodes the observed operation from raw wire custody only', () => {
    const ok = view.decodedOperation(r('ok'))
    assert.ok(ok.ok)
    assert.equal(ok.value.transport, 'rest')
    assert.equal(view.isUnnarrowedArgs(r('ok')), false)
    assert.equal(view.isUnnarrowedArgs(r('nested')), true)
  })

  it('contradicts repeated JSON / query keys and a second `?`; an undecodable query is unobserved', () => {
    const fold = (id: string) => assessDecodedValue(view.decodedOperation(r(id)))
    assert.deepEqual(fold('dup-json'), { kind: 'contradicted', suffix: 'json_duplicate_key' })
    assert.deepEqual(fold('dup-query'), { kind: 'contradicted', suffix: 'query_duplicate_key' })
    assert.deepEqual(fold('second-q'), {
      kind: 'contradicted',
      suffix: 'query_second_question_mark',
    })
    assert.deepEqual(fold('bad-query'), { kind: 'unobserved', suffix: 'query_undecodable' })
    // A codec sentinel opId (here an invalid persisted-query envelope) names no observed operation.
    assert.deepEqual(fold('opaque'), { kind: 'unobserved', suffix: 'operation_opaque' })
    assert.equal(view.isUnnarrowedArgs(r('opaque')), true)
    assert.deepEqual(assessDecodedValue(view.queryPairs(r('second-q'))), {
      kind: 'contradicted',
      suffix: 'query_second_question_mark',
    })
  })

  it('keeps query pairs in exact wire order with repeated keys (never sorted or folded)', () => {
    assert.deepEqual(view.queryPairs(r('dup-query')), {
      ok: true,
      source: 'raw_wire',
      value: [
        ['id', 'x'],
        ['id', 'y'],
        ['a', '1'],
      ],
    })
    const ok = view.queryPairs(r('ok'))
    assert.ok(ok.ok)
    assert.deepEqual(ok.value, [
      ['b', '2'],
      ['a', '1'],
    ])
  })

  it('walks the request plane, refuses a repeated-key body, and folds for credit / veto', () => {
    const present = view.walkPayload(r('ok'), 'request', 't')
    assert.equal(present.kind, 'present')
    assert.deepEqual(view.foldWalkForCredit(present, 'present'), { credited: true })
    const absent = view.walkPayload(r('ok'), 'request', 'zz')
    assert.equal(absent.kind, 'absent')
    assert.deepEqual(view.foldWalkForCredit(absent, 'absent'), { credited: true })
    assert.deepEqual(view.foldWalkForCredit(absent, 'present'), {
      kind: 'contradicted',
      suffix: 'walk_presence_mismatch',
    })
    assert.equal(view.foldWalkForVeto(absent, 'present'), false)
    const dup = view.walkPayload(r('dup-json'), 'request', 't')
    assert.deepEqual(dup, {
      kind: 'unwalked',
      fact: { kind: 'contradicted', suffix: 'json_duplicate_key' },
    })
    assert.equal(view.foldWalkForVeto(dup, 'present'), true)
    assert.equal(view.foldWalkForVeto(dup, 'absent'), true)
    assert.deepEqual(view.foldWalkForCredit(dup, 'absent'), dup.fact)
    const response = view.walkPayload(r('ok'), 'response', true)
    assert.equal(response.kind, 'present')
  })

  it('a GET with no body never walks the request plane and has no raw request text', () => {
    assert.deepEqual(view.walkPayload(r('dup-query'), 'request', 'x'), {
      kind: 'unwalked',
      fact: { kind: 'unobserved', suffix: 'envelope_absent' },
    })
    assert.deepEqual(view.rawBodyText(r('dup-query'), 'request'), {
      kind: 'unobserved',
      suffix: 'envelope_absent',
    })
  })

  it('reads the request header record of a plain exchange; its response plane is unrecorded', () => {
    const ct = view.wireHeaders(r('ok'), 'request', 'CONTENT-TYPE')
    assert.ok(Array.isArray(ct))
    assert.deepEqual(
      ct.map(h => view.read(h)),
      ['application/json'],
    )
    assert.deepEqual(view.wireHeaders(r('ok'), 'response', 'content-type'), {
      kind: 'unobserved',
      suffix: 'headers_unrecorded',
    })
  })

  it('throws on foreign, cloned or forged handles and proofs', () => {
    const other = sealLiveEvidenceView([plain('ok', '/api/items', null)])
    const foreign = refOf(other, 'ok')
    const clone = { ...r('ok') } as AttestedExchangeRef
    for (const handle of [foreign, clone]) {
      assert.throws(() => view.decodedOperation(handle), isForeign)
      assert.throws(() => view.queryPairs(handle), isForeign)
      assert.throws(() => view.wireHeaders(handle, 'request', 'accept'), isForeign)
      assert.throws(() => view.walkPayload(handle, 'request', 'x'), isForeign)
      assert.throws(() => view.rawBodyText(handle, 'response'), isForeign)
      assert.throws(() => view.isUnnarrowedArgs(handle), isForeign)
    }
    const foreignAbsent = other.walkPayload(foreign, 'response', 'zz')
    assert.equal(foreignAbsent.kind, 'absent')
    assert.throws(() => view.foldWalkForCredit(foreignAbsent, 'absent'), isForeign)
    assert.throws(() => view.foldWalkForVeto(foreignAbsent, 'present'), isForeign)
    const forged = { kind: 'absent', needle: 'zz', proof: {} } as WalkPresence<string>
    assert.throws(() => view.foldWalkForCredit(forged, 'absent'), isForeign)
  })
})

describe('R3-05 review: minted walks, header planes, malformed stamps, truncation flag', () => {
  const reviewView = () => sealLiveEvidenceView([plain('w', '/api/items', '{"note":"mk_present"}')])

  it('folds read only walk results this view minted: reuse, edits and hand-built walks throw', () => {
    const view = reviewView()
    const w = refOf(view, 'w')
    const absent = view.walkPayload(w, 'request', 'mk_absent')
    assert.equal(absent.kind, 'absent')
    assert.ok(Object.isFrozen(absent))
    if (absent.kind !== 'absent') return
    const relabelled = { ...absent, needle: 'mk_present' } as WalkPresence<string>
    assert.throws(() => view.foldWalkForCredit(relabelled, 'absent'), isForeign)
    assert.throws(() => view.foldWalkForVeto(relabelled, 'present'), isForeign)
    assert.throws(() => Object.assign(absent, { needle: 'mk_present' }), TypeError)
    const present = { kind: 'present', needle: 'mk_never', path: [] } as WalkPresence<string>
    assert.throws(() => view.foldWalkForCredit(present, 'present'), isForeign)
    assert.throws(() => view.foldWalkForVeto(present, 'absent'), isForeign)
    const unwalked = {
      kind: 'unwalked',
      fact: { credited: true },
    } as unknown as WalkPresence<string>
    assert.throws(() => view.foldWalkForCredit(unwalked, 'present'), isForeign)
    assert.equal(
      view.foldWalkForVeto(view.walkPayload(w, 'request', 'mk_present'), 'absent'),
      false,
    )
  })

  it('header names that differ only in case never fold last-wins into a bound request plane', () => {
    const exchanges = [
      witnessed('w-claim', 1, {
        requestHeaders: {
          authorization: 'Bearer s1d-bob',
          'X-Mode': 'mk_scope_a',
          'x-mode': 'mk_scope_b',
        },
      }),
      witnessed('w-cite', 2, {
        requestHeaders: { authorization: 'Bearer s1d-bob', 'x-mode': 'mk_scope_b' },
      }),
    ]
    const view = sealLiveEvidenceView({
      kind: 'witnessed_exchanges',
      epoch,
      custody: 'live_custody',
      exchanges,
    })
    const bound = view.bind(refOf(view, 'w-claim'), refOf(view, 'w-cite'), ['requestPlane'], {
      baseline: null,
    })
    assert.equal('kind' in bound && bound.kind, 'miss')
  })

  it('an unrecorded request header plane is unobserved, never an empty plane that binds', () => {
    const exchanges = [
      witnessed('w-k5', 1, { requestHeaders: { 'x-k': 5 } as unknown as Record<string, string> }),
      witnessed('w-k7', 2, { requestHeaders: { 'x-k': 7 } as unknown as Record<string, string> }),
    ]
    const view = sealLiveEvidenceView({
      kind: 'witnessed_exchanges',
      epoch,
      custody: 'live_custody',
      exchanges,
    })
    const [a, b] = [refOf(view, 'w-k5'), refOf(view, 'w-k7')]
    assert.deepEqual(view.wireHeaders(a, 'request', 'x-k'), {
      kind: 'unobserved',
      suffix: 'headers_unrecorded',
    })
    const miss = view.bind(a, b, ['requestPlane'], { baseline: null })
    assert.ok('kind' in miss && miss.kind === 'miss')
    assert.deepEqual(miss.fact.kind, 'unobserved')
    assert.deepEqual(assessDecodedValue(view.decodedOperation(a)), {
      kind: 'unobserved',
      suffix: 'headers_unrecorded',
    })
  })

  it('legacy custody never seq-orders arms carrying malformed stamps', () => {
    const view = sealLiveEvidenceView({
      kind: 'witnessed_exchanges',
      epoch,
      custody: 'legacy_host_window',
      exchanges: [
        witnessed('w-a', 1, { sentOrder: 20, doneOrder: null }),
        witnessed('w-b', 2, { sentOrder: 10, doneOrder: null }),
      ],
    })
    assert.equal(view.order(refOf(view, 'w-a'), refOf(view, 'w-b')), 'unordered')
  })

  it('the witnessed truncation flag cuts the envelope even when response text is present', () => {
    const view = sealLiveEvidenceView({
      kind: 'witnessed_exchanges',
      epoch,
      custody: 'live_custody',
      exchanges: [
        witnessed('w-cut', 1, {
          responseBody: '{"id":"item-1"',
          responseBodyBase64: 'eyJpZCI6Iml0ZW0tMSI=',
          responseBodyTruncated: true,
        }),
      ],
    })
    const cut = refOf(view, 'w-cut')
    assert.deepEqual(view.envelope(cut), { kind: 'truncated', cause: 'capture_flagged' })
    assert.deepEqual(view.rawBodyText(cut, 'response'), {
      kind: 'unobserved',
      suffix: 'envelope_truncated',
    })
  })

  it('delta never decodes a claim transport from an unrecorded header plane', () => {
    // Single-line header planes: a multi-value line is a repeated name, so base and cite would not be one read.
    const auth = { authorization: 'Bearer s1d-bob' }
    const deltaBind = (claimHeaders: WitnessedWireExchange['requestHeaders']) => {
      const view = sealLiveEvidenceView({
        kind: 'witnessed_exchanges',
        epoch,
        custody: 'live_custody',
        exchanges: [
          witnessed('d-base', 1, {
            path: '/api/items/1',
            requestHeaders: auth,
            responseBody: '{"v":"a"}',
          }),
          witnessed('d-claim', 2, {
            method: 'POST',
            path: '/api/items/1',
            requestHeaders: claimHeaders,
            requestBody: '[{"v":"b"}]',
            responseBody: '{}',
          }),
          witnessed('d-cite', 3, {
            path: '/api/items/1',
            requestHeaders: auth,
            responseBody: '{"v":"b"}',
          }),
        ],
      })
      return view.bind(refOf(view, 'd-claim'), refOf(view, 'd-cite'), ['delta'], {
        baseline: refOf(view, 'd-base'),
      })
    }
    const miss = deltaBind(undefined)
    assert.ok('kind' in miss && miss.kind === 'miss')
    assert.equal(miss.fact.kind, 'unobserved')
    // Clean twin: the same delta with a recorded claim header plane still binds.
    assert.ok(!('kind' in deltaBind(auth)))
  })

  it('a repeated request header name never binds principal or request plane', () => {
    const exchanges = [
      witnessed('r-claim', 1, {
        requestHeaders: { Authorization: 'Bearer alice', authorization: 'Bearer bob' },
      }),
      witnessed('r-cite', 2, { requestHeaders: { authorization: 'Bearer alice, Bearer bob' } }),
      witnessed('c-claim', 3, { requestHeaders: { cookie: ['sid=alice', 'sid=bob'] } }),
      witnessed('c-cite', 4, { requestHeaders: { cookie: 'sid=alice, sid=bob' } }),
    ]
    const view = sealLiveEvidenceView({
      kind: 'witnessed_exchanges',
      epoch,
      custody: 'live_custody',
      exchanges,
    })
    for (const [claim, cite] of [
      ['r-claim', 'r-cite'],
      ['c-claim', 'c-cite'],
    ] as const) {
      for (const dimension of ['principal', 'requestPlane'] as const) {
        const miss = view.bind(refOf(view, claim), refOf(view, cite), [dimension], {
          baseline: null,
        })
        assert.ok('kind' in miss && miss.kind === 'miss', `${claim} ${dimension}`)
      }
    }
  })
})

describe('R3-05 third review: decoded args gate, explicit raw-body facts', () => {
  it('decodes request args only where the fact-graph decodeSucceeded gate holds (clean twin decodes)', () => {
    const post = (
      id: string,
      seq: number,
      path: string,
      body: string,
      ct: Record<string, string>,
    ) => witnessed(id, seq, { method: 'POST', path, requestBody: body, requestHeaders: ct })
    const json = { 'content-type': 'application/json' }
    const form = { 'content-type': 'application/x-www-form-urlencoded' }
    const view = sealLiveEvidenceView({
      kind: 'witnessed_exchanges',
      epoch,
      custody: 'live_custody',
      exchanges: [
        post('clean', 1, '/api/notes', '{"owner":"alice"}', json),
        post('coded', 2, '/api/notes', '{"owner":"alice"}', {
          ...json,
          'content-encoding': 'gzip',
        }),
        post('array', 3, '/api/notes', '[{"owner":"alice"}]', json),
        post('opaque', 4, '/api/notes', '<owner>alice</owner>', { 'content-type': 'text/xml' }),
        post('form-dup', 5, '/api/notes', 'owner=alice&owner=bob', form),
        post('form-shadow', 6, '/api/notes?owner=alice', 'owner=bob', form),
      ],
    })
    const clean = view.decodedOperation(refOf(view, 'clean'))
    assert.ok(clean.ok)
    assert.deepEqual(clean.value.args, { owner: 'alice' })
    assert.equal(view.isUnnarrowedArgs(refOf(view, 'clean')), false)
    for (const id of ['coded', 'array', 'opaque', 'form-dup', 'form-shadow']) {
      assert.deepEqual(
        view.decodedOperation(refOf(view, id)),
        { ok: false, source: 'raw_wire', reason: 'operation_undecodable' },
        id,
      )
      assert.equal(view.isUnnarrowedArgs(refOf(view, id)), true, id)
    }
  })

  it('rawBodyText never reads an unshowable body as an empty one', () => {
    const view = sealLiveEvidenceView({
      kind: 'fact_exchanges',
      epoch,
      custody: 'live_custody',
      exchanges: buildEvidenceFactGraph({
        exchanges: [
          fact('none', 1, { responseBody: undefined, responseJson: undefined }),
          fact('ok', 2),
        ],
      }).exchanges,
    })
    assert.deepEqual(view.rawBodyText(refOf(view, 'none'), 'response'), {
      kind: 'unobserved',
      suffix: 'envelope_absent',
    })
    assert.deepEqual(view.rawBodyText(refOf(view, 'ok'), 'request'), {
      kind: 'unobserved',
      suffix: 'envelope_absent',
    })
    const ok = view.rawBodyText(refOf(view, 'ok'), 'response')
    assert.ok(!('kind' in ok))
    assert.equal(view.read(ok), '{"id":"item-1"}')
  })
})
