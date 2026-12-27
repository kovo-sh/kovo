/**
 * C60-S3B fact-graph walk polarity + lossless request wire decode (`<5s`, pure kernel, no I/O).
 *
 * Pins: (1) the share/grant payload walk is unpruned (no depth or array-width pruning), so a BH104 depth-7 grant
 * vetoes; (2) the registered node ceiling and an unenumerable container fold to a veto signal, never a silent
 * "no grant"; (3) `connModeStripped` strips only after a walk that saw every node; (4) raw wire request text is
 * authoritative over a pre-parsed `requestJson` in the fact graph, the typed-outcome codec input, and the veto path.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import {
  connModeStripped,
  detectShareOrGrantSignals,
  foldWalkForVeto,
  hasShareOrGrantInput,
} from '../src/server/kernel/fact-graph/predicates.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { isShareOrGrantFact } from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  codecRequestBody,
  readRequestWireBody,
  requestWireJson,
} from '../src/server/kernel/support/typed-outcome.ts'
import { encodeWsFramesJson, joinWsFrameTexts } from '../src/server/protocol/operation-ir.ts'
import { WITNESS_FLIGHT_MAX_STRUCTURAL_NODES } from '../src/server/run-safety-budgets.ts'
import { MAX_WIRE_BODY_CHARS } from '../src/server/kernel/wire-leaves.ts'

const ORIGIN = 'http://127.0.0.1:4410'

function factOf(raw: Partial<RawFactExchangeInput>): FactExchange {
  const graph = buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: 'ex',
        seq: 1,
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/notes',
        status: 201,
        ...raw,
      },
    ],
  })
  const fact = graph.exchangesById.get('ex')
  assert.ok(fact, 'fact graph keeps the exchange')
  return fact
}

/** `{ k0: { k1: ... { leafKey: leaf } } }` with the leaf value at `depth` (root children are depth 1). */
function nestAt(depth: number, leafKey: string, leaf: unknown): unknown {
  let node: unknown = { [leafKey]: leaf }
  for (let i = depth - 1; i >= 1; i -= 1) node = { [`level${i}`]: node }
  return node
}

test('BH104: a public-visibility grant nested at depth 7 vetoes (retired depth>6 prune)', () => {
  const body = nestAt(7, 'visibility', 'public')
  const signals = detectShareOrGrantSignals(factOf({ requestJson: body }))
  assert.ok(signals.includes('visibility:visibility=public'), `signals: ${signals.join(',')}`)
  assert.equal(hasShareOrGrantInput({ requestJson: body }), true)
  // The same grant as raw wire text (JSON-in-string at depth 0) is walked just as deep.
  assert.equal(
    hasShareOrGrantInput({ requestBody: JSON.stringify(nestAt(40, 'is_public', true)) }),
    true,
  )
})

test('a share grant past the 32nd array element vetoes (retired slice(0, 32) prune)', () => {
  const blocks = [
    ...Array.from({ length: 40 }, (_, i) => ({ title: `block ${i}` })),
    { visibility: 'public' },
  ]
  const signals = detectShareOrGrantSignals(factOf({ requestJson: { note: { blocks } } }))
  assert.deepEqual(signals, ['visibility:visibility=public'])
})

test('a 20k-deep payload walks iteratively and still sees the grant (no stack overflow, no silent cut)', () => {
  const body = nestAt(20_000, 'shared', true)
  assert.equal(hasShareOrGrantInput({ requestJson: body }), true)
})

test('walk_budget_exhausted: the registered node ceiling vetoes, one node under it does not', () => {
  // The root array is one node: `ceiling - 1` children is exactly the ceiling, one more child exceeds it.
  const under = Array.from({ length: WITNESS_FLIGHT_MAX_STRUCTURAL_NODES - 1 }, () => 0)
  assert.equal(hasShareOrGrantInput({ requestJson: under }), false)
  const over = Array.from({ length: WITNESS_FLIGHT_MAX_STRUCTURAL_NODES }, () => 0)
  const signals = new Set(detectShareOrGrantSignals(factOf({ requestJson: over })))
  assert.ok(signals.has('walk_budget_exhausted'), `signals: ${[...signals].join(',')}`)
  assert.equal(hasShareOrGrantInput({ requestJson: over }), true)
})

test('pruned_visitor: a container the walk cannot enumerate vetoes instead of reading as grant-free', () => {
  const body = { note: { sharing: new Map([['visibility', 'public']]) } }
  assert.equal(hasShareOrGrantInput({ requestJson: body }), true)
  const signals = detectShareOrGrantSignals(factOf({ requestJson: body }))
  assert.ok(signals.includes('pruned_visitor'), `signals: ${signals.join(',')}`)
})

test('foldWalkForVeto: only a walk that saw every node is silent', () => {
  assert.equal(foldWalkForVeto({ kind: 'walked' }), null)
  const fact = { kind: 'unobserved', suffix: 'walk_ceiling' } as const
  assert.equal(
    foldWalkForVeto({ kind: 'unwalked', cause: 'walk_budget_exhausted', fact }),
    'walk_budget_exhausted',
  )
  assert.equal(
    foldWalkForVeto({ kind: 'unwalked', cause: 'pruned_visitor', fact }),
    'pruned_visitor',
  )
})

test('connModeStripped strips only after an exhaustive principal-free walk (ceiling keeps the veto)', () => {
  const shallow = { access: 'proxy', ...(nestAt(8, 'label', 'draft') as Record<string, unknown>) }
  assert.deepEqual(
    connModeStripped({ requestJson: shallow, requestBody: null }),
    nestAt(8, 'label', 'draft'),
  )
  // R3-05 review: past the downstream share-key scanners' reach a strip would hide a deep grant, so the body is kept.
  const deep = { access: 'proxy', ...(nestAt(9, 'label', 'draft') as Record<string, unknown>) }
  assert.equal(connModeStripped({ requestJson: deep, requestBody: null }), deep)
  const deepGrant = {
    access: 'proxy',
    ...(nestAt(9, 'publiclyAccessible', true) as Record<string, unknown>),
  }
  const fact = factOf({
    method: 'PATCH',
    pathAndQuery: '/api/notes/n1',
    requestBody: JSON.stringify(deepGrant),
  })
  assert.equal(isShareOrGrantFact(fact), true)
  const wide: Record<string, unknown> = { access: 'proxy' }
  for (let i = 0; i < WITNESS_FLIGHT_MAX_STRUCTURAL_NODES; i += 1) wide[`k${i}`] = 'x'
  assert.equal(connModeStripped({ requestJson: wide, requestBody: null }), wide)
  const opaque = { access: 'proxy', meta: new Map([['k', 'v']]) }
  assert.equal(connModeStripped({ requestJson: opaque, requestBody: null }), opaque)
  const bound = { access: 'proxy', ownerId: 'alice' }
  assert.equal(connModeStripped({ requestJson: bound, requestBody: null }), bound)
})

test('request wire decode: raw wire text is authoritative over a pre-parsed requestJson', () => {
  const raw = readRequestWireBody('{"visibility":"public"}', { visibility: 'private' })
  assert.equal(raw.kind, 'raw_wire')
  assert.deepEqual(requestWireJson(raw, MAX_WIRE_BODY_CHARS), { visibility: 'public' })
  assert.equal(codecRequestBody(raw), '{"visibility":"public"}')
  const lossy = readRequestWireBody(undefined, { a: 1 })
  assert.equal(lossy.kind, 'pre_parsed_lossy')
  assert.deepEqual(requestWireJson(lossy, MAX_WIRE_BODY_CHARS), { a: 1 })
  const form = readRequestWireBody('a=1&b=2', { a: '1', b: '2' })
  assert.equal(form.kind === 'raw_wire' && form.decoded.ok, false)
  // R3-05 review: a non-JSON wire keeps the host's pre-parsed record (never a silent `undefined` that drops a veto).
  assert.deepEqual(requestWireJson(form, MAX_WIRE_BODY_CHARS), { a: '1', b: '2' })
  assert.equal(
    requestWireJson(readRequestWireBody('a=1', undefined), MAX_WIRE_BODY_CHARS),
    undefined,
  )
  assert.equal(codecRequestBody(form), 'a=1&b=2')
  assert.equal(readRequestWireBody(null, undefined).kind, 'absent')
  // JSON wire text past the kernel wire-leaf ceiling is never decoded into a fact (a leaf walk fails closed on it).
  const big = readRequestWireBody(
    JSON.stringify({ pad: 'x'.repeat(MAX_WIRE_BODY_CHARS) }),
    undefined,
  )
  assert.equal(big.kind === 'raw_wire' && big.decoded.ok, true)
  assert.equal(requestWireJson(big, MAX_WIRE_BODY_CHARS), undefined)
})

test('fact graph: a pre-parsed requestJson that disagrees with the wire never hides a wire grant or operation', () => {
  const fact = factOf({
    requestBody: '{"note":{"visibility":"public"}}',
    requestJson: { note: { visibility: 'private' } },
    requestHeaders: { 'content-type': 'application/json' },
  })
  assert.deepEqual(fact.requestJson, { note: { visibility: 'public' } })
  assert.ok(detectShareOrGrantSignals(fact).includes('visibility:visibility=public'))
  const gql = factOf({
    pathAndQuery: '/graphql',
    status: 200,
    requestBody: JSON.stringify({ query: 'mutation M { shareNote(id: "n1") { id } }' }),
    requestJson: { title: 'claimed rest body' },
    requestHeaders: { 'content-type': 'application/json' },
  })
  assert.equal(gql.transport, 'graphql')
})

test('R3-05 review: a non-JSON request wire never erases the grant / object-id facts of its pre-parsed record', () => {
  const frames = [
    '{"type":"connection_init"}',
    '{"id":"7","method":"notes.update","params":{"id":"n1","visibility":"public"}}',
  ]
  const ws = factOf({
    method: 'WS',
    pathAndQuery: '/ws',
    status: 101,
    requestBody: joinWsFrameTexts(frames),
    requestJson: encodeWsFramesJson(frames),
  })
  assert.ok(detectShareOrGrantSignals(ws).includes('visibility:visibility=public'))
  const form = factOf({
    requestHeaders: { 'content-type': 'multipart/form-data; boundary=XX' },
    requestBody:
      '--XX\r\nContent-Disposition: form-data; name="visibility"\r\n\r\npublic\r\n--XX--\r\n',
    requestJson: { noteId: 'n1', visibility: 'public' },
  })
  assert.ok(detectShareOrGrantSignals(form).includes('visibility:visibility=public'))
  assert.ok(form.objectIds.includes('n1'), `objectIds: ${form.objectIds.join(',')}`)
})
