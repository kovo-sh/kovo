/**
 * Rung-1 (<1s, $0, pure): a bounded JSON walk names how it ended (`JsonWalkOutcome`), and every prove-host reader of a
 * clipped walk fails closed: no partial target set, no served fresh-state value, no "never served" outsider denial.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  requestStringLeaves,
  requestTargetsReading,
} from '../src/server/verify/coding-prove/prove-request-targets.ts'
import {
  MAX_JSON_WALK_NODES,
  walkJsonBfs,
} from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import { servedFreshStateValue } from '../src/server/verify/coding-prove/prove-race-fresh-state.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { sameOperationOutsiderDenied } from '../src/server/verify/coding-prove/support/cross-tenant-controls.ts'

/** `leaf` under `depth` nested objects (the root is depth 0). */
const nested = (depth: number, leaf: object): object =>
  depth === 0 ? leaf : { d: nested(depth - 1, leaf) }

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => {
  const json = over.requestJson
  return {
    exchangeId: `x${over.seq ?? 1}`,
    seq: 1,
    origin: 'http://app.test',
    method: 'POST',
    path: '/items',
    pathAndQuery: '/items',
    query: {},
    rawRequestUrl: 'http://app.test/items',
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: json === undefined ? undefined : JSON.stringify(json),
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{}',
    responseJson: {},
    actorPersona: 'owner',
    actorTenant: 'tenant-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-o',
    usedHandles: [],
    ...over,
  }
}

describe('walkJsonBfs outcome', () => {
  it('is complete at the ceiling with scalar leaves, clipped only when a child stays unseen', () => {
    const visit = (): void => {}
    assert.deepEqual(walkJsonBfs(nested(8, { id: 1 }), visit), { kind: 'complete', visited: 9 })
    assert.deepEqual(walkJsonBfs(nested(9, { id: 1 }), visit), {
      kind: 'clipped',
      by: 'depth',
      visited: 9,
    })
    assert.equal(walkJsonBfs('scalar', visit).kind, 'complete')
  })

  it('a deep back-reference to a visited node is no unseen child', () => {
    const root: Record<string, unknown> = {}
    root['d'] = { d: { back: root } }
    assert.equal(walkJsonBfs(root, () => {}, { maxDepth: 2 }).kind, 'complete')
  })

  it('names the node ceiling and a visitor stop', () => {
    const doc = { a: {}, b: {} }
    assert.deepEqual(
      walkJsonBfs(doc, () => {}, { maxNodes: 2 }),
      {
        kind: 'clipped',
        by: 'nodes',
        visited: 2,
      },
    )
    assert.deepEqual(
      walkJsonBfs(doc, () => true),
      { kind: 'stopped_by_visitor', visited: 1 },
    )
  })
})

describe('request readers of a clipped walk', () => {
  const whole = { id: 'n-1', n: 7, ...nested(8, { deep: 'n-2' }) }
  const cut = { id: 'n-1', n: 7, ...nested(9, { deep: 'n-2' }) }

  it('yield every leaf of a whole body and none of a clipped one; the reading keeps what it saw', () => {
    const ok = ex({ requestJson: whole })
    assert.deepEqual(requestStringLeaves(ok), ['n-1', 'n-2'])
    assert.equal(requestTargetsReading(ok).kind, 'complete')
    const clipped = ex({ requestJson: cut })
    assert.deepEqual(requestStringLeaves(clipped), [])
    const reading = requestTargetsReading(clipped)
    assert.ok(reading.kind === 'clipped' && reading.seen.includes('n-1'))
  })
})

describe('served fresh state', () => {
  const arm = ex({ seq: 2, requestJson: { code: 'c-91' } })
  const served = (requestJson: object, responseJson: object): string | null =>
    servedFreshStateValue(ex({ requestJson, responseJson }), [arm])

  /** A document past the node ceiling: the one bound that still hides part of a body from this reader. */
  const oversized = { rows: Array.from({ length: MAX_JSON_WALK_NODES }, () => ({})) }

  it('binds the one served value beside or inside a deeply nested response', () => {
    assert.equal(served({}, { code: 'c-91' }), 'c-91')
    assert.equal(served({}, { code: 'c-91', ...nested(9, { x: 1 }) }), 'c-91')
    assert.equal(served({}, nested(40, { code: 'c-91' })), 'c-91')
  })

  it('reads deeply nested setup and arm bodies whole', () => {
    const response = { code: 'c-91' }
    assert.equal(served(nested(9, { x: 'text' }), response), 'c-91')
    const deepArm = ex({ seq: 2, requestJson: nested(9, { code: 'c-91' }) })
    assert.equal(servedFreshStateValue(ex({ responseJson: response }), [arm, deepArm]), 'c-91')
    const otherArm = ex({ seq: 2, requestJson: nested(9, { code: 'c-92' }) })
    assert.equal(servedFreshStateValue(ex({ responseJson: response }), [arm, otherArm]), null)
  })

  it('binds nothing the setup sent itself, at any depth', () => {
    assert.equal(served(nested(9, { code: 'c-91' }), { code: 'c-91' }), null)
    const numericArm = ex({ seq: 2, requestJson: { n: 4242 } })
    const echoed = ex({ requestJson: nested(9, { n: 4242 }), responseJson: { n: 4242 } })
    assert.equal(servedFreshStateValue(echoed, [numericArm]), null)
  })

  it('binds nothing when a second served value the arms send is nested deep', () => {
    const both = ex({ seq: 2, requestJson: { code: 'c-91', other: 'c-92' } })
    const fresh = ex({ responseJson: { code: 'c-91', ...nested(9, { other: 'c-92' }) } })
    assert.equal(servedFreshStateValue(fresh, [both]), null)
  })

  it('binds nothing when the response, setup or an arm body is past the node ceiling', () => {
    const response = { code: 'c-91' }
    assert.equal(served({}, { ...response, ...oversized }), null)
    assert.equal(served(oversized, response), null)
    const cutArm = ex({ seq: 2, requestJson: { code: 'c-91', ...oversized } })
    assert.equal(servedFreshStateValue(ex({ responseJson: response }), [cutArm]), null)
  })
})

describe('same-operation outsider denial', () => {
  const at = (seq: number, tenant: string, status: number, requestJson: object) =>
    ex({
      seq,
      status,
      requestJson,
      actorPersona: `u-${tenant}`,
      actorTenant: tenant,
      credentialFingerprint: `fp-${tenant}`,
    })
  const probe = at(9, 'tenant-b', 200, { id: 'n-1' })
  const denied = at(2, 'tenant-c', 403, { id: 'n-1' })
  const holds = (...prior: RecordedProveExchange[]): boolean =>
    sameOperationOutsiderDenied([...prior, probe], 'n-1', 'tenant-a', probe)

  it('holds for a denied outsider, and not once a clipped request of theirs was served', () => {
    assert.equal(holds(denied), true)
    assert.equal(holds(denied, at(3, 'tenant-c', 200, { id: 'other' })), true)
    assert.equal(holds(denied, at(3, 'tenant-c', 200, nested(9, { id: 'n-1' }))), false)
  })
})
