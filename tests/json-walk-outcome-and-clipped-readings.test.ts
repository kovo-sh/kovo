/**
 * Rung-1 (<1s, $0, pure): a bounded JSON walk names how it ended (`JsonWalkOutcome`), and every prove-host reader of a
 * clipped walk fails closed: no partial target set, no served fresh-state value, no "never served" outsider denial.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { walkJsonBfs } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import { servedFreshStateValue } from '../src/server/verify/coding-prove/prove-race-fresh-state.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  requestScalarLeaves,
  requestStringLeaves,
  requestTargetsReading,
  smallIntIdValues,
} from '../src/server/verify/coding-prove/prove-request-targets.ts'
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

describe('request / response readers of a clipped walk', () => {
  const whole = { id: 'n-1', n: 7, ...nested(8, { deep: 'n-2' }) }
  const cut = { id: 'n-1', n: 7, ...nested(9, { deep: 'n-2' }) }

  it('yield every leaf of a whole body and none of a clipped one; the reading keeps what it saw', () => {
    const ok = ex({ requestJson: whole })
    assert.deepEqual(requestStringLeaves(ok), ['n-1', 'n-2'])
    assert.deepEqual(requestScalarLeaves(ok), ['n-1', 'n-2', '7'])
    assert.equal(requestTargetsReading(ok).kind, 'complete')
    const clipped = ex({ requestJson: cut })
    assert.deepEqual(requestStringLeaves(clipped), [])
    assert.deepEqual(requestScalarLeaves(clipped), [])
    const reading = requestTargetsReading(clipped)
    assert.ok(reading.kind === 'clipped' && reading.seen.includes('n-1'))
  })

  it('response ids come only from a whole response', () => {
    assert.deepEqual(smallIntIdValues({ id: 5, ...nested(8, { x: 1 }) }), ['5'])
    assert.deepEqual(smallIntIdValues({ id: 5, ...nested(9, { x: 1 }) }), [])
  })
})

describe('served fresh state', () => {
  const arm = ex({ seq: 2, requestJson: { code: 'c-91' } })
  const served = (requestJson: object, responseJson: object): string | null =>
    servedFreshStateValue(ex({ requestJson, responseJson }), [arm])

  it('binds the one served value; a clipped response or setup request binds nothing', () => {
    assert.equal(served({}, { code: 'c-91' }), 'c-91')
    assert.equal(served({}, { code: 'c-91', ...nested(9, { x: 1 }) }), null)
    // The setup itself sent the value below the ceiling, so it is requester-supplied.
    assert.equal(served(nested(9, { code: 'c-91' }), { code: 'c-91' }), null)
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
