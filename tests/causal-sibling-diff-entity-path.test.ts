/**
 * DJ-3 S4 wordlist-free sibling differential entity binding (<1s, `$0`). A small auto-increment handle (`1`, `3`)
 * collides with unrelated foreign keys, enums and string leaves of the created entity, so the create response alone
 * names several positions (`ambiguous_entity_path`). A sibling read of the SAME route at a distinct handle (`/items/2`
 * beside `/items/1`) holds its own handle only at the entity's key position: intersecting every sibling narrows the
 * candidates structurally, never by key name.
 *
 * - TPs: a 16-leaf small-ID collision and an `/id` + `/officeId` + string `/productName = '3'` collision resolve `/id`.
 * - 0 FP twins: a mirrored dual path that tracks the handle in every sibling stays `ambiguous_entity_path`; a
 *   same-handle duplicate sibling never narrows; reads off the route (other query, origin, status, two differing
 *   segments, truncated body) are never siblings.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { BROKER_CUT_MARK_HEADER } from '../src/server/core/http/stream-horizon.ts'
import type { CodecDocument, CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import { deriveEntityPath } from '../src/server/verify/coding-prove/prove-causal-codec-paths.ts'
import {
  entityPathOf,
  siblingEntityReadsOf,
} from '../src/server/verify/coding-prove/prove-causal-seed-anchor.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const ORIGIN = 'https://app-a.example.test'
const json = (root: unknown): CodecDocument => ({ kind: 'json', root })
const num = (value: number) => ({ kind: 'number', value }) as const
const str = (value: string) => ({ kind: 'string', value }) as const
const keyPath = (key: string): CodecPath => [{ kind: 'key', key }]

interface Hop {
  readonly id: string
  readonly method?: string
  readonly path: string
  readonly query?: string
  readonly origin?: string
  readonly status?: number
  readonly response: unknown
  readonly truncated?: boolean
}

function exchange(h: Hop, seq: number): RecordedProveExchange {
  const origin = h.origin ?? ORIGIN
  const pathAndQuery = `${h.path}${h.query ?? ''}`
  return {
    exchangeId: h.id,
    seq,
    origin,
    method: h.method ?? 'GET',
    path: h.path,
    pathAndQuery,
    query: {},
    rawRequestUrl: `${origin}${pathAndQuery}`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: h.status ?? 200,
    responseHeaders: {
      'content-type': 'application/json',
      ...(h.truncated === true ? { [BROKER_CUT_MARK_HEADER]: '1' } : {}),
    },
    responseBody: JSON.stringify(h.response),
    responseJson: h.response,
    actorPersona: 'owner',
    actorTenant: 't-owner',
    actorRole: null,
    credentialFingerprint: 'fp-owner',
    usedHandles: [],
  }
}

/** An item whose small-ID key `id` collides with fifteen unrelated numeric leaves (FKs, enums, counters). */
const sixteenLeaf = (id: number) => ({
  id,
  ...Object.fromEntries(Array.from({ length: 15 }, (_, i) => [`f${i}`, 1])),
})

describe('deriveEntityPath sibling differential narrowing', () => {
  test('TP: a 16-leaf small-ID collision resolves the unique /id position with a distinct-handle sibling', () => {
    const create = json(sixteenLeaf(1))
    assert.deepEqual(deriveEntityPath(create, num(1), [create]), {
      ok: false,
      reason: 'ambiguous_entity_path',
    })
    const sibling = { handle: num(2), doc: json(sixteenLeaf(2)) }
    assert.deepEqual(deriveEntityPath(create, num(1), [create], [sibling]), {
      ok: true,
      entityPath: keyPath('id'),
    })
  })

  test('TP: /id + /officeId collide; the sibling eliminates /officeId', () => {
    const create = json({ id: 3, officeId: 3, productName: '3' })
    const sibling = { handle: num(4), doc: json({ id: 4, officeId: 3, productName: 'b' }) }
    assert.deepEqual(deriveEntityPath(create, num(3), [], [sibling]), {
      ok: true,
      entityPath: keyPath('id'),
    })
  })

  test('a string coincidence /productName = "3" is narrowed away by the same-kind string sibling', () => {
    const create = json({ id: 3, officeId: 3, productName: '3' })
    assert.deepEqual(deriveEntityPath(create, str('3'), []), {
      ok: true,
      entityPath: keyPath('productName'),
    })
    const sibling = { handle: str('4'), doc: json({ id: 4, officeId: 3, productName: 'b' }) }
    assert.deepEqual(deriveEntityPath(create, str('3'), [], [sibling]), {
      ok: false,
      reason: 'not_found',
    })
  })

  test('0 FP: a mirrored dual path tracking the handle in every sibling stays ambiguous', () => {
    const create = json({ id: 3, mirrorId: 3 })
    const siblings = [
      { handle: num(4), doc: json({ id: 4, mirrorId: 4 }) },
      { handle: num(5), doc: json({ id: 5, mirrorId: 5 }) },
    ]
    assert.deepEqual(deriveEntityPath(create, num(3), [], siblings), {
      ok: false,
      reason: 'ambiguous_entity_path',
    })
  })

  test('0 FP: a same-handle duplicate sibling never narrows', () => {
    const create = json({ id: 3, officeId: 3 })
    const duplicate = { handle: num(3), doc: json({ id: 3, officeId: 9 }) }
    assert.deepEqual(deriveEntityPath(create, num(3), [], [duplicate]), {
      ok: false,
      reason: 'ambiguous_entity_path',
    })
  })

  test('a different-kind sibling reading never narrows', () => {
    const create = json({ id: 3, officeId: 3 })
    const stringSibling = { handle: str('4'), doc: json({ id: '4', officeId: 3 }) }
    assert.deepEqual(deriveEntityPath(create, num(3), [], [stringSibling]), {
      ok: false,
      reason: 'ambiguous_entity_path',
    })
  })
})

describe('siblingEntityReadsOf + entityPathOf', () => {
  const create = { id: 3, officeId: 3, productName: '3' }
  const baseline = exchange({ id: 'baseline', path: '/api/records/3', response: create }, 2)
  const probe = exchange({ id: 'probe', method: 'PUT', path: '/api/records/3', response: {} }, 5)
  const sibling = exchange(
    { id: 'sibling', path: '/api/records/4', response: { id: 4, officeId: 3, productName: 'b' } },
    3,
  )

  test('TP: the round sibling read resolves /id over /officeId and the string /productName', () => {
    const reads = [json(create)]
    // BEFORE (no sibling read): the numeric reading is ambiguous, so the lone string coincidence wins.
    assert.deepEqual(
      entityPathOf(probe, json(create), reads, { target: baseline, exchanges: [baseline, probe] }),
      [{ kind: 'key', key: 'productName' }],
    )
    const exchanges = [baseline, sibling, probe]
    assert.deepEqual(entityPathOf(probe, json(create), reads, { target: baseline, exchanges }), [
      { kind: 'key', key: 'id' },
    ])
  })

  test('0 FP: a mirrored dual path stays unbound through the round', () => {
    const doc = { id: 3, mirrorId: 3 }
    const mirrored = exchange(
      { id: 'sibling', path: '/api/records/4', response: { id: 4, mirrorId: 4 } },
      3,
    )
    const scope = { target: baseline, exchanges: [baseline, mirrored, probe] }
    assert.equal(entityPathOf(probe, json(doc), [json(doc)], scope), 'entity_path_unbound')
  })

  test('only same-origin, same-method, same-query 2xx positional reads differing at the handle are siblings', () => {
    const offRoute: readonly RecordedProveExchange[] = [
      baseline,
      probe,
      exchange({ id: 'q', path: '/api/records/4', query: '?view=full', response: {} }, 6),
      exchange({ id: 'o', path: '/api/records/4', origin: 'https://b.test', response: {} }, 7),
      exchange({ id: 's', path: '/api/records/4', status: 404, response: {} }, 8),
      exchange({ id: 't', path: '/api/records/4', truncated: true, response: {} }, 9),
      exchange({ id: 'two', path: '/api/files/4', response: {} }, 10),
      exchange({ id: 'deep', path: '/api/records/4/notes', response: {} }, 11),
    ]
    assert.deepEqual(siblingEntityReadsOf(baseline, '3', offRoute), [])
    const reads = siblingEntityReadsOf(baseline, '3', [...offRoute, sibling])
    assert.deepEqual(
      reads.map(r => r.segment),
      ['4'],
    )
  })

  test('a segment the target path holds twice names no handle position', () => {
    const twice = exchange({ id: 'b2', path: '/api/orgs/3/records/3', response: create }, 2)
    const other = exchange({ id: 'o2', path: '/api/orgs/3/records/4', response: {} }, 3)
    assert.deepEqual(siblingEntityReadsOf(twice, '3', [twice, other]), [])
  })
})
