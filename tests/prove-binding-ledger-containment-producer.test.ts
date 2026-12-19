/**
 * OB R4 live containment producer (<1s, $0): `containmentChainClaims` proposes the owner create's container chain as
 * `owner_create` / `id_lineage` / `containment_edge` claims, and the sealed host binding ledger re-checks every one. A
 * real two-hop chain (`POST /projects` -> `POST /projects/:p/boards` -> `POST /projects/:p/boards/:b/cards`) is
 * recorded; another principal's container, an id the container did not mint fresh (sent first by its own request), and
 * a later-recorded exchange never become containment edges.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  containmentChainClaims,
  sealHostBindingLedger,
  type BindingObservationClaim,
} from '../src/server/verify/coding-prove/prove-binding-ledger.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

interface Hop {
  readonly id: string
  readonly method: string
  readonly target: string
  readonly persona?: string
  readonly body?: string
  readonly response?: string
  readonly status?: number
}

const TENANT: Readonly<Record<string, string>> = { alice: 'tenant-a', bob: 'tenant-b' }

function exchangeOf(h: Hop, i: number): RecordedProveExchange {
  const persona = h.persona ?? 'alice'
  return {
    exchangeId: h.id,
    seq: i,
    origin: 'http://127.0.0.1:4310',
    method: h.method,
    path: h.target.split('?')[0] ?? h.target,
    pathAndQuery: h.target,
    query: {},
    rawRequestUrl: h.target,
    rawRequestHeaders: {},
    rawRequestBody: h.body,
    requestHeaders: {},
    requestBody: h.body,
    requestJson: undefined,
    status: h.status ?? 201,
    responseHeaders: {},
    responseBody: h.response ?? '{}',
    responseJson: undefined,
    actorPersona: persona,
    actorTenant: TENANT[persona] ?? null,
    actorRole: 'member',
    credentialFingerprint: `fp-${persona}`,
    usedHandles: [],
  }
}

const persona = (id: string): CodingProvePersonaInfo => ({
  id,
  tenant: TENANT[id] ?? null,
  role: 'member',
  authenticated: true,
  routingHeaders: {},
  seedRows: [],
})

/** Seal the ledger the live settlement seals: the child's `owner_create`, then the producer's chain claims. */
function sealChain(hops: readonly Hop[], childId: string) {
  const exchanges = hops.map(exchangeOf)
  const child = exchanges.find(e => e.exchangeId === childId)!
  const claims: BindingObservationClaim[] = [
    { kind: 'owner_create', create: childId },
    ...containmentChainClaims(exchanges, child),
  ]
  const order = new Map(exchanges.map((e, i) => [e.exchangeId, i]))
  const ledger = sealHostBindingLedger({
    kind: 'live',
    source: {
      exchanges,
      hostOrder: id => {
        const i = order.get(id)
        return i === undefined
          ? { sentOrder: null, doneOrder: null }
          : { sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 }
      },
      personas: [persona('alice'), persona('bob')],
    },
    claims,
  })
  const edges = ledger.entries.flatMap(({ observation: o }) =>
    o.kind === 'containment_edge' ? [[o.container, o.containerId, o.child]] : [],
  )
  return { claims, ledger, edges }
}

const project: Hop = {
  id: 'p',
  method: 'POST',
  target: '/projects',
  body: '{"name":"Roadmap"}',
  response: '{"id":"prj8k2","name":"Roadmap"}',
}
const board: Hop = {
  id: 'b',
  method: 'POST',
  target: '/projects/prj8k2/boards',
  body: '{"title":"Q3"}',
  response: '{"board":{"id":"brd4m7","title":"Q3"}}',
}
const card: Hop = {
  id: 'c',
  method: 'POST',
  target: '/projects/prj8k2/boards/brd4m7/cards',
  body: '{"text":"canary-31f"}',
  response: '{"id":"crd9q1","text":"canary-31f"}',
}

describe('OB R4 containment producer -> sealed host binding ledger', () => {
  it('records the owner create chain as host-verified containment edges', () => {
    const { ledger, edges } = sealChain([project, board, card], 'c')
    // Immediate containers only: the project is the board's container, never a second container of the card.
    assert.deepEqual(edges, [
      ['p', 'prj8k2', 'b'],
      ['b', 'brd4m7', 'c'],
    ])
    const lineage = ledger.entries.filter(x => x.observation.kind === 'id_lineage')
    assert.equal(lineage.length, 2)
    assert.deepEqual(ledger.refusals, [])
    assert.ok(
      ledger.principals.some(p => p.span.exchangeId === 'p'),
      'the container create is sealed into the principal custody',
    )
  })

  it("never proposes another principal's container", () => {
    const foreign = { ...project, persona: 'bob' }
    const { claims, edges } = sealChain([foreign, board, card], 'c')
    assert.ok(!claims.some(c => c.kind === 'owner_create' && c.create === 'p'))
    assert.deepEqual(edges, [['b', 'brd4m7', 'c']])
  })

  it('refuses a container id the container request sent itself (not a fresh mint)', () => {
    const echoed = { ...board, body: '{"id":"brd4m7","title":"Q3"}' }
    const { ledger, edges } = sealChain([project, echoed, card], 'c')
    // The card keeps no recorded container edge (the kernel chain from the card is empty: fail closed).
    assert.deepEqual(edges, [['p', 'prj8k2', 'b']])
    assert.ok(
      ledger.refusals.some(r => r.claim.kind === 'id_lineage' && r.code === 'lineage_value_unseen'),
    )
  })

  it('never walks a later-recorded exchange or a replay-safe read as a container', () => {
    const read: Hop = { id: 'r', method: 'GET', target: '/projects', response: '[{"id":"brd4m7"}]' }
    const later: Hop = { ...project, id: 'late', response: '{"id":"brd4m7"}' }
    const { claims, edges } = sealChain([read, card, later], 'c')
    assert.deepEqual(claims, [{ kind: 'owner_create', create: 'c' }])
    assert.deepEqual(edges, [])
  })
})
