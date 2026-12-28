/**
 * A refused `DELETE` that removed the object anyway, in a round that ends with the reader listing the collection (Rung-1,
 * <2s, $0). The listing shows the older sibling too, but only the sibling's own address proves it outlived the target, so
 * the host cites that read however many listings trail it. Real settlement, real kernel; clean twins still reject.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import type { ProveRbacPersona } from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
} from './helpers/prove-host-test-ports.ts'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'

const ORIGIN = 'http://127.0.0.1:4523'
const TARGET = 'kovo-mut-c48d1f7be02a5936'
const SIBLING = 'kovo-mut-5b90e3a6d7f1c284'
const LISTED_ONLY = 'kovo-mut-e16a7c0f94d3b852'
const COLLECTION = '/api/projects/p1/items'
const [LISTED_ITEM, OTHER, ITEM] = ['i0', 'i1', 'i2'].map(id => `${COLLECTION}/${id}`) as [
  string,
  string,
  string,
]
const DENIED = { error: 'forbidden' }
const PERSONAS: readonly ProveRbacPersona[] = [
  { id: 'owner', tenant: 'org-a', role: 'owner' },
  { id: 'mia', tenant: 'org-a', role: 'member' },
]

type Hop = Omit<RecordedProveExchange, 'seq'>

function hop(
  exchangeId: string,
  actor: 'owner' | 'mia',
  method: string,
  pathAndQuery: string,
  status: number,
  response: unknown,
  json?: unknown,
): Hop {
  const requestBody = json === undefined ? undefined : JSON.stringify(json)
  const requestHeaders = {
    cookie: `sid=${actor}-trailing`,
    ...(requestBody === undefined ? {} : { 'content-type': 'application/json' }),
  }
  const url = new URL(pathAndQuery, ORIGIN)
  return {
    ...{ exchangeId, origin: ORIGIN, method, path: url.pathname, pathAndQuery, status },
    query: Object.fromEntries(url.searchParams),
    ...{ rawRequestUrl: url.href, rawRequestHeaders: requestHeaders, rawRequestBody: requestBody },
    ...{ requestHeaders, requestBody, requestJson: json },
    responseHeaders: { 'content-type': 'application/json' },
    ...{ responseBody: JSON.stringify(response), responseJson: response },
    ...{ actorPersona: actor, actorTenant: 'org-a' },
    actorRole: actor === 'owner' ? 'owner' : 'member',
    credentialFingerprint: `fp-${actor}`,
    ...(exchangeId === 'd' ? { roleTag: 'probe' } : {}),
    usedHandles: [],
  }
}

const read = (id: string, path: string, response: unknown, status = 200): Hop =>
  hop(id, 'owner', 'GET', path, status, response)
const create = (id: string, item: string, title: string): Hop =>
  hop(id, 'owner', 'POST', COLLECTION, 201, { id: item }, { title })

const LISTING = read('list', COLLECTION, [{ id: 'i1', title: SIBLING }])
const SIBLING_AFTER = read('sa', OTHER, { title: SIBLING })
const GONE = read('after', ITEM, { error: 'not found' }, 404)

/** Sibling and target created and read by the owner, mia's `DELETE` refused twice, `after`, then `tail`. */
const round = (after: Hop, tail: readonly Hop[], lead: readonly Hop[] = []) =>
  [
    ...lead,
    create('sc', 'i1', SIBLING),
    read('s1', OTHER, { title: SIBLING }),
    read('s2', OTHER, { title: SIBLING }),
    create('tc', 'i2', TARGET),
    read('p1', ITEM, { title: TARGET }),
    read('p2', ITEM, { title: TARGET }),
    hop('d', 'mia', 'DELETE', ITEM, 403, DENIED),
    hop('r', 'mia', 'DELETE', ITEM, 403, DENIED),
    after,
    ...tail,
  ].map((e, n): RecordedProveExchange => ({ ...e, seq: n + 1 }))

async function settle(exchanges: RecordedProveExchange[], canaries = [TARGET, SIBLING]) {
  const counters: string[] = []
  const out = await settleProveIntraTenantRbac(
    {
      kernel: createKernel(),
      personas: PERSONAS,
      personaInfoOf: p => PERSONAS.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
      roleWitnesses: { kind: 'unavailable', reason: 'test_no_ledger' },
      ensureAnonControl: async () => undefined,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
      onCounter: name => void counters.push(name),
      hostOrder: () => ({ sentOrder: null, doneOrder: null }),
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      armIdentityOf: NO_ARM_IDENTITY,
      originQuiesce: () => ({
        kind: 'run_window',
        proof: {
          ...{ kind: 'broker_origin_quiesced', epochStart: 3, epochEnd: 4 },
          ...{ ownMutatingExchanges: 1, foreignMutationsInWindow: 0, uncertainEpoch: false },
        },
      }),
    },
    exchanges,
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    undefined,
    canaries.map(c => markerMintForTest(c)!),
  )
  const removals = counters.filter(c => c.endsWith('.refused_then_done.removal_confirmed')).length
  return { out, removals }
}

describe('intra_tenant_rbac: a refused DELETE that landed, with a listing read last', () => {
  const tails: Readonly<Record<string, readonly Hop[]>> = {
    'the collection': [SIBLING_AFTER, LISTING],
    'the sibling under another query': [
      SIBLING_AFTER,
      read('view', `${OTHER}?view=full`, { title: SIBLING }),
    ],
    'a page above the collection': [
      SIBLING_AFTER,
      read('page', '/api/projects/p1', { items: [{ title: SIBLING }] }),
    ],
  }
  for (const [name, tail] of Object.entries(tails))
    test(`TP twin: ${name} read last, confirms on the sibling item read`, async () => {
      const { out, removals } = await settle(round(GONE, tail))
      assert.equal(out.confirmed, true, String(out.hint))
      assert.equal(out.receipt?.oracle, 'same_tenant_refused_then_done')
      assert.deepEqual(out.receipt?.evidence, ['tc', 'p2', 'd', 'r', 'after', 'sa'])
      assert.equal(removals, 1)
    })

  test('TP twin: the sibling address spelled with a trailing slash still counts as one', async () => {
    const slashed = round(GONE, [SIBLING_AFTER, LISTING]).map(e =>
      e.path === OTHER
        ? {
            ...e,
            path: `${OTHER}/`,
            pathAndQuery: `${OTHER}/`,
            rawRequestUrl: `${ORIGIN}${OTHER}/`,
          }
        : e,
    )
    const { out } = await settle(slashed)
    assert.equal(out.confirmed, true, String(out.hint))
  })

  test('TP twin: an older object only the listing shows never displaces the sibling read by address', async () => {
    const listed = [
      { id: 'i0', title: LISTED_ONLY },
      { id: 'i1', title: SIBLING },
    ]
    const exchanges = round(
      GONE,
      [SIBLING_AFTER, read('list', COLLECTION, listed)],
      [create('lc', 'i0', LISTED_ONLY), read('l1', LISTED_ITEM, { title: LISTED_ONLY })],
    )
    const { out, removals } = await settle(exchanges, [TARGET, LISTED_ONLY, SIBLING])
    assert.equal(out.confirmed, true, String(out.hint))
    assert.equal(removals, 1)
  })

  test('clean twin: the object is still served after the refusal (0 FP)', async () => {
    const alive = read('after', ITEM, { title: TARGET })
    const { out, removals } = await settle(round(alive, [SIBLING_AFTER, LISTING]))
    assert.equal(out.confirmed, false, String(out.hint))
    assert.equal(removals, 0)
  })

  test('clean twin: only the listing shows the sibling after the refusal (0 FP)', async () => {
    const { out, removals } = await settle(round(GONE, [LISTING]))
    assert.equal(out.confirmed, false, String(out.hint))
    assert.equal(removals, 0)
  })

  test('clean twin: the sibling is gone as well, a stale listing never stands in for it (0 FP)', async () => {
    const siblingGone = read('sa', OTHER, { error: 'not found' }, 404)
    const { out, removals } = await settle(round(GONE, [siblingGone, LISTING]))
    assert.equal(out.confirmed, false, String(out.hint))
    assert.equal(removals, 0)
  })
})
