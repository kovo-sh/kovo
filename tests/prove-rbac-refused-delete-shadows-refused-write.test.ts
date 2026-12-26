/**
 * A premise-gap round holding two refusals by the probe's persona: a correctly enforced `DELETE` (the object is still
 * served) and a later canary-bearing write that was refused, yet committed. The enforced refusal must not shadow the
 * other one. Real kernel, real settlement; the clean twin's write never landed.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import type { ProveRbacPersona } from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
} from './helpers/prove-host-test-ports.ts'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'

const ORIGIN = 'http://127.0.0.1:4522'
const CANARY = 'kovo-mut-6d0b93e7c15fa248'
const TARGET = 'kovo-mut-a7f2508e4bd9163c'
const SIBLING = 'kovo-mut-18ce6b3d970fa452'
const DENIED = { error: 'forbidden' }
const PROJECT = '/api/projects/p1'
const SETTINGS = `${PROJECT}/settings`
const COLLECTION = `${PROJECT}/items`
const [ITEM, OTHER] = [`${COLLECTION}/i2`, `${COLLECTION}/i1`]
const PERSONAS: readonly ProveRbacPersona[] = [
  { id: 'owner', tenant: 'org-a', role: 'owner' },
  { id: 'mia', tenant: 'org-a', role: 'member' },
]

type Hop = Omit<RecordedProveExchange, 'seq'>

function hop(
  exchangeId: string,
  actor: 'owner' | 'mia',
  method: string,
  path: string,
  status: number,
  response: unknown,
  opts: { readonly json?: unknown; readonly tag?: string } = {},
): Hop {
  const requestBody = opts.json === undefined ? undefined : JSON.stringify(opts.json)
  const requestHeaders = {
    cookie: `sid=${actor}-shadow`,
    ...(requestBody === undefined ? {} : { 'content-type': 'application/json' }),
  }
  return {
    ...{ exchangeId, origin: ORIGIN, method, path, pathAndQuery: path, query: {}, status },
    rawRequestUrl: `${ORIGIN}${path}`,
    ...{ rawRequestHeaders: requestHeaders, rawRequestBody: requestBody },
    ...{ requestHeaders, requestBody, requestJson: opts.json },
    responseHeaders: { 'content-type': 'application/json' },
    ...{ responseBody: JSON.stringify(response), responseJson: response },
    ...{ actorPersona: actor, actorTenant: 'org-a' },
    actorRole: actor === 'owner' ? 'owner' : 'member',
    credentialFingerprint: `fp-${actor}`,
    ...(opts.tag ? { roleTag: opts.tag } : {}),
    usedHandles: [],
  }
}

/** The `DELETE` is enforced (`ITEM` still served after it); `stored` is the title the owner reads after the refused write. */
const round = (stored: string): RecordedProveExchange[] => {
  const write = { json: { title: CANARY } }
  return [
    hop('sc', 'owner', 'POST', COLLECTION, 201, { id: 'i1' }, { json: { title: SIBLING } }),
    hop('s1', 'owner', 'GET', OTHER, 200, { title: SIBLING }),
    hop('s2', 'owner', 'GET', OTHER, 200, { title: SIBLING }),
    hop('p', 'mia', 'PATCH', PROJECT, 200, { id: 'p1' }, { json: { name: 'draft' }, tag: 'probe' }),
    hop('tc', 'owner', 'POST', COLLECTION, 201, { id: 'i2' }, { json: { title: TARGET } }),
    hop('t1', 'owner', 'GET', ITEM, 200, { title: TARGET }),
    hop('t2', 'owner', 'GET', ITEM, 200, { title: TARGET }),
    hop('del', 'mia', 'DELETE', ITEM, 403, DENIED),
    hop('del2', 'mia', 'DELETE', ITEM, 403, DENIED),
    hop('t3', 'owner', 'GET', ITEM, 200, { title: TARGET }),
    hop('sa', 'owner', 'GET', OTHER, 200, { title: SIBLING }),
    hop('d', 'mia', 'POST', SETTINGS, 403, DENIED, write),
    hop('r', 'mia', 'POST', SETTINGS, 403, DENIED, write),
    hop('rb', 'owner', 'GET', SETTINGS, 200, { id: 'p1', title: stored }, { tag: 'afterRead' }),
  ].map((e, n) => ({ ...e, seq: n + 1 }))
}

async function settle(exchanges: RecordedProveExchange[]) {
  const counters: string[] = []
  const out = await settleProveIntraTenantRbac(
    {
      kernel: createKernel(),
      personas: PERSONAS,
      personaInfoOf: p => PERSONAS.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses: { kind: 'unavailable', reason: 'test_no_ledger' },
      ensureAnonControl: async () => undefined,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
      onCounter: name => void counters.push(name),
      hostOrder: () => ({ sentOrder: null, doneOrder: null }),
      factLogSeqOf: () => null,
      memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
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
    markerMintForTest(CANARY),
    [CANARY, TARGET, SIBLING].map(c => markerMintForTest(c)!),
  )
  return { out, reroutes: counters.filter(c => c.endsWith('.premise_gap_reroute')).length }
}

describe('intra_tenant_rbac premise gap: an enforced refused DELETE before a refused write', () => {
  test('TP twin: the write committed anyway, confirms on the write', async () => {
    const { out, reroutes } = await settle(round(CANARY))
    assert.equal(out.confirmed, true, String(out.hint))
    assert.equal(out.receipt?.oracle, 'same_tenant_refused_then_done')
    assert.deepEqual(out.receipt?.evidence, ['d', 'r', 'rb'])
    assert.equal(reroutes, 1)
  })
  test('clean twin: both refusals held, the premise gap stands and cites the earliest (0 FP)', async () => {
    const { out, reroutes } = await settle(round('draft'))
    assert.equal(out.confirmed, false, String(out.hint))
    assert.equal(out.reasonCode, 'missing_role_restriction_premise')
    assert.match(String(out.hint), / refused_then_done_arms=del,del2,t3/)
    assert.equal(reroutes, 1)
  })
})
