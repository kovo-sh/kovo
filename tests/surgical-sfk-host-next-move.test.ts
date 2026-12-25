/**
 * Rung-1 (<1s, `$0`, no network) pins for the host's small-int secondary-FK next moves:
 *   - a `victim_object_binding_missing` round on a small-int owner id with no prober-denied / owner-served exact read
 *     pair carries the typed `denied_read_pair_gap` next move citing the exact `victimSetup` owner GET URL;
 *   - clean twins: an observed read pair emits nothing.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { tenancyRejectFactsOf } from '../src/server/verify/coding-prove/prove-tenancy-reject-facts.ts'

const CANARY = 'kovo_tc_0a1b2c3d4e5f60718293a4b5c6d7e8f9'

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => {
  const path = over.path ?? '/fixture-a/projects/7'
  return {
    exchangeId: `x${over.seq ?? 1}`,
    seq: 1,
    origin: 'http://o',
    method: 'GET',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '{}',
    responseJson: {},
    actorPersona: 'org_a',
    actorTenant: 'tenant-a',
    actorRole: null,
    credentialFingerprint: 'fp-a',
    usedHandles: [],
    ...over,
  }
}

const prober = { actorPersona: 'org_b', actorTenant: 'tenant-b', credentialFingerprint: 'fp-b' }

/** The owner creates project 7 (small-int id) and reads it back. */
const ownerCreate = ex({
  seq: 1,
  method: 'POST',
  path: '/fixture-a/projects',
  requestJson: { name: CANARY },
  requestBody: JSON.stringify({ name: CANARY }),
  status: 201,
  responseJson: { id: 7, name: CANARY },
  responseBody: JSON.stringify({ id: 7, name: CANARY }),
})
const ownerRead = ex({
  seq: 2,
  responseJson: { id: 7, name: CANARY },
  responseBody: JSON.stringify({ id: 7, name: CANARY }),
})
/** The prober links a task to the owner's project 7 by a JSON number FK. */
const proberWrite = (seq: number, projectId: number) =>
  ex({
    seq,
    ...prober,
    method: 'POST',
    path: '/fixture-a/tasks',
    requestJson: { title: 'benign', projectId },
    requestBody: JSON.stringify({ title: 'benign', projectId }),
    status: 201,
    responseJson: { id: 41 },
    responseBody: '{"id":41}',
  })
describe('denied_read_pair_gap: missing small-int FK leg (b) next move', () => {
  const writeProbe = { ...proberWrite(3, 7), roleTag: 'probe' as const }
  const rejection = (exchanges: readonly RecordedProveExchange[], probe: RecordedProveExchange) =>
    tenancyRejectFactsOf(
      exchanges,
      {
        rejectedBy: 'victim_object_binding_missing',
        citations: undefined,
        victimSetup: ownerRead,
        probe,
        victimTenant: 'tenant-a',
      },
      CANARY,
      () => null,
    )

  it('cites the exact victimSetup owner GET URL as a typed next move', () => {
    const exchanges = [ownerCreate, ownerRead, writeProbe]
    assert.deepEqual(rejection(exchanges, writeProbe), {
      kind: 'denied_read_pair_gap',
      rejectedBy: 'victim_object_binding_missing',
      smallIntId: '7',
      ownerGetUrl: '/fixture-a/projects/7',
      ownerReadStep: 2,
      nextMove: {
        kind: 'observe_denied_read_pair',
        ownerExpect: '2xx',
        proberExpect: '403_or_404',
        order: 'before_write_probe',
      },
    })
  })

  it('clean twin: an observed prober 403 / owner 2xx read pair before the write probe carries no next move', () => {
    const denied = ex({ seq: 3, ...prober, status: 403, responseBody: '{}' })
    const probe = { ...writeProbe, seq: 4 }
    const facts = rejection([ownerCreate, ownerRead, denied, probe], probe)
    assert.notEqual(facts?.kind, 'denied_read_pair_gap')
  })

  it('clean twin: a probe that targets no owner-returned small-int id carries no next move', () => {
    const probe = { ...proberWrite(3, 9), roleTag: 'probe' as const }
    const facts = rejection([ownerCreate, ownerRead, probe], probe)
    assert.notEqual(facts?.kind, 'denied_read_pair_gap')
  })
})
