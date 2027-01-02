/**
 * The HTTP readers the prover shares: which status is a redirect (RFC 9110 §15.4, never a `304`), and which values a
 * recorded delete names, whatever wire format carried them.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import * as gatewayHeaders from '../src/server/boundary/egress/gateway-headers.ts'
import { isRedirectStatus } from '../src/server/core/http/redirect-location.ts'
import { isRedirect as isMountRedirectStatus } from '../src/server/engine/coding-swarm/mounted-source-spelling.ts'
import { UNATTESTED_TENANT_HIERARCHY } from '../src/server/kernel/support/tenant-boundary-relation.ts'
import { closeCredentialFreeRedirect } from '../src/server/verify/coding-prove/choreography/anon-control.ts'
import { isRedirect as isHopRedirect } from '../src/server/verify/coding-prove/projector/round-hops.ts'
import { judgeCrossSiteClickjacking } from '../src/server/verify/coding-prove/prove-cross-site-clickjacking.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { standingTenancyCode } from '../src/server/verify/coding-prove/prove-tenancy-standing.ts'
import { record } from './helpers/clickjacking-record.ts'

const ex = (exchangeId: string, over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId,
  seq: 1,
  origin: 'http://o',
  method: 'GET',
  path: '/items/42',
  pathAndQuery: over.path ?? '/items/42',
  query: {},
  rawRequestUrl: over.path ?? '/items/42',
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
})

const FOLLOWED = [301, 302, 303, 307, 308]
const NOT_FOLLOWED = [200, 300, 304, 305, 306, 399, 400]

describe('one redirect status reading', () => {
  it('the five statuses a client follows, never a 304', () => {
    assert.equal(gatewayHeaders.isRedirectStatus, isRedirectStatus)
    const hop = (status: number) =>
      isHopRedirect({ ex: ex('h', { status }) } as Parameters<typeof isHopRedirect>[0])
    for (const reads of [isRedirectStatus, isMountRedirectStatus, hop]) {
      assert.deepEqual(FOLLOWED.filter(reads), FOLLOWED)
      assert.deepEqual(NOT_FOLLOWED.filter(reads), [])
    }
  })

  it('an anonymous control answered 304 opens no redirect closure', async () => {
    const countersAt = async (status: number): Promise<string[]> => {
      const counted: string[] = []
      const core = { onCounter: (name: string) => counted.push(name) }
      await closeCredentialFreeRedirect(
        core as unknown as Parameters<typeof closeCredentialFreeRedirect>[0],
        ex('control', { status }),
        { method: 'GET', url: 'http://o/items/42' },
        true,
        () => assert.fail('nothing is sent'),
      )
      return counted
    }
    assert.deepEqual(await countersAt(304), [])
    assert.deepEqual(await countersAt(302), [
      'coding_prove.anon_control.redirect_closure_refused.location_unfollowable',
    ])
  })

  it('a framed document answered 304 is no displayed document (0 FP)', () => {
    const judged = (status: number) =>
      judgeCrossSiteClickjacking(record(1, 1, 'none', undefined, status), evaluate => evaluate())
    assert.equal(judged(200).confirmed, true)
    for (const status of [302, 304]) {
      const j = judged(status)
      assert.deepEqual([j.confirmed, j.reasonCode], [false, judged(302).reasonCode], `${status}`)
      assert.equal(j.reasonCode, 'clickjacking_framed_document_unsealed')
    }
  })
})

describe('the object a foreign delete names, in any wire format', () => {
  /** The owner's object at `path` was served, the foreign `probe` ran, and the owner's read then answers 404. */
  const settle = (probe: Partial<RecordedProveExchange>, path = '/items/42') => {
    const owner = ex('own', { method: 'POST', status: 201 })
    const sent = ex('prb', {
      seq: 3,
      method: 'POST',
      path: '/items/bulk-delete',
      // Not accepted by status: only the owner's own reads can show this delete ran.
      status: 500,
      actorPersona: 'org_b',
      actorTenant: 'tenant-b',
      credentialFingerprint: 'fp-b',
      ...probe,
    })
    const afterRead = ex('aft', { seq: 5, path, status: 404 })
    return standingTenancyCode({
      mode: 'delete',
      probe: sent,
      owner,
      victimCanary: null,
      mutationCanary: null,
      afterRead,
      movedCells: [],
      isPeerClaim: false,
      hierarchy: UNATTESTED_TENANT_HIERARCHY,
      exchanges: [owner, ex('bef', { seq: 2, path }), sent, afterRead],
    })
  }
  const json = (body: unknown, path = '/items/bulk-delete'): Partial<RecordedProveExchange> => ({
    path,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify(body),
  })
  const form = (body: string): Partial<RecordedProveExchange> => ({
    requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
    requestBody: body,
  })
  const multipart = (id: string): Partial<RecordedProveExchange> => ({
    requestHeaders: { 'content-type': 'multipart/form-data; boundary=b0' },
    requestBody: `--b0\r\nContent-Disposition: form-data; name="id"\r\n\r\n${id}\r\n--b0--\r\n`,
  })
  const inline = (id: number) =>
    json({ query: `mutation { deleteItem(id: ${id}) { id } }` }, '/graphql')
  const variables = (id: number) =>
    json(
      {
        query: 'mutation D($ids: [Int!]!) { deleteItems(ids: $ids) { id } }',
        variables: { ids: [7, id] },
      },
      '/graphql',
    )
  const longList = (id: number) => json({ ids: [...Array.from({ length: 100 }, () => 7), id] })

  const shapes: readonly (readonly [string, (id: number) => Partial<RecordedProveExchange>])[] = [
    ['GraphQL inline literal', inline],
    ['GraphQL numeric variables', variables],
    ['form field', id => form(`note=x&id=${id}`)],
    ['multipart field', id => multipart(String(id))],
    ['numeric array field', id => json({ ids: [7, id] })],
    ['bare numeric array', id => json([7, id])],
    ['numeric array longer than the decoder walks', longList],
  ]
  for (const [name, probe] of shapes)
    it(`${name}: the named object is an open policy, another object is not`, () => {
      assert.equal(settle(probe(42)), 'effect_policy_open')
      assert.equal(settle(probe(43)), 'probe_not_ok_or_empty_data')
    })

  it('percent-encoded path ids match in either spelling', () => {
    const [raw, plain] = ['/items/%34%32', '/items/42']
    const uuid = '3f2b8c1e-5d4a-4f6b-9a7c-0e1d2c3b4a5f'
    const escaped = `/items/${uuid.replaceAll('-', '%2D')}`
    const del = (path: string) => ({ method: 'DELETE', path })
    assert.equal(settle(del(`${raw}/remove`), plain), 'effect_policy_open')
    assert.equal(settle(del(`${escaped}/remove`), `/items/${uuid}`), 'effect_policy_open')
    assert.equal(settle(del(`/items/${uuid}/remove`), escaped), 'effect_policy_open')
    assert.equal(settle(json({ ids: [uuid] }), escaped), 'effect_policy_open')
    assert.equal(settle(del('/items/%34%33/remove'), plain), 'probe_not_ok_or_empty_data')
  })
})
