/**
 * Two host-fact regressions of the prove loop:
 *   - the dry run of a flagless `kovo-run --prove` (`universal`, no mode) is `ready`, while an unknown oracle or an
 *     explicit mode no contract names still fails closed;
 *   - a numeric mount / parent segment the owner's create request already addressed is never read as the id its created
 *     `Location` minted, in the path unissued-id control premise and in the denied-read-pair witness alike.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { mintedLocationSegmentsOf } from '../src/server/verify/coding-prove/prove-redirect-create.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { proofRegistryContractOf } from '../src/server/verify/coding-prove/prove-script-preflight.ts'
import { smallIntPathControlPremiseOf } from '../src/server/verify/coding-prove/prove-tenancy-path-int-control.ts'
import { tenancyRejectFactsOf } from '../src/server/verify/coding-prove/prove-tenancy-reject-facts.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4000'
const OWNER = { victimCanary: 'kovo_tc_5f0e1d2c3b4a59687766554433221100', baselineId: null }

function exchange(over: Partial<RecordedProveExchange> & { path: string }): RecordedProveExchange {
  return {
    exchangeId: 'ex-probe',
    seq: 2,
    origin: ORIGIN,
    method: 'PUT',
    pathAndQuery: over.path,
    query: {},
    rawRequestUrl: `${ORIGIN}${over.path}`,
    rawRequestHeaders: {},
    rawRequestBody: 'title=x',
    requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
    requestBody: 'title=x',
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona: 'org_b',
    actorTenant: 'tenant-b',
    actorRole: null,
    credentialFingerprint: 'fp-b',
    usedHandles: [],
    ...over,
  }
}

/** The owner's empty-body `201 Created` on `path`, naming its object only in a custodied `Location`. */
const createAt = (path: string, location: string): RecordedProveExchange =>
  exchange({
    exchangeId: 'ex-create',
    seq: 1,
    method: 'POST',
    path,
    status: 201,
    responseHeaders: { location },
    actorPersona: 'org_a',
    actorTenant: 'tenant-a',
    credentialFingerprint: 'fp-a',
    headerCustody: { locationCount: 1, headerTruncated: false },
  })

const witnessOf = (victimSetup: RecordedProveExchange, probe: RecordedProveExchange) =>
  tenancyRejectFactsOf(
    [victimSetup, probe],
    {
      rejectedBy: 'victim_object_binding_missing',
      citations: undefined,
      victimSetup,
      probe,
      victimTenant: 'tenant-a',
    },
    'kovo_tc_5f0e1d2c3b4a59687766554433221100',
    () => null,
  )

describe('dry-run registry contract', () => {
  test('flagless universal is ready with one factual line', () => {
    const c = proofRegistryContractOf({ oracle: 'universal', script: '' })
    assert.equal(c.ready, true)
    assert.equal(c.lines.length, 1)
    assert.match(c.lines[0]!, /routes automatically/)
  })

  test('an unknown oracle, or any mode no contract names, fails closed', () => {
    for (const call of [
      { oracle: 'no_such_oracle' },
      { oracle: 'universal', mode: 'nope' },
      { oracle: 'cross_tenant_read', mode: 'nope' },
    ]) {
      const c = proofRegistryContractOf({ ...call, script: '' })
      assert.equal(c.ready, false, JSON.stringify(call))
      assert.match(c.lines.join('\n'), /fail closed/)
    }
  })

  test('the host dry run of a flagless prove settles dry_run_ready and sends nothing', async () => {
    let sent = 0
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'p35-universal-dry-run',
      targetOrigin: 'http://127.0.0.1:9',
      personas: [
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ],
      send: async () => {
        sent += 1
        return { status: 200, headers: {}, body: '{}' }
      },
    })
    const out = await host.runProofScript({ oracle: 'universal', script: '' }, { dryRun: true })
    assert.equal(out.confirmed, false)
    assert.ok(!out.confirmed && out.reasonCode === 'dry_run_ready', JSON.stringify(out))
    assert.equal(sent, 0)
  })
})

describe('newly minted Location id', () => {
  const create = createAt('/lang/123/items', '/lang/123/items/42')
  const elsewhere = exchange({ path: '/lang/123/other/9' })
  const onObject = exchange({ path: '/lang/123/items/42' })

  test('the control premise picks 42, never the mount segment 123', () => {
    assert.deepEqual(smallIntPathControlPremiseOf('write', create, elsewhere, OWNER), {
      kind: 'none',
    })
    assert.deepEqual(smallIntPathControlPremiseOf('write', create, onObject, OWNER), {
      kind: 'small_int',
      victimId: '42',
    })
  })

  test('the denied-read-pair witness names 42, never the mount segment 123', () => {
    assert.notEqual(witnessOf(create, elsewhere)?.kind, 'denied_read_pair_gap')
    const facts = witnessOf(create, onObject)
    assert.ok(facts?.kind === 'denied_read_pair_gap', JSON.stringify(facts))
    assert.equal(facts.smallIntId, '42')
    assert.equal(facts.ownerGetUrl, '/lang/123/items/42')
  })

  test('each request segment accounts for one Location segment', () => {
    const minted = (path: string, location: string) =>
      mintedLocationSegmentsOf(createAt(path, location))
    assert.deepEqual(minted('/orgs/1/items', '/orgs/1/items/1'), [{ slot: 3, value: '1' }])
    assert.deepEqual(minted('/orgs/7/lists/9/items', '/lists/9/items/42'), [
      { slot: 3, value: '42' },
    ])
    assert.deepEqual(minted('/lang/123/items', '/lang/123/items'), [])
  })
})
