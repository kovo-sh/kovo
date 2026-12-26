/**
 * The settlement's parent-collection witness pair feeds a rank-2 `DELETE`'s next-round `collection_read_gate`, or a safe
 * read's `NeedRoleDominanceWitness` re-send; a rank-1 write can spend it on neither. Over a real 127.0.0.1 server and the real live ledger:
 *   - a rank-1 write probe's settlement sends no pair, while its `write_field_mask` arm is still judged;
 *   - a `DELETE` or `GET` probe on the same item still brokers the pair (owner first, then member);
 *   - the pre-probe role-denial pair a field-mask write needs is untouched by the guard.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, test, type TestContext } from 'node:test'

import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import {
  brokerPreProbeRoleRestriction,
  completeRbacCausalArms,
  type RbacArmBrokerDeps,
} from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { probeEffectRankOf } from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'

const TENANT = 'tenant-a'
const COLLECTION = '/api/items'
const ITEM = `${COLLECTION}/it-7`
const MARKER = 'kovo-marker-1'
const JSON_HDR = { 'content-type': 'application/json' }
const PARENT = 'coding_prove.auto_armer.rbac_parent_witness'
const PAIR = [`owner ${COLLECTION} 200`, `member ${COLLECTION} 403`]

const probeOf = (origin: string, method: string): RecordedProveExchange => {
  const requestJson = method === 'DELETE' || method === 'GET' ? undefined : { note: MARKER }
  return {
    exchangeId: 'probe',
    seq: 1,
    origin,
    method,
    path: ITEM,
    pathAndQuery: ITEM,
    query: {},
    rawRequestUrl: ITEM,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: { accept: 'application/json', ...JSON_HDR },
    requestBody: requestJson && JSON.stringify(requestJson),
    requestJson,
    status: 200,
    responseHeaders: JSON_HDR,
    responseBody: '{}',
    responseJson: {},
    actorPersona: 'member',
    actorTenant: TENANT,
    actorRole: 'member',
    credentialFingerprint: 'fp-member',
    roleTag: 'probe',
    usedHandles: [],
  } satisfies RecordedProveExchange
}

/** One round over an app whose collection serves the owner only. */
async function startRound(t: Pick<TestContext, 'after'>, method: string) {
  const { origin } = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const ok = req.headers['x-persona'] === 'owner'
    res.writeHead(ok ? 200 : 403, JSON_HDR)
    res.end(ok ? '[{"id":"it-7"},{"id":"it-8"}]' : '{"error":"forbidden"}')
  })
  const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
  const hops: string[] = []
  const counters: string[] = []
  const persona = (id: string) => ({ id, tenant: TENANT, role: id })
  const deps: RbacArmBrokerDeps = {
    personas: [persona('owner'), persona('member')],
    personaInfoOf: persona,
    credentialFingerprintOf: p => `fp-${p}`,
    roleWitnesses: createRoleWitnessPort(ledger),
    memberAlive: {
      kind: 'bound',
      budgetMs: () => 2_000,
      send: async (req, signal) => {
        const res = await fetch(`${origin}${req.pathAndQuery}`, {
          headers: { 'x-persona': req.credKey },
          redirect: 'manual',
          signal,
        })
        const n = hops.push(`${req.credKey} ${req.pathAndQuery} ${res.status}`)
        const ex: RecordedRequestExchange = {
          exchangeId: `x-${n}`,
          origin,
          method: 'GET',
          pathAndQuery: req.pathAndQuery,
          persona: req.credKey,
          requestHeaders: { accept: 'application/json' },
          status: res.status,
          responseHeaders: Object.fromEntries(res.headers.entries()),
          responseBody: await res.text(),
          timestampMs: n,
        }
        ledger.recordExchange({
          ...ex,
          credKey: req.credKey,
          tenant: TENANT,
          dispatchedAfter: n - 1,
          ...custodyStamps({}),
        })
        return ex
      },
    },
    factLogSeqOf: () => null,
    onCounter: name => void counters.push(name),
  }
  const probe = probeOf(origin, method)
  const settle = () => {
    const outranks = (a: string, b: string) => a === 'owner' && b === 'member'
    return completeRbacCausalArms(deps, probe, [probe], TENANT, () => outranks, MARKER)
  }
  return { deps, probe, hops, counters, settle }
}

describe('settlement parent-collection pair: never for a rank-1 write', () => {
  test('effect rank: DELETE is 2, every other write is 1', () => {
    assert.deepEqual(
      ['DELETE', 'delete', 'PATCH', 'PUT', 'POST'].map(probeEffectRankOf),
      [2, 2, 1, 1, 1],
    )
  })

  for (const method of ['PATCH', 'PUT', 'POST'])
    test(`a rank-1 ${method} settlement sends no pair and still judges its field mask`, async t => {
      const { hops, counters, settle } = await startRound(t, method)
      await settle()
      assert.deepEqual(hops, [])
      assert.deepEqual(
        counters.filter(c => c.startsWith(PARENT)),
        [`${PARENT}.rank1_write_probe`],
      )
      assert.ok(
        counters.some(c => c.startsWith('coding_prove.rbac.write_field_mask.')),
        counters.join(),
      )
    })

  for (const method of ['DELETE', 'GET'])
    test(`a ${method} settlement still brokers the pair`, async t => {
      const { hops, counters, settle } = await startRound(t, method)
      await settle()
      assert.deepEqual(hops, PAIR)
      assert.deepEqual(
        counters.filter(c => c.startsWith(PARENT)),
        [`${PARENT}_brokered`],
      )
    })

  test('the pre-probe role denial of a PATCH field mask is still brokered', async t => {
    const { deps, probe, hops, counters } = await startRound(t, 'PATCH')
    await brokerPreProbeRoleRestriction(deps, probe, new Set(), [])
    assert.deepEqual(hops.slice(0, 2), PAIR)
    assert.ok(counters.includes(`${PARENT}_brokered`))
  })
})
