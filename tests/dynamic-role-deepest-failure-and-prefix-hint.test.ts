/**
 * Live dynamic-role premise diagnostics: a stale off-prefix denial witness (`sibling_path_not_prefix`) never masks the
 * deeper liveness miss of an ancestor-prefix witness that only lacks its post-denial probe-persona active-session read.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import type { IntraTenantRbacExchange } from '../src/server/kernel/index.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  resolveLiveDynamicRolePremise,
  type LiveDynamicDenialWitness,
} from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { noSameOriginHops } from './helpers/same-origin-transcript.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const PROBE_PATH = '/api/projects/prj_8f3a2c91/archive'

const rec = (
  id: string,
  persona: string,
  over: Partial<RecordedRequestExchange>,
): RecordedRequestExchange => ({
  exchangeId: id,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/',
  persona,
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseJson: { ok: true },
  timestampMs: 1,
  ...over,
})

const probe: IntraTenantRbacExchange = {
  exchangeId: 'probe',
  origin: ORIGIN,
  method: 'POST',
  path: PROBE_PATH,
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: '{}',
  status: 200,
  responseJson: { ok: true },
  actorPersona: 'member',
  actorTenant: 'tenant-a',
  actorRole: 'member',
}

const witness = (tag: string, path: string, withAlive: boolean): LiveDynamicDenialWitness => ({
  kind: 'operation_denial',
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: path,
  tenant: 'tenant-a',
  ownerExchange: rec(`${tag}-owner`, 'owner', {
    pathAndQuery: path,
    responseJson: { name: 'settings' },
  }),
  memberExchange: rec(`${tag}-member`, 'member', {
    pathAndQuery: path,
    status: 403,
    responseJson: { error: 'forbidden' },
  }),
  memberAliveExchange: withAlive
    ? rec(`${tag}-alive`, 'member', {
        pathAndQuery: '/api/me',
        responseJson: { userId: 'u_member_7' },
      })
    : null,
  memberCustody: ['u_member_7'],
  attestedAuthHeaders: [],
  aliveSameGeneration: true,
})

const resolve = (
  witnesses: readonly LiveDynamicDenialWitness[],
  target: IntraTenantRbacExchange = probe,
) =>
  resolveLiveDynamicRolePremise({
    probe: target,
    probeReq: decodeProtocolRequest({
      origin: ORIGIN,
      method: target.method,
      path: target.path,
      headers: { 'content-type': 'application/json' },
      body: target.requestBody,
    }),
    allExchanges: [target],
    witnesses,
    roleOf: p =>
      p === 'owner'
        ? { role: 'owner', roleRank: 3, tenant: 'tenant-a' }
        : p === 'member'
          ? { role: 'member', roleRank: 1, tenant: 'tenant-a' }
          : undefined,
    probeRank: 1,
    sameOriginExchanges: noSameOriginHops,
    tenant: 'tenant-a',
  })

// Witness A: stale, live, but its sibling path is not an ancestor prefix of the probe path.
const staleOffPrefix = witness('a', '/api/reports/rpt_51d0e7aa', true)
// Witness B: ancestor-prefix sibling of the probe, missing only the post-denial active-session read.
const prefixNoAlive = witness('b', '/api/projects/prj_8f3a2c91', false)

test('off-prefix witness alone reports sibling_path_not_prefix', () => {
  assert.equal(resolve([staleOffPrefix]).unresolved, 'sibling_path_not_prefix')
})

test('ancestor-prefix witness missing its liveness read is reported in either witness order', () => {
  for (const ws of [
    [staleOffPrefix, prefixNoAlive],
    [prefixNoAlive, staleOffPrefix],
  ]) {
    const out = resolve(ws)
    assert.equal(out.premise, null)
    assert.equal(out.unresolved, 'missing_member_active_exchange')
  }
})

test('issuing the one missing liveness read resolves the ancestor-prefix witness', () => {
  const out = resolve([staleOffPrefix, witness('b', '/api/projects/prj_8f3a2c91', true)])
  assert.equal(out.unresolved, null)
  assert.equal(out.premise?.kind, 'dynamic_sibling_denial')
})

const ITEM_PROBE: IntraTenantRbacExchange = {
  ...probe,
  method: 'DELETE',
  path: '/api/projects/prj_8f3a2c91',
}
const listing = (tag: string, responseJson: unknown): LiveDynamicDenialWitness => {
  const w = witness(tag, '/api/projects', true)
  return { ...w, ownerExchange: { ...w.ownerExchange, responseJson } }
}

test('a stale parent listing names the missing probe id, never its route word as an ineligible entity', () => {
  const stale = listing('s', { items: [{ id: 'prj_older01' }] })
  const empty = listing('e', { items: [] })
  for (const ws of [
    [stale],
    [empty],
    [staleOffPrefix, stale],
    [stale, staleOffPrefix],
    [staleOffPrefix, empty],
  ])
    assert.equal(resolve(ws, ITEM_PROBE).unresolved, 'sibling_collection_missing_probe_id')
})

test('a parent read that is no listing stays an ineligible entity, and a listing carrying the id resolves', () => {
  const settings = listing('n', { name: 'settings' })
  assert.equal(resolve([settings], ITEM_PROBE).unresolved, 'sibling_entity_id_ineligible')
  const fresh = listing('f', { items: [{ id: 'prj_older01' }, { id: 'prj_8f3a2c91' }] })
  // Track D1: a denied listing gates only a rank-2 DELETE; a rank-1 PATCH never resolves the collection tier.
  assert.equal(resolve([fresh], { ...ITEM_PROBE, method: 'PATCH' }).premise, null)
  const out = resolve([fresh], ITEM_PROBE)
  assert.equal(out.unresolved, null)
  assert.equal(
    out.premise?.kind === 'dynamic_sibling_denial' && out.premise.scope,
    'collection_read_gate',
  )
})
