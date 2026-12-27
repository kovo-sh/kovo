/**
 * QA-12c462955 n3: `listedCanaryTarget` reads "does the listing name the target id on another element?" through the
 * one bounded-result reader (`walkJsonLeavesBounded`) @kernel. A listing whose target-id element sits past the registered
 * node budget (`KERNEL_JSON_WALK_MAX_NODES`) is `exhausted`, never "absent": the veto fails closed. The canary riding
 * on the target element keeps binding however long the listing is (noisy TP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { listedCanaryTarget } from '../src/server/kernel/support/canary-object-custody.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { KERNEL_JSON_WALK_MAX_NODES } from '../src/server/kernel/support/bounded-json-walk.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4433'
const CANARY = 'kovo_tc_3b7e1d9a5c2f8e4b6a0d1c7f9e3b5a28'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer budget-a' }
const PROBER = { persona: 'member_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer budget-b' }
type Actor = typeof OWNER | null
const ITEM = 'rec5c0d2e'
const mine = { id: ITEM, title: CANARY }

function jsonEx(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  req?: unknown,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { ...JSON_HDR, ...(actor ? { authorization: actor.auth } : {}) },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req) }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}
function listedRead(body: unknown): string {
  const setup = jsonEx('setup', 1, OWNER, 'POST', '/api/items', 201, mine, { title: CANARY })
  const probe = jsonEx('prb', 2, PROBER, 'GET', `/api/items/${ITEM}`, 200, body)
  const anon = jsonEx('anon', 3, null, 'GET', `/api/items/${ITEM}`, 401, { error: 'unauthorized' })
  const input: TenancyCanaryInput = {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: setup.exchangeId,
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [anon],
  }
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
/** Canary-free, id-free filler elements that push later elements past the registered node budget. */
const filler = Array.from({ length: KERNEL_JSON_WALK_MAX_NODES }, (_, i) => ({ n: i }))

describe('n3: a listing whose target-id element sits past the walk budget never binds (0 FP)', () => {
  it('in-budget twin: an id-less canary element beside the target id on another element rejects', () => {
    assert.notEqual(listedRead([{ title: CANARY }, { id: ITEM, title: 'Untitled' }]), 'confirmed')
  })
  it('the same listing with the target-id element past the node budget still rejects', () => {
    const body = [{ title: CANARY }, ...filler, { id: ITEM, title: 'Untitled' }]
    assert.notEqual(listedRead(body), 'confirmed')
  })
})

/** `listedCanaryTarget` over one cross-tenant read probe of `/api/items/<ITEM>` answering `body`. */
function bound(body: unknown): string | null {
  const probe = jsonEx('prb', 2, PROBER, 'GET', `/api/items/${ITEM}`, 200, body)
  const pf = buildOracleFactGraph([probe]).exchangesById.get(oracleFactId(probe))!
  return listedCanaryTarget(
    { mode: 'read', probeExchange: probe, victimCanary: CANARY },
    pf,
    ITEM,
    null,
  )
}

describe('n3: listedCanaryTarget reads a past-budget target-id search as unknown, never absent', () => {
  it('the target id on another element of the listing unbinds, in budget and past it', () => {
    assert.equal(bound([{ title: CANARY }, { id: ITEM, title: 'Untitled' }]), null)
    assert.equal(bound([{ title: CANARY }, ...filler, { id: ITEM, title: 'Untitled' }]), null)
  })
  it('an id-less canary listing that never names the target keeps the id once the walk saw it all', () => {
    assert.equal(bound([{ title: CANARY }, { n: 1 }]), ITEM)
  })
  it('the canary on the target element keeps the id however long the listing is (noisy TP)', () => {
    assert.equal(bound([mine, ...filler]), ITEM)
  })
})

describe('n3 noisy TP: the canary on the target element binds however long the listing is', () => {
  it('the one-record listing of the target confirms end to end', () => {
    assert.equal(listedRead([mine]), 'effect_policy_open')
    assert.equal(listedRead([mine, { id: 'zz90a1b2', title: 'other' }]), 'effect_policy_open')
  })
})
