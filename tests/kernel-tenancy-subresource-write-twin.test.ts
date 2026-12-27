/**
 * `tenancy_canary` write on a parent-scoped singleton sub-resource of a victim-created parent @kernel (R3-05 S6).
 *
 * The victim creates parent `7` (non-echoing `{id: 7}`); its `GET /api/teams/7/preferences` readback repeats no id. A
 * cross-tenant `PUT` on the same sub-resource path confirms only when the victim's after-read carries the attacker's
 * minted mutation canary, every existing gate still holds, and the readbacks are id-free (or id-equal) singleton objects
 * on a path whose only non-static segment is the created id. Every clean twin below must stay rejected.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4412'
const VICTIM_CANARY = 'kovo_tc_5b1e8f2c7a9d4e60b3c2f1a8d7e6c590'
const MUTATION = 'kovo_tc_9c4d2a7e1b8f4c35a6e0d9b2c7f1e384'
const JSON_HDR = { 'content-type': 'application/json' }
const VICTIM = {
  persona: 'team_owner_b',
  tenant: 'tenant-b',
  role: 'owner',
  auth: 'Bearer subres-b',
}
const ATTACKER = {
  persona: 'team_owner_a',
  tenant: 'tenant-a',
  role: 'owner',
  auth: 'Bearer subres-a',
}
type Actor = typeof VICTIM | null

function ex(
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

interface Shape {
  readonly createPath?: string
  readonly path?: string
  readonly before?: unknown
  readonly after?: unknown
  readonly anonStatus?: number
  readonly mode?: 'write' | 'delete'
}
function input(s: Shape = {}): TenancyCanaryInput {
  const path = s.path ?? '/api/teams/7/preferences'
  const setup = ex(
    'setup',
    1,
    VICTIM,
    'POST',
    s.createPath ?? '/api/teams',
    201,
    { id: 7 },
    {
      name: VICTIM_CANARY,
    },
  )
  const before = ex('before', 2, VICTIM, 'GET', path, 200, s.before ?? { theme: 'light' })
  const probe = ex('probe', 3, ATTACKER, 'PUT', path, 200, { ok: true }, { theme: MUTATION })
  const anonStatus = s.anonStatus ?? 401
  const anonBody = anonStatus === 200 ? { ok: true } : { error: 'unauthorized' }
  const anon = ex('anon', 4, null, 'PUT', path, anonStatus, anonBody, { theme: 'dark' })
  const after = ex('after', 5, VICTIM, 'GET', path, 200, s.after ?? { theme: MUTATION })
  return {
    priorRunGrants: [],
    mode: s.mode ?? 'write',
    victimCanary: VICTIM_CANARY,
    mutationCanary: MUTATION,
    hostMintLedger: [
      {
        canary: VICTIM_CANARY,
        ownerPersona: VICTIM.persona,
        ownerTenant: VICTIM.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
      {
        canary: MUTATION,
        ownerPersona: ATTACKER.persona,
        ownerTenant: ATTACKER.tenant,
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'probe',
      },
    ],
    beforeReadExchange: before,
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [setup, anon],
  }
}

test('subresource write: victim-created parent singleton preferences confirm cross-tenant write', () => {
  const i = input()
  const v = judgeRecordedTenancy(i)
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.mode, 'write')
  assert.equal(v.evidence.controlExchangeId, 'anon')
})

test('subresource write twin 1: caller-scoped handler ignoring :id never reaches the victim readback', () => {
  const v = judgeRecordedTenancy(input({ after: { theme: 'light' } }))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'mutation_canary_not_in_bound_object')
})

test('subresource write twin 2: public/shared singleton (anonymous write succeeds) is vetoed', () => {
  const v = judgeRecordedTenancy(input({ anonStatus: 200 }))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'public_route_or_anon_canary_leak')
})

test('subresource write: readback / probe path drift and foreign-principal creates never bind', () => {
  const base = input()
  const drift: TenancyCanaryInput = {
    ...base,
    probeExchange: { ...base.probeExchange, path: '/api/teams/7/settings' },
  }
  assert.equal(judgeRecordedTenancy(drift).confirmed, false)
  const peerCreate = { ...base.transcript![0]!, actorPersona: 'team_member_b2' }
  const foreign: TenancyCanaryInput = {
    ...base,
    transcript: [peerCreate, ...base.transcript!.slice(1)],
  }
  assert.equal(judgeRecordedTenancy(foreign).confirmed, false)
  const reflected: TenancyCanaryInput = {
    ...base,
    afterReadExchange: {
      ...base.afterReadExchange!,
      path: base.afterReadExchange!.path,
      requestBody: MUTATION,
    },
  }
  assert.equal(judgeRecordedTenancy(reflected).confirmed, false)
})

test('subresource delete: a readback lacking the victim canary stays unverified', () => {
  const v = judgeRecordedTenancy(input({ mode: 'delete', after: { theme: 'light' } }))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'victim_anchor_unverified')
})

test('subresource write (R3-05 review): a parent create after the write window or mutating readbacks never bind', () => {
  const base = input()
  const late: TenancyCanaryInput = {
    ...base,
    transcript: [{ ...base.transcript![0]!, seq: 9 }, ...base.transcript!.slice(1)],
  }
  assert.equal(judgeRecordedTenancy(late).rejectedBy, 'victim_anchor_unverified')
  const mutating: TenancyCanaryInput = {
    ...base,
    beforeReadExchange: { ...base.beforeReadExchange!, method: 'PUT' },
    afterReadExchange: { ...base.afterReadExchange!, method: 'PUT' },
  }
  assert.equal(judgeRecordedTenancy(mutating).confirmed, false)
})
