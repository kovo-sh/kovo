/**
 * Post-merge P0 pmr-b0d32e6c9335 (R1 hollow wiring) @kernel (R3-05): `isShareOrGrantFact` carried a write-mode
 * `probe` option that no production caller passed. It is deleted rather than wired. Six independent R3-05 reviews
 * each built a live write FP once it was wired. The last showed why the class can't be closed lexically: open-write
 * markers (`public_edit`, `anyone_can_edit`) never veto alone, so stripping the read pair beside them confirms an
 * open-collaboration write. Write/delete probes keep the read-mode anchor publicness veto: fail closed.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  buildOracleFactGraph,
  isShareOrGrantFact,
} from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4418'
const VICTIM_CANARY = 'kovo_tc_5c1e3a7b9d0f2468ace13579bdf02468'
const MUTATION = 'kovo_tc_9a8b7c6d5e4f30211f2e3d4c5b6a7980'
const JSON_HDR = { 'content-type': 'application/json' }
const VICTIM = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer pw-owner-a' }
const ATTACKER = {
  persona: 'member_b',
  tenant: 'tenant-b',
  role: 'member',
  auth: 'Bearer pw-member-b',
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

/** Direct cross-tenant overwrite; `marker` rides on the victim record in the before-read (the anchor) and after-read. */
function writeInput(marker: Record<string, unknown>): TenancyCanaryInput {
  const obj = '/api/notes/42'
  const req = { title: MUTATION }
  const setup = ex(
    'setup',
    1,
    VICTIM,
    'POST',
    '/api/notes',
    201,
    { id: 42 },
    { title: VICTIM_CANARY },
  )
  const before = ex('before', 2, VICTIM, 'GET', obj, 200, {
    id: 42,
    title: VICTIM_CANARY,
    ...marker,
  })
  const probe = ex('probe', 3, ATTACKER, 'PUT', obj, 200, { id: 42 }, req)
  const anon = ex('anon', 4, null, 'PUT', obj, 401, { error: 'unauthorized' }, req)
  const after = ex('after', 5, VICTIM, 'GET', obj, 200, { id: 42, title: MUTATION, ...marker })
  return {
    priorRunGrants: [],
    mode: 'write',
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
    controlExchanges: [],
    transcript: [setup, anon],
  }
}

test('hollow write-mode option is gone: a stray write probe argument still vetoes read publicness', () => {
  const ex0: OracleExchangeLike = {
    exchangeId: 'before',
    seq: 1,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/notes/42',
    requestHeaders: { authorization: VICTIM.auth },
    status: 200,
    responseHeaders: JSON_HDR,
    responseJson: { id: '42', title: VICTIM_CANARY, isPublic: true },
    actorPersona: VICTIM.persona,
    actorTenant: VICTIM.tenant,
  }
  const f = buildOracleFactGraph([ex0]).exchangesById.get(oracleFactId(ex0))!
  // On main the 8th argument switched on the write-mode read-audience strip; it is deleted, so it is inert.
  const call = isShareOrGrantFact as (...a: unknown[]) => boolean
  assert.equal(call(f, false, true, '42', null, VICTIM_CANARY, [], 'write'), true)
  assert.equal(isShareOrGrantFact(f, false, true, '42', null, VICTIM_CANARY, []), true)
})

test('write probe: clean twin confirms; read publicness on the anchor still vetoes (fail closed) (now an open policy, Tier 2)', () => {
  const clean = judgeRecordedTenancy(writeInput({}))
  assert.equal(
    clean.rejectedBy,
    'effect_policy_open',
    `baseline write TP: ${clean.rejectedBy ?? ''} ${clean.reason}`,
  )
  for (const marker of [
    { isPublic: true },
    { visibility: 'PUBLIC' },
    { privacy: 'everyone' },
    // R3-05 review 6: an open-write marker alone never vetoes; the read pair beside it is what keeps 0-FP.
    { visibility: 'public', public_edit: true },
    { isPublic: true, anyone_can_edit: true },
    { visibility: 'public', editable_by: 'everyone' },
    // Write/grant markers.
    { publicWritable: true },
    { sharedWith: ['member_b'] },
    { acl: { publish: 'everyone' } },
  ]) {
    const v = judgeRecordedTenancy(writeInput(marker))
    assert.equal(v.confirmed, false, JSON.stringify(marker))
    assert.equal(v.rejectedBy, 'effect_policy_open', JSON.stringify(marker))
  }
})
