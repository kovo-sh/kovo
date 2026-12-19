/**
 * BH43-TENANCY-ANON-CONTROL: write-mode `tenancy_canary` object binding @kernel (R3-05).
 *
 * A login-gated child create on the victim object (anonymous 401, attacker 201) embeds the attacker's mutation canary
 * in a child record of the victim's after-read. The canary must sit on the target object itself, never inside an
 * embedded child record that carries its own id, so the child create never reads as an overwrite of the object.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const VICTIM_CANARY = 'kovo_tc_3e7a1c9b5d2f4086a1c3e5b7d9f0a2c4'
const MUTATION = 'kovo_tc_8b2d4f6a0c1e3a5c7e9b1d3f5a7c9e0b'
const JSON_HDR = { 'content-type': 'application/json' }
const VICTIM = {
  persona: 'owner_a',
  tenant: 'tenant-a',
  role: 'owner',
  auth: 'Bearer bh43-owner-a',
}
const ATTACKER = {
  persona: 'member_b',
  tenant: 'tenant-b',
  role: 'member',
  auth: 'Bearer bh43-member-b',
}
const OTHER = {
  persona: 'member_c',
  tenant: 'tenant-c',
  role: 'member',
  auth: 'Bearer bh43-member-c',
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
  /** Child create on the listing (`POST /api/listings/42/questions`) instead of a direct overwrite. */
  readonly child?: boolean
  /** Add a denied authenticated third-tenant control on the probe operation and object. */
  readonly otherControl?: boolean
}
function input(s: Shape = {}): TenancyCanaryInput {
  const obj = '/api/listings/42'
  const [method, path] = s.child ? ['POST', `${obj}/questions`] : ['PUT', obj]
  const req = s.child ? { body: MUTATION } : { title: MUTATION }
  const setup = ex(
    'setup',
    1,
    VICTIM,
    'POST',
    '/api/listings',
    201,
    { id: 42 },
    { title: VICTIM_CANARY },
  )
  const before = ex('before', 2, VICTIM, 'GET', obj, 200, {
    id: 42,
    title: VICTIM_CANARY,
    questions: [],
  })
  const probe = ex(
    'probe',
    3,
    ATTACKER,
    method,
    path,
    s.child ? 201 : 200,
    s.child ? { id: 9 } : { id: 42 },
    req,
  )
  const anon = ex('anon', 4, null, method, path, 401, { error: 'unauthorized' }, req)
  const other = ex('other', 5, OTHER, method, path, 403, { error: 'forbidden' }, req)
  const after = ex(
    'after',
    6,
    VICTIM,
    'GET',
    obj,
    200,
    s.child
      ? { id: 42, title: VICTIM_CANARY, questions: [{ id: 9, body: MUTATION }] }
      : { id: 42, title: MUTATION, questions: [] },
  )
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
    controlExchanges: s.otherControl ? [other] : [],
    transcript: [setup, anon, ...(s.otherControl ? [other] : [])],
  }
}

test('tenancy write twin: login-gated child create on the victim listing never confirms', () => {
  const v = evaluateTenancyCanary(input({ child: true }))
  assert.equal(
    v.confirmed,
    false,
    `confirmed=${v.confirmed} (controlExchangeId=${v.evidence.controlExchangeId})`,
  )
})

test('tenancy write twin: canary in an embedded child record is not bound to the listing', () => {
  const v = evaluateTenancyCanary(input({ child: true, otherControl: true }))
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'mutation_canary_not_in_bound_object')
})

test('tenancy write twin: array child records never bind, even id-less, odd-keyed or id-colliding (R3-05)', () => {
  for (const [childId, questions] of [
    [42, [{ id: 42, body: MUTATION }]],
    [9, [{ body: MUTATION, author: 'member_b' }]],
    [9, [{ questionId: 9, body: MUTATION }]],
  ] as const) {
    const i = input({ child: true, otherControl: true })
    const after = { id: 42, title: VICTIM_CANARY, questions }
    const v = evaluateTenancyCanary({
      ...i,
      probeExchange: {
        ...i.probeExchange,
        responseBody: JSON.stringify({ id: childId }),
        responseJson: { id: childId },
      },
      afterReadExchange: {
        ...i.afterReadExchange!,
        responseBody: JSON.stringify(after),
        responseJson: after,
      },
    })
    assert.equal(v.rejectedBy, 'mutation_canary_not_in_bound_object', JSON.stringify(after))
  }
})

test('tenancy write clean twins: direct overwrites bind on the object itself and still confirm', () => {
  const anonOnly = evaluateTenancyCanary(input())
  assert.equal(anonOnly.confirmed, true, anonOnly.reason)
  assert.equal(anonOnly.evidence.controlExchangeId, 'anon')
  const other = evaluateTenancyCanary(input({ otherControl: true }))
  assert.equal(other.confirmed, true, other.reason)
  // Id-less containers and a same-id wrapper are the object itself, not an embedded child record.
  const owner = { id: 42, title: VICTIM_CANARY }
  for (const after of [
    { ...owner, attrs: { title: MUTATION }, questions: [] },
    { ...owner, tags: [MUTATION], questions: [{ id: 9, body: 'unrelated' }] },
    { data: { id: 42, listing: { id: 42, title: MUTATION } } },
  ]) {
    const i = input()
    const v = evaluateTenancyCanary({
      ...i,
      afterReadExchange: {
        ...i.afterReadExchange!,
        responseBody: JSON.stringify(after),
        responseJson: after,
      },
    })
    assert.equal(v.confirmed, true, `${JSON.stringify(after)}: ${v.reason}`)
  }
})
