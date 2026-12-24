// @kernel
/**
 * COUNCIL-ARM-IDENTITY W1-KERNEL (Rung 1, <1s, $0, unmocked): the pure arm-identity relation over the broker's sealed
 * per-arm identity (`relateArms` / `armIdentitiesAdmit`), strict proactive negotiation on every pairing (an unrecorded
 * header plane is `negotiation_unobserved`; a one-sided vendor `Accept` never binds a readback), no control selector
 * drop (a scrubbed vault-authenticated control never drops `X-Org-Id`), and the QA route-keyed P2 method gates (a
 * bodyless `DELETE` control never binds a body-addressed write; `OPTIONS` / `TRACE` / `QUERY` never count as the safe
 * read that may drop initiator context). Every rejecting case sits beside its confirming clean twin.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { freezeHostArmIdentity } from '../src/server/core/ports/arm-identity-port.ts'
import {
  armIdentitiesAdmit,
  relateArms,
} from '../src/server/kernel/support/arm-identity-relation.ts'
import {
  readbackPlanesBind,
  sameTargetExceptValue,
  type ControlVariation,
  type SealedRequestPlanes,
} from '../src/server/kernel/support/evidence-binding.ts'
import {
  negotiationLinesOf,
  negotiationPlanesBind,
} from '../src/server/kernel/support/negotiation-binding.ts'

const hex = (c: string): string => c.repeat(64)
const DOMAIN = hex('d')
const OWNER_A_TOKEN = hex('1')
const MEMBER_A_TOKEN = hex('2')
const ORG_B_BEARER = hex('3')
const ORG_A_COOKIE = hex('a')
const ORG_B_COOKIE = hex('b')

const vault = (persona: string, name: string, valueHmac: string) => ({
  carrier: 'header',
  name,
  valueHmac,
  source: { kind: 'persona_vault', persona },
})
const jarCookie = (valueHmac: string) => ({
  carrier: 'cookie',
  name: 'current_org',
  valueHmac,
  source: { kind: 'jar_entry', guest: false },
})
const persona = (
  handle: string,
  tenant: string | null,
  token: string,
  extra: readonly object[] = [],
  domain = DOMAIN,
) =>
  freezeHostArmIdentity({
    kind: 'attested',
    domain,
    principal: { kind: 'persona', handle, tenant, vaultAtomHmacs: [token] },
    atoms: [vault(handle, 'authorization', token), ...extra],
    negotiation: [],
  })
const callerBearer = (token: string) =>
  freezeHostArmIdentity({
    kind: 'attested',
    domain: DOMAIN,
    principal: { kind: 'caller_principal' },
    atoms: [
      {
        carrier: 'header',
        name: 'authorization',
        valueHmac: token,
        source: { kind: 'caller_supplied', observedInRun: false },
      },
    ],
    negotiation: [],
  })
const credentialFree = (atoms: readonly object[] = []) =>
  freezeHostArmIdentity({
    kind: 'attested',
    domain: DOMAIN,
    principal: { kind: 'anonymous' },
    atoms,
    negotiation: [],
  })

describe('relateArms: one total relation over sealed host identities', () => {
  const ownerA = persona('owner_a', 'org-a', OWNER_A_TOKEN, [jarCookie(ORG_A_COOKIE)])

  it('the same principal with the same atom multiset is same_wire', () => {
    const again = persona('owner_a', 'org-a', OWNER_A_TOKEN, [jarCookie(ORG_A_COOKIE)])
    assert.deepEqual(relateArms(ownerA, again), { kind: 'same_wire' })
  })

  it('a jar-switched current_org cookie beside the same session is atoms_differ', () => {
    const switched = persona('owner_a', 'org-a', OWNER_A_TOKEN, [jarCookie(ORG_B_COOKIE)])
    assert.deepEqual(relateArms(ownerA, switched), { kind: 'scope_unproven', why: 'atoms_differ' })
  })

  it('a cookie-free unattested Bearer reader is caller_principal_reader (blueprint FP #1)', () => {
    assert.deepEqual(relateArms(ownerA, callerBearer(ORG_B_BEARER)), {
      kind: 'scope_unproven',
      why: 'caller_principal_reader',
    })
  })

  it('an attested credential-free arm with zero atoms is credential_free; with a jar cookie it is not', () => {
    assert.deepEqual(relateArms(ownerA, credentialFree()), { kind: 'credential_free' })
    const guestJar = credentialFree([
      {
        carrier: 'cookie',
        name: 'current_org',
        valueHmac: ORG_B_COOKIE,
        source: { kind: 'jar_entry', guest: true },
      },
    ])
    assert.deepEqual(relateArms(ownerA, guestJar), {
      kind: 'scope_unproven',
      why: 'principal_differs',
    })
  })

  it('two personas of one host tenant with disjoint vaults and one context are other_persona_same_scope', () => {
    const memberA = persona('member_a', 'org-a', MEMBER_A_TOKEN, [jarCookie(ORG_A_COOKIE)])
    assert.deepEqual(relateArms(ownerA, memberA), { kind: 'other_persona_same_scope' })
    const memberSwitched = persona('member_a', 'org-a', MEMBER_A_TOKEN, [jarCookie(ORG_B_COOKIE)])
    assert.deepEqual(relateArms(ownerA, memberSwitched), {
      kind: 'scope_unproven',
      why: 'atoms_differ',
    })
    const memberB = persona('member_b', 'org-b', MEMBER_A_TOKEN, [jarCookie(ORG_A_COOKIE)])
    assert.deepEqual(relateArms(ownerA, memberB), {
      kind: 'scope_unproven',
      why: 'principal_differs',
    })
    const noTenant = persona('member_x', null, MEMBER_A_TOKEN, [jarCookie(ORG_A_COOKIE)])
    assert.deepEqual(relateArms(ownerA, noTenant), {
      kind: 'scope_unproven',
      why: 'tenant_unattested',
    })
    const sharedVault = persona('member_a', 'org-a', OWNER_A_TOKEN, [jarCookie(ORG_A_COOKIE)])
    assert.deepEqual(relateArms(ownerA, sharedVault), {
      kind: 'scope_unproven',
      why: 'principal_differs',
    })
  })

  it('two HMAC domains never compare; an unattested arm never relates', () => {
    const otherDomain = persona(
      'owner_a',
      'org-a',
      OWNER_A_TOKEN,
      [jarCookie(ORG_A_COOKIE)],
      hex('e'),
    )
    assert.deepEqual(relateArms(ownerA, otherDomain), {
      kind: 'scope_unproven',
      why: 'domain_differs',
    })
    for (const raw of [
      undefined,
      { kind: 'unattested', reason: 'duplicate_carrier' },
      { kind: 'x' },
    ])
      assert.deepEqual(relateArms(ownerA, freezeHostArmIdentity(raw)), {
        kind: 'scope_unproven',
        why: 'unattested',
      })
  })

  it('armIdentitiesAdmit: two legacy snapshots defer to the wire planes; a mixed or degraded pair never binds', () => {
    assert.equal(armIdentitiesAdmit(undefined, null, 'same_principal'), true)
    assert.equal(armIdentitiesAdmit(ownerA, undefined, 'same_principal'), false)
    const dup = freezeHostArmIdentity({ kind: 'unattested', reason: 'duplicate_carrier' })
    assert.equal(armIdentitiesAdmit(dup, dup, 'same_principal'), false)
    assert.equal(armIdentitiesAdmit(ownerA, ownerA, 'same_principal'), true)
    assert.equal(armIdentitiesAdmit(ownerA, credentialFree(), 'same_principal'), false)
    assert.equal(armIdentitiesAdmit(ownerA, credentialFree(), 'same_or_credential_free'), true)
    assert.equal(
      armIdentitiesAdmit(ownerA, callerBearer(ORG_B_BEARER), 'same_or_credential_free'),
      false,
    )
  })
})

describe('negotiationPlanesBind: observed planes only (QA c60-31457d59f2)', () => {
  it('an unrecorded header plane is negotiation_unobserved, never an empty one', () => {
    const unobserved = { ok: false, reason: 'negotiation_unobserved' }
    assert.deepEqual(negotiationPlanesBind(undefined, []), unobserved)
    assert.deepEqual(negotiationPlanesBind([], null), unobserved)
    assert.deepEqual(negotiationPlanesBind(undefined, undefined), unobserved)
    assert.deepEqual(negotiationPlanesBind([], []), { ok: true })
    assert.equal(negotiationLinesOf(null), undefined)
  })

  it('omitted Accept beside an explicit */* never binds; the same omission binds', () => {
    const omitted = negotiationLinesOf(Object.entries({}))
    assert.deepEqual(
      negotiationPlanesBind(omitted, negotiationLinesOf(Object.entries({ Accept: '*/*' }))),
      {
        ok: false,
        reason: 'negotiation_differs',
      },
    )
    assert.deepEqual(
      negotiationPlanesBind(omitted, negotiationLinesOf(Object.entries({ 'x-org-id': 'a' }))),
      {
        ok: true,
      },
    )
    assert.deepEqual(
      negotiationPlanesBind(
        negotiationLinesOf(
          Object.entries({ Accept: 'application/json', accept: 'application/json' }),
        ),
        negotiationLinesOf(Object.entries({ accept: 'application/json' })),
      ),
      { ok: false, reason: 'duplicate_header_key' },
    )
  })
})

const ORIGIN = 'https://app-a.test'
const planes = (
  method: string,
  pathAndQuery: string,
  requestHeaders: Record<string, string>,
  body: string,
): SealedRequestPlanes => ({
  origin: ORIGIN,
  method,
  pathAndQuery,
  headers: { requestHeaders, attestedAuthHeaders: [] },
  body,
})
const READBACK: ControlVariation = { kind: 'any_operation', principal: 'other', body: 'free' }

describe('sameTargetExceptValue: strict negotiation and no control selector drop', () => {
  const write = planes(
    'POST',
    '/api/roles',
    { 'content-type': 'application/json' },
    '{"role":"admin"}',
  )

  it('a one-sided vendor Accept readback never binds (blueprint FP #2); the aligned readback does', () => {
    const vendor = { accept: 'application/vnd.org-b+json' }
    assert.equal(
      sameTargetExceptValue(write, planes('GET', '/api/roles', vendor, ''), READBACK),
      false,
    )
    const aligned = {
      ...write,
      headers: { requestHeaders: { ...vendor }, attestedAuthHeaders: [] },
    }
    assert.equal(
      sameTargetExceptValue(aligned, planes('GET', '/api/roles', vendor, ''), READBACK),
      true,
    )
  })

  it('a scrubbed control never drops X-Org-Id (blueprint FP #3); the carrying control binds', () => {
    const probe = planes('POST', '/api/items/7', { 'x-org-id': 'org-a', cookie: 'sid=s1' }, '{}')
    const denied: ControlVariation = { kind: 'denied_control', principal: 'same' }
    assert.equal(
      sameTargetExceptValue(probe, planes('POST', '/api/items/7', {}, '{}'), denied),
      false,
    )
    const carried = planes('POST', '/api/items/7', { 'x-org-id': 'org-a' }, '{}')
    assert.equal(sameTargetExceptValue(probe, carried, denied), true)
  })

  it('QA P2: a bodyless DELETE control never binds a body-addressed write; a bodyless GET does', () => {
    const probe = planes('POST', '/api/items/7', {}, '{"org":"org-a"}')
    const control: ControlVariation = {
      kind: 'any_operation',
      principal: 'same',
      body: 'same_method',
    }
    assert.equal(
      sameTargetExceptValue(probe, planes('DELETE', '/api/items/7', {}, ''), control),
      false,
    )
    assert.equal(sameTargetExceptValue(probe, planes('GET', '/api/items/7', {}, ''), control), true)
  })

  it('QA P2: OPTIONS / TRACE / QUERY never count as the safe read that may drop initiator context', () => {
    const probe = planes('POST', '/api/items/7', { origin: 'https://evil.test' }, '')
    const control: ControlVariation = {
      kind: 'any_operation',
      principal: 'same',
      body: 'same_method',
    }
    for (const m of ['OPTIONS', 'TRACE', 'QUERY'])
      assert.equal(
        sameTargetExceptValue(probe, planes(m, '/api/items/7', {}, ''), control),
        false,
        m,
      )
    assert.equal(
      sameTargetExceptValue(probe, planes('HEAD', '/api/items/7', {}, ''), control),
      true,
    )
  })
})

describe('readbackPlanesBind: a same-principal readback binds only the target identity or a credential-free one', () => {
  const ownerA = persona('owner_a', 'org-a', OWNER_A_TOKEN, [jarCookie(ORG_A_COOKIE)])
  const entry = (
    armIdentity: ReturnType<typeof freezeHostArmIdentity> | undefined,
    method = 'GET',
  ) => ({
    origin: ORIGIN,
    ...(armIdentity ? { armIdentity } : {}),
    step: { method, pathAndQuery: '/api/notes/7', requestHeaders: {}, requestBody: '' },
  })

  it('a cookie-free Bearer reader of another org never binds; the same wire and a credential-free reader do', () => {
    const target = entry(ownerA, 'PATCH')
    assert.equal(readbackPlanesBind(entry(callerBearer(ORG_B_BEARER)), target, 'same'), false)
    assert.equal(readbackPlanesBind(entry(ownerA), target, 'same'), true)
    assert.equal(readbackPlanesBind(entry(credentialFree()), target, 'same'), true)
    assert.equal(readbackPlanesBind(entry(undefined), target, 'same'), false)
    assert.equal(readbackPlanesBind(entry(undefined), entry(undefined, 'PATCH'), 'same'), true)
  })
})
