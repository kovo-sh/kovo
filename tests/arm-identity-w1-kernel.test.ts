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
import { readFileSync } from 'node:fs'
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

/** The kernel's retired legacy marker (read by the unchanged kernel; arm-identity W1 R3 Part B retires it). */
const KERNEL_LEGACY_MARKER = Object.freeze({
  kind: 'unattested',
  reason: 'legacy_snapshot',
} as const)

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
    // The kernel's own (retired) legacy marker: the port codec never decodes a recorded one (systemic-7f3a7c1298).
    const legacy = KERNEL_LEGACY_MARKER
    assert.deepEqual(freezeHostArmIdentity(legacy), {
      kind: 'unattested',
      reason: 'malformed_record',
    })
    assert.equal(armIdentitiesAdmit(undefined, undefined, 'same_principal'), true)
    assert.equal(armIdentitiesAdmit(legacy, undefined, 'same_principal'), true)
    // systemic-727fe0d472: `null` is never a legacy record, and a stripped post-W1 fact (`fact_log_unbound`) never binds.
    assert.equal(armIdentitiesAdmit(undefined, null, 'same_principal'), false)
    assert.equal(armIdentitiesAdmit(null, null, 'same_principal'), false)
    const unbound = freezeHostArmIdentity({ kind: 'unattested', reason: 'fact_log_unbound' })
    assert.equal(armIdentitiesAdmit(unbound, unbound, 'same_or_credential_free'), false)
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

describe('systemic-727fe0d472 / 26480daf7e: empty vaults and the any_principal pairing', () => {
  const ownerA = persona('owner_a', 'org-a', OWNER_A_TOKEN, [jarCookie(ORG_A_COOKIE)])
  /** A persona record the codec never mints (empty vault set): the kernel never relies on the codec for it. */
  const emptyVault = (handle: string) =>
    ({
      kind: 'attested',
      domain: DOMAIN,
      principal: { kind: 'persona', handle, tenant: 'org-a', vaultAtomHmacs: [] },
      atoms: [jarCookie(ORG_A_COOKIE)],
      negotiation: [],
    }) as unknown as ReturnType<typeof freezeHostArmIdentity>

  it('relatePersonas: an empty vault set is never vacuously disjoint (never other_persona_same_scope)', () => {
    const unattested = { kind: 'scope_unproven', why: 'unattested' }
    assert.deepEqual(relateArms(ownerA, emptyVault('member_a')), unattested)
    assert.deepEqual(relateArms(emptyVault('member_a'), ownerA), unattested)
    assert.deepEqual(relateArms(emptyVault('member_a'), emptyVault('member_b')), unattested)
    assert.equal(armIdentitiesAdmit(ownerA, emptyVault('member_a'), 'any_principal'), false)
    // Clean twin: a non-empty disjoint vault of the same tenant and context.
    const memberA = persona('member_a', 'org-a', MEMBER_A_TOKEN, [jarCookie(ORG_A_COOKIE)])
    assert.deepEqual(relateArms(ownerA, memberA), { kind: 'other_persona_same_scope' })
  })

  it('any_principal binds exactly related attested principals, never a swapped selector or an unattested reader', () => {
    const admit = (arm: unknown) =>
      armIdentitiesAdmit(ownerA, arm as ReturnType<typeof freezeHostArmIdentity>, 'any_principal')
    assert.equal(admit(ownerA), true)
    assert.equal(admit(credentialFree()), true)
    assert.equal(
      admit(persona('member_a', 'org-a', MEMBER_A_TOKEN, [jarCookie(ORG_A_COOKIE)])),
      true,
    )
    assert.equal(
      admit(persona('member_b', 'org-b', MEMBER_A_TOKEN, [jarCookie(ORG_B_COOKIE)])),
      true,
    )
    assert.equal(
      admit(persona('owner_a', 'org-a', OWNER_A_TOKEN, [jarCookie(ORG_B_COOKIE)])),
      false,
    )
    assert.equal(
      admit(persona('member_x', 'org-b', OWNER_A_TOKEN)),
      false,
      'a shared vault credential',
    )
    assert.equal(admit(callerBearer(ORG_B_BEARER)), false)
    assert.equal(
      admit(credentialFree([jarCookie(ORG_B_COOKIE)])),
      false,
      'jar cookies beside no principal',
    )
    assert.equal(
      admit(freezeHostArmIdentity({ kind: 'unattested', reason: 'duplicate_carrier' })),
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
  armIdentity: SealedRequestPlanes['armIdentity'] = undefined,
): SealedRequestPlanes => ({
  origin: ORIGIN,
  method,
  pathAndQuery,
  headers: { requestHeaders, attestedAuthHeaders: [] },
  body,
  armIdentity,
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

describe('systemic-26480daf7e: ONE required arm-relation check on every sameTargetExceptValue pairing', () => {
  const ownerA = persona('owner_a', 'org-a', OWNER_A_TOKEN, [jarCookie(ORG_A_COOKIE)])
  const memberA = persona('member_a', 'org-a', MEMBER_A_TOKEN, [jarCookie(ORG_A_COOKIE)])
  const switched = persona('owner_a', 'org-a', OWNER_A_TOKEN, [jarCookie(ORG_B_COOKIE)])
  const at = (id: SealedRequestPlanes['armIdentity'], body = '{"org":"org-a"}') =>
    planes('PATCH', '/api/items/7', { 'x-org-id': 'org-a' }, body, id)
  const variations: readonly ControlVariation[] = [
    { kind: 'none' },
    { kind: 'one_value' },
    { kind: 'other_body' },
    { kind: 'denied_control', principal: 'same' },
    { kind: 'csrf_valid_control' },
    { kind: 'any_operation', principal: 'same', body: 'same_method' },
  ]

  it('an unrelated or degraded control arm never binds; the same wire (or two legacy records) does', () => {
    for (const v of variations) {
      const tag = JSON.stringify(v)
      assert.equal(sameTargetExceptValue(at(ownerA), at(ownerA), v), true, `${tag} same wire`)
      assert.equal(sameTargetExceptValue(at(undefined), at(undefined), v), true, `${tag} legacy`)
      for (const arm of [callerBearer(ORG_B_BEARER), switched, null, undefined])
        assert.equal(
          sameTargetExceptValue(at(ownerA), at(arm), v),
          false,
          `${tag} ${JSON.stringify(arm)}`,
        )
    }
  })

  it('a cross-principal denied control binds another attested persona, never a swapped selector beside one session', () => {
    const other: ControlVariation = { kind: 'denied_control', principal: 'other' }
    assert.equal(sameTargetExceptValue(at(ownerA), at(memberA), other), true)
    assert.equal(sameTargetExceptValue(at(ownerA), at(switched), other), false)
    assert.equal(sameTargetExceptValue(at(ownerA), at(callerBearer(ORG_B_BEARER)), other), false)
    // The header plane binds too: a swapped `current_org` cookie beside the probe's session never binds.
    const cookie = (c: string) => planes('PATCH', '/api/items/7', { cookie: c }, '{"org":"org-a"}')
    assert.equal(
      sameTargetExceptValue(
        cookie('sid=s1; current_org=org-a'),
        cookie('sid=s1; current_org=org-b'),
        other,
      ),
      false,
    )
    assert.equal(
      sameTargetExceptValue(
        cookie('sid=s1; current_org=org-a'),
        cookie('sid=s1; current_org=org-a'),
        other,
      ),
      true,
    )
  })

  it('REST denied control: a credentialed control carries every probe body field; an unauth one is free', () => {
    const denied: ControlVariation = { kind: 'denied_control', principal: 'same' }
    const auth = { authorization: 'Bearer owner-a' }
    const req = (
      h: Record<string, string>,
      body: string,
      id: SealedRequestPlanes['armIdentity'] = undefined,
    ) => planes('PATCH', '/api/items/7', h, body, id)
    const probe = req(auth, '{"org":"org-b","title":"x"}')
    // (A repeated-key body never decodes one REST operation: the caller's `armOperation` binding rejects it.)
    for (const body of [
      '',
      '{}',
      '{"title":"x"}',
      '{"org":"org-b"}',
      '{"org":{"id":"org-b"},"title":"x"}',
    ])
      assert.equal(sameTargetExceptValue(probe, req(auth, body), denied), false, body)
    // A control whose sealed identity attests the probe's credential binds every probe value too.
    const attested = req(auth, '{"org":"org-b","title":"x"}', ownerA)
    assert.equal(
      sameTargetExceptValue(attested, req(auth, '{"org":"org-a","title":"x"}', ownerA), denied),
      false,
    )
    assert.equal(
      sameTargetExceptValue(attested, req(auth, '{"title":"x","org":"org-b"}', ownerA), denied),
      true,
    )
    // Clean twins: the probe's own fields (plus a wrong factor it adds), and a credential-free control sending none.
    assert.equal(
      sameTargetExceptValue(probe, req(auth, '{"title":"x","org":"org-b"}'), denied),
      true,
    )
    assert.equal(
      sameTargetExceptValue(probe, req(auth, '{"org":"org-b","title":"x","otp":"000000"}'), denied),
      true,
    )
    assert.equal(sameTargetExceptValue(probe, req({}, ''), denied), true)
    assert.equal(sameTargetExceptValue(probe, req({}, '{}'), denied), true)
    assert.equal(sameTargetExceptValue(attested, req({}, '', credentialFree()), denied), true)
    // The accepted same-origin CSRF control writes its own value under the probe's keys (values free, keys bound).
    const csrf: ControlVariation = { kind: 'csrf_valid_control' }
    assert.equal(
      sameTargetExceptValue(attested, req(auth, '{"org":"org-b","title":"ctrl"}', ownerA), csrf),
      true,
    )
    assert.equal(
      sameTargetExceptValue(attested, req(auth, '{"title":"ctrl"}', ownerA), csrf),
      false,
    )
  })

  it('systemic-26b15aeae5: two unrecorded request header planes never bind as observed empty ones', () => {
    const unrecorded = { ...planes('GET', '/api/items/7', {}, ''), headers: null }
    assert.equal(sameTargetExceptValue(unrecorded, unrecorded, { kind: 'none' }), false)
    const observed = planes('GET', '/api/items/7', {}, '')
    assert.equal(sameTargetExceptValue(observed, observed, { kind: 'none' }), true)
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

  it('systemic-727fe0d472 / 26b15aeae5: null identities or unrecorded header planes on both arms never bind', () => {
    const nulled = (method = 'GET') => ({ ...entry(undefined, method), armIdentity: null })
    assert.equal(readbackPlanesBind(nulled(), nulled('PATCH'), 'same'), false)
    assert.equal(readbackPlanesBind(nulled(), nulled('PATCH'), 'other'), false)
    const unrecorded = (method = 'GET') => ({
      origin: ORIGIN,
      step: { method, pathAndQuery: '/api/notes/7', requestBody: '' },
    })
    assert.equal(readbackPlanesBind(unrecorded(), unrecorded('PATCH'), 'same'), false)
    // A cross-principal reader riding the target's own persona with a swapped selector atom never binds either.
    const ownerB = persona('owner_a', 'org-a', OWNER_A_TOKEN, [jarCookie(ORG_B_COOKIE)])
    assert.equal(readbackPlanesBind(entry(ownerB), entry(ownerA, 'PATCH'), 'other'), false)
    assert.equal(readbackPlanesBind(entry(ownerA), entry(ownerA, 'PATCH'), 'other'), true)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// R3-05 W1 R2 Step 2 rejecting FP corpus pins (tests/parity/corpus/r305-arm-id-w1-r2-*-fp.json `armRelationPins`):
// every recorded pairing-primitive case replays verbatim; each file pins >= 1 rejecting case beside >= 1 clean twin.
// ---------------------------------------------------------------------------------------------------------------
type RecordedIdentity = Parameters<typeof freezeHostArmIdentity>[0] | null
type PinPlanes = Omit<SealedRequestPlanes, 'armIdentity'> & {
  readonly armIdentity?: RecordedIdentity
}
type PinEntry = Parameters<typeof readbackPlanesBind>[0] & {
  readonly armIdentity?: RecordedIdentity
}
type ArmRelationPin = { readonly id: string; readonly side: 'fp' | 'tp' } & (
  | {
      readonly primitive: 'armIdentitiesAdmit'
      readonly probe?: RecordedIdentity
      readonly arm?: RecordedIdentity
      readonly pairing: Parameters<typeof armIdentitiesAdmit>[2]
      readonly expected: boolean
    }
  | {
      readonly primitive: 'sameTargetExceptValue'
      readonly probe: PinPlanes
      readonly control: PinPlanes
      readonly variation: ControlVariation
      readonly expected: boolean
    }
  | {
      readonly primitive: 'readbackPlanesBind'
      readonly rb: PinEntry
      readonly target: PinEntry
      readonly principal: 'same' | 'other'
      readonly expected: boolean
    }
  | {
      readonly primitive: 'negotiationPlanesBind'
      readonly a: readonly (readonly [string, string])[] | null
      readonly b: readonly (readonly [string, string])[] | null
      readonly expected: ReturnType<typeof negotiationPlanesBind>
    }
)

/**
 * A recorded identity re-sealed by the port codec; an omitted key stays a pre-W1 record and `null` stays `null`. The
 * kernel's retired legacy marker (`unattested` / `legacy_snapshot`) is the kernel's own reading, not a codec-decodable
 * record (systemic-7f3a7c1298: the codec reads a recorded one `malformed_record`), so it reaches the kernel verbatim.
 */
const sealId = (raw: RecordedIdentity | undefined) =>
  raw === undefined || raw === null
    ? raw
    : JSON.stringify(raw) === JSON.stringify(KERNEL_LEGACY_MARKER)
      ? KERNEL_LEGACY_MARKER
      : freezeHostArmIdentity(raw)
const sealPlanes = (p: PinPlanes): SealedRequestPlanes => ({
  ...p,
  armIdentity: sealId(p.armIdentity),
})
const sealEntry = (e: PinEntry): PinEntry =>
  'armIdentity' in e ? { ...e, armIdentity: sealId(e.armIdentity) } : e

function replayPin(p: ArmRelationPin): unknown {
  switch (p.primitive) {
    case 'armIdentitiesAdmit':
      return armIdentitiesAdmit(sealId(p.probe), sealId(p.arm), p.pairing)
    case 'sameTargetExceptValue':
      return sameTargetExceptValue(sealPlanes(p.probe), sealPlanes(p.control), p.variation)
    case 'readbackPlanesBind':
      return readbackPlanesBind(sealEntry(p.rb), sealEntry(p.target), p.principal)
    case 'negotiationPlanesBind':
      return negotiationPlanesBind(p.a, p.b)
    default:
      throw new TypeError(`unknown pin primitive ${JSON.stringify(p)}`)
  }
}

describe('R3-05 W1 R2 Step 2 corpus pins: one arm-relation + negotiation check on every pairing', () => {
  for (const id of [
    'r305-arm-id-w1-r2-missing-identity-both-arms-fp',
    'r305-arm-id-w1-r2-unrecorded-headers-both-arms-fp',
    'r305-arm-id-w1-r2-same-read-repeat-accept-fp',
    'r305-arm-id-w1-r2-denied-control-arm-mismatch-fp',
    'r305-arm-id-w1-r2-rest-denied-body-selector-fp',
  ]) {
    it(`${id}: every rejecting case rejects and every clean twin binds`, () => {
      const pin = JSON.parse(
        readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
      ) as {
        readonly id: string
        readonly side: string
        readonly expected: { readonly confirmed: boolean }
        readonly armRelationPins: readonly ArmRelationPin[]
      }
      assert.equal(pin.id, id)
      assert.equal(pin.side, 'fp')
      assert.equal(pin.expected.confirmed, false)
      const sides = new Set(pin.armRelationPins.map(p => p.side))
      assert.ok(sides.has('fp') && sides.has('tp'), `${id}: needs both fp and tp cases`)
      for (const p of pin.armRelationPins) {
        assert.deepEqual(replayPin(p), p.expected, `${id}/${p.id}`)
        if (p.side === 'fp')
          assert.notDeepEqual(p.expected, true, `${id}/${p.id}: an fp case rejects`)
      }
    })
  }
})
