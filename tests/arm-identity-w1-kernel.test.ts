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

import {
  absentArmIdentityOf,
  freezeHostArmIdentity,
  isMintedPreW1ArmIdentity,
} from '../src/server/core/ports/arm-identity-port.ts'
import { createKernel } from '../src/server/kernel/index.ts'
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
import { toOracleExchange } from '../src/server/verify/replay/kernel-input-snapshot-hydrator.ts'
import {
  captureCausalProofSnapshot,
  inlineKernelInputSnapshot,
  KIS_SCHEMA_VERSION,
  readKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  kisCapturedArmIdentityOf,
  kisHydratedArmIdentityOf,
} from '../src/server/verify/replay/kis-arm-identity.ts'
import type { KisCausalProofInput } from '../src/server/verify/replay/kis-causal-capsule.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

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

/**
 * The one explicit pre-W1 record (arm-identity W1 R3 Part B, c60-cd586bcd7f): only `{kind:'legacy_pre_w1'}` reads
 * legacy; a missing / `undefined` / `null` / malformed identity fails closed.
 */
const KERNEL_LEGACY_MARKER = PRE_W1_ARM_IDENTITY
/** A missing identity smuggled past the required field (an unstamped JSON arm): never a legacy record. */
const MISSING = undefined as unknown as SealedRequestPlanes['armIdentity']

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

  it('armIdentitiesAdmit: two explicit pre-W1 records defer to the wire planes; a missing, mixed or degraded pair never binds', () => {
    // The explicit pre-W1 record: the port codec never decodes a recorded one (systemic-7f3a7c1298).
    const legacy = KERNEL_LEGACY_MARKER
    assert.deepEqual(freezeHostArmIdentity(legacy), {
      kind: 'unattested',
      reason: 'malformed_record',
    })
    assert.equal(armIdentitiesAdmit(legacy, legacy, 'same_principal'), true)
    // c60-cd586bcd7f: a missing identity is never a legacy record, alone or beside one.
    assert.equal(armIdentitiesAdmit(MISSING, MISSING, 'same_principal'), false)
    assert.equal(armIdentitiesAdmit(legacy, MISSING, 'same_principal'), false)
    assert.equal(armIdentitiesAdmit(legacy, null, 'same_principal'), false)
    assert.equal(armIdentitiesAdmit(legacy, ownerA, 'same_principal'), false)
    const retired = { kind: 'unattested', reason: 'legacy_snapshot' } as unknown as typeof legacy
    assert.equal(armIdentitiesAdmit(retired, retired, 'same_principal'), false)
    const malformed = { kind: 'legacy' } as unknown as typeof legacy
    assert.equal(armIdentitiesAdmit(malformed, malformed, 'any_principal'), false)
    // systemic-727fe0d472: `null` is never a legacy record, and a stripped post-W1 fact (`fact_log_unbound`) never binds.
    assert.equal(armIdentitiesAdmit(MISSING, null, 'same_principal'), false)
    assert.equal(armIdentitiesAdmit(null, null, 'same_principal'), false)
    const unbound = freezeHostArmIdentity({ kind: 'unattested', reason: 'fact_log_unbound' })
    assert.equal(armIdentitiesAdmit(unbound, unbound, 'same_or_credential_free'), false)
    assert.equal(armIdentitiesAdmit(ownerA, MISSING, 'same_principal'), false)
    // Two unattested arms never admit, under any pairing.
    const unattested = freezeHostArmIdentity({
      kind: 'unattested',
      reason: 'unclassified_credential',
    })
    for (const pairing of [
      'same_principal',
      'same_or_credential_free',
      'any_principal',
      'credential_free',
    ] as const)
      assert.equal(armIdentitiesAdmit(unattested, unattested, pairing), false, pairing)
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
  // A rest slot, not a default: an explicit `MISSING` (`undefined`) identity must reach the kernel as one.
  ...id: [SealedRequestPlanes['armIdentity']?]
): SealedRequestPlanes => ({
  origin: ORIGIN,
  method,
  pathAndQuery,
  headers: { requestHeaders, attestedAuthHeaders: [] },
  body,
  armIdentity: id.length === 0 ? KERNEL_LEGACY_MARKER : id[0]!,
})
const READBACK: ControlVariation = { kind: 'any_operation', principal: 'other', body: 'free' }
const EQUAL = { kind: 'equal' } as const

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
    const denied: ControlVariation = { kind: 'denied_control', principal: 'same', body: EQUAL }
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
    { kind: 'denied_control', principal: 'same', body: EQUAL },
    { kind: 'csrf_valid_control' },
    { kind: 'any_operation', principal: 'same', body: 'same_method' },
  ]

  it('an unrelated or degraded control arm never binds; the same wire (or two explicit pre-W1 records) does', () => {
    for (const v of variations) {
      const tag = JSON.stringify(v)
      assert.equal(sameTargetExceptValue(at(ownerA), at(ownerA), v), true, `${tag} same wire`)
      const legacy = KERNEL_LEGACY_MARKER
      assert.equal(sameTargetExceptValue(at(legacy), at(legacy), v), true, `${tag} legacy`)
      // c60-cd586bcd7f: both arms missing an identity never bind (never a pre-W1 record).
      assert.equal(sameTargetExceptValue(at(MISSING), at(MISSING), v), false, `${tag} missing`)
      assert.equal(sameTargetExceptValue(at(legacy), at(MISSING), v), false, `${tag} mixed`)
      for (const arm of [callerBearer(ORG_B_BEARER), switched, null, MISSING, legacy])
        assert.equal(
          sameTargetExceptValue(at(ownerA), at(arm), v),
          false,
          `${tag} ${JSON.stringify(arm)}`,
        )
    }
  })

  it('a cross-principal denied control binds another attested persona, never a swapped selector beside one session', () => {
    const other: ControlVariation = { kind: 'denied_control', principal: 'other', body: EQUAL }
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

  it('c60-8c7ee98750: a REST denied control re-sends every probe body key, value and element under any custody', () => {
    const denied: ControlVariation = { kind: 'denied_control', principal: 'same', body: EQUAL }
    const auth = { authorization: 'Bearer owner-a' }
    const req = (
      h: Record<string, string>,
      body: string,
      ...id: [SealedRequestPlanes['armIdentity']?]
    ) => planes('PATCH', '/api/items/7', h, body, ...id)
    const probe = req(auth, '{"org":"org-b","title":"x"}')
    // (A repeated-key body never decodes one REST operation: the caller's `armOperation` binding rejects it.)
    for (const body of [
      '',
      '{}',
      '{"title":"x"}',
      '{"org":"org-b"}',
      '{"org":{"id":"org-b"},"title":"x"}',
      // A swapped body selector under legacy custody: refused for another object, not for the probe's.
      '{"org":"org-a","title":"x"}',
      // An added key the probe never sent (no attested factor).
      '{"org":"org-b","title":"x","otp":"000000"}',
    ])
      assert.equal(sameTargetExceptValue(probe, req(auth, body), denied), false, body)
    // Credential-free custody never relaxes the body: a swapped selector, an empty or `{}` body never binds.
    const attested = req(auth, '{"org":"org-b","title":"x"}', ownerA)
    for (const body of ['', '{}', '{"org":"org-a","title":"x"}'])
      assert.equal(
        sameTargetExceptValue(attested, req({}, body, credentialFree()), denied),
        false,
        body,
      )
    assert.equal(
      sameTargetExceptValue(attested, req(auth, '{"org":"org-a","title":"x"}', ownerA), denied),
      false,
    )
    // An added array element never binds; the probe's own elements do.
    const list = req(auth, '{"ids":[1]}')
    assert.equal(sameTargetExceptValue(list, req(auth, '{"ids":[1,2]}'), denied), false)
    assert.equal(sameTargetExceptValue(list, req(auth, '{"ids":[1]}'), denied), true)
    // Mixed JSON / urlencoded encodings never bind; two declared form bodies relate pair by pair.
    const form = { ...auth, 'content-type': 'application/x-www-form-urlencoded' }
    assert.equal(sameTargetExceptValue(probe, req(form, 'org=org-b&title=x'), denied), false)
    const formProbe = req(form, 'org=org-b&title=x')
    assert.equal(sameTargetExceptValue(formProbe, req(form, 'title=x&org=org-b'), denied), true)
    assert.equal(sameTargetExceptValue(formProbe, req(form, 'org=org-a&title=x'), denied), false)
    assert.equal(sameTargetExceptValue(formProbe, req(auth, 'title=x&org=org-b'), denied), false)
    // Clean twins: the probe's own fields under any custody, reordered.
    assert.equal(
      sameTargetExceptValue(probe, req(auth, '{"title":"x","org":"org-b"}'), denied),
      true,
    )
    assert.equal(
      sameTargetExceptValue(attested, req(auth, '{"title":"x","org":"org-b"}', ownerA), denied),
      true,
    )
    assert.equal(
      sameTargetExceptValue(
        attested,
        req({}, '{"title":"x","org":"org-b"}', credentialFree()),
        denied,
      ),
      true,
    )
    // A step-up wrong-factor control adds exactly the host-attested factor field, never another value.
    const factor: ControlVariation = {
      kind: 'denied_control',
      principal: 'same',
      body: { kind: 'factor_added', fields: ['/otp'] },
    }
    assert.equal(
      sameTargetExceptValue(probe, req(auth, '{"org":"org-b","title":"x","otp":"000000"}'), factor),
      true,
    )
    for (const body of [
      '{"org":"org-a","title":"x","otp":"000000"}',
      '{"org":"org-b","title":"x","otp":"000000","role":"admin"}',
      '{"org":"org-b","title":"x","otp":{"code":"000000"}}',
    ])
      assert.equal(sameTargetExceptValue(probe, req(auth, body), factor), false, body)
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
    assert.equal(
      sameTargetExceptValue(list, req(auth, '{"ids":[1,2]}', KERNEL_LEGACY_MARKER), csrf),
      false,
    )
  })

  it('c60-8c7ee98750: a GraphQL or JSON-RPC denied control re-sends every probe argument by value', () => {
    const denied: ControlVariation = { kind: 'denied_control', principal: 'same', body: EQUAL }
    const json = { 'content-type': 'application/json', authorization: 'Bearer owner-a' }
    const post = (path: string, body: unknown) => planes('POST', path, json, JSON.stringify(body))
    const gql = (id: string) =>
      post('/graphql', {
        query: 'mutation Del($id: ID!) { deleteItem(id: $id) { id } }',
        variables: { id },
      })
    assert.equal(sameTargetExceptValue(gql('7'), gql('8'), denied), false)
    assert.equal(sameTargetExceptValue(gql('7'), gql('7'), denied), true)
    const rpc = (params: unknown) =>
      post('/rpc', { jsonrpc: '2.0', method: 'items.delete', params, id: 1 })
    assert.equal(sameTargetExceptValue(rpc({ id: 7 }), rpc({ id: 8 }), denied), false)
    assert.equal(sameTargetExceptValue(rpc({ id: 7 }), rpc({ id: 7, org: 'org-b' }), denied), false)
    assert.equal(sameTargetExceptValue(rpc({ id: 7 }), rpc({ id: 7 }), denied), true)
  })

  it('c60-1aea7042f6: a GraphQL denied control re-sends the raw wire body, never only its decoded variables', () => {
    const anon: ControlVariation = {
      kind: 'denied_control',
      principal: 'credential_free',
      body: EQUAL,
    }
    const victim = persona('victim', 'org-a', OWNER_A_TOKEN)
    const json = { 'content-type': 'application/json' }
    const probeOf = (body: string) =>
      planes('POST', '/graphql', { ...json, authorization: 'Bearer owner-a' }, body, victim)
    const anonOf = (body: string) => planes('POST', '/graphql', json, body, credentialFree())
    const del = (id: string) => JSON.stringify({ query: `mutation{deleteProject(id:"${id}"){id}}` })
    // 1. An inline literal swap: one opId, `args {}` on both sides, another object on the wire.
    assert.equal(sameTargetExceptValue(probeOf(del('p-A')), anonOf(del('p-B')), anon), false)
    assert.equal(sameTargetExceptValue(probeOf(del('p-A')), anonOf(del('p-A')), anon), true)
    // 2. Another operationName or selection set over one root field.
    const named = (name: string, selection: string) =>
      JSON.stringify({
        operationName: name,
        query: `query ${name}($id: ID!) { project(id: $id) { ${selection} } }`,
        variables: { id: 'p-A' },
      })
    assert.equal(
      sameTargetExceptValue(probeOf(named('OpA', 'id')), anonOf(named('OpB', 'id')), anon),
      false,
    )
    assert.equal(
      sameTargetExceptValue(probeOf(named('OpA', 'id')), anonOf(named('OpA', 'secret')), anon),
      false,
    )
    // 3. A variable past 2^53 compares by its exact wire numeral, never the double both round to.
    const big = (n: string) =>
      `{"query":"mutation Del($id: Int!) { deleteProject(id: $id) { id } }","variables":{"id":${n}}}`
    assert.equal(
      sameTargetExceptValue(
        probeOf(big('1790000000000000001')),
        anonOf(big('1790000000000000003')),
        anon,
      ),
      false,
    )
    // 4. Clean twin: the probe's own query and variables, JSON key order and whitespace free.
    const query = 'mutation Del($id: ID!) { deleteProject(id: $id) { id } }'
    assert.equal(
      sameTargetExceptValue(
        probeOf(JSON.stringify({ query, variables: { id: 'p-A' } })),
        anonOf(`{ "variables": { "id": "p-A" }, "query": ${JSON.stringify(query)} }`),
        anon,
      ),
      true,
    )
    assert.equal(
      sameTargetExceptValue(
        probeOf(big('1790000000000000001')),
        anonOf(big('1790000000000000001')),
        anon,
      ),
      true,
    )
  })

  it('c60-1aea7042f6: a freed or caller-bound GraphQL leaf is a decoded argument, never the query or operationName', () => {
    const json = { 'content-type': 'application/json' }
    const req = (body: unknown) => planes('POST', '/graphql', json, JSON.stringify(body))
    const query = 'mutation Pw($pw: String!) { changePassword(password: $pw) { ok } }'
    const rotated: ControlVariation = {
      kind: 'denied_control',
      principal: 'same',
      body: { kind: 'one_leaf_caller_bound' },
    }
    const probe = req({ query, variables: { pw: 'old' } })
    assert.equal(
      sameTargetExceptValue(probe, req({ query, variables: { pw: 'new' } }), rotated),
      true,
    )
    for (const body of [
      // The query leaf never spends the one-leaf budget (same `args`, another inline literal).
      { query: query.replace('{ ok }', '{ ok token }'), variables: { pw: 'old' } },
      { query, operationName: 'Pw', variables: { pw: 'old' } },
      // A JSON-text `variables` packing the rotated leaf is no argument reading.
      { query, variables: JSON.stringify({ pw: 'new' }) },
    ])
      assert.equal(sameTargetExceptValue(probe, req(body), rotated), false, JSON.stringify(body))
    const csrf: ControlVariation = { kind: 'csrf_valid_control' }
    const bio = (q: string, v: string) => req({ query: q, variables: { bio: v } })
    const write = 'mutation Bio($bio: String!) { setBio(bio: $bio) { id } }'
    assert.equal(sameTargetExceptValue(bio(write, 'x'), bio(write, 'ctrl'), csrf), true)
    assert.equal(
      sameTargetExceptValue(
        bio(write, 'x'),
        bio(write.replace('{ id }', '{ id role }'), 'ctrl'),
        csrf,
      ),
      false,
    )
  })

  it('c60-8c7ee98750: a CSRF unauth control differs from the probe only in its canary slots', () => {
    const canary = 'kovo-canary-1'
    const slots: ControlVariation = {
      kind: 'denied_control',
      principal: 'same',
      body: { kind: 'canary_leaves', canary, replayOf: null },
    }
    const req = (body: string) => planes('POST', '/api/profile', {}, body)
    const probe = req(JSON.stringify({ bio: canary, org: 'org-b' }))
    assert.equal(sameTargetExceptValue(probe, req('{"bio":"anon","org":"org-b"}'), slots), true)
    assert.equal(sameTargetExceptValue(probe, req('{"bio":"anon","org":"org-a"}'), slots), false)
    assert.equal(sameTargetExceptValue(probe, req('{"bio":"anon"}'), slots), false)
    assert.equal(
      sameTargetExceptValue(probe, req('{"bio":"anon","org":"org-b","role":"admin"}'), slots),
      false,
    )
    // The host's anonymous replay of the accepted control keeps its body-carried anti-forgery field verbatim; any
    // other addition, or that field with another value, never binds.
    const valid = '{"bio":"ctrl","org":"org-b","_csrf":"tok-1"}'
    const replay: ControlVariation = {
      kind: 'denied_control',
      principal: 'same',
      body: { kind: 'canary_leaves', canary, replayOf: valid },
    }
    assert.equal(sameTargetExceptValue(probe, req(valid), replay), true)
    assert.equal(sameTargetExceptValue(probe, req(valid), slots), false)
    for (const body of [
      '{"bio":"ctrl","org":"org-b","_csrf":"tok-2"}',
      '{"bio":"ctrl","org":"org-b","_csrf":"tok-1","role":"admin"}',
      '{"bio":"ctrl","org":"org-a","_csrf":"tok-1"}',
    ])
      assert.equal(sameTargetExceptValue(probe, req(body), replay), false, body)
    const form = { 'content-type': 'application/x-www-form-urlencoded' }
    const fprobe = planes('POST', '/api/profile', form, `bio=${canary}&org=org-b`)
    const freplay: ControlVariation = {
      kind: 'denied_control',
      principal: 'same',
      body: { kind: 'canary_leaves', canary, replayOf: 'bio=ctrl&org=org-b&_csrf=tok-1' },
    }
    const fctl = (b: string) => planes('POST', '/api/profile', form, b)
    assert.equal(
      sameTargetExceptValue(fprobe, fctl('bio=ctrl&org=org-b&_csrf=tok-1'), freplay),
      true,
    )
    assert.equal(
      sameTargetExceptValue(fprobe, fctl('bio=ctrl&org=org-b&_csrf=tok-2'), freplay),
      false,
    )
    assert.equal(
      sameTargetExceptValue(fprobe, fctl('bio=ctrl&org=org-a&_csrf=tok-1'), freplay),
      false,
    )
    // A cross-site form probe beside the app's JSON write and its anonymous JSON replay: one flat field reading each.
    const jsonReplay: ControlVariation = {
      kind: 'denied_control',
      principal: 'same',
      body: { kind: 'canary_leaves', canary, replayOf: '{"bio":"ctrl","org":"org-b"}' },
    }
    const jctl = (b: string) => planes('POST', '/api/profile', {}, b)
    assert.equal(
      sameTargetExceptValue(fprobe, jctl('{"bio":"ctrl","org":"org-b"}'), jsonReplay),
      true,
    )
    for (const body of [
      '{"bio":"ctrl","org":"org-a"}',
      '{"bio":"ctrl"}',
      '{"bio":"ctrl","org":"org-b","role":"admin"}',
      '{"bio":"ctrl","org":{"id":"org-b"}}',
      '{"bio":"ctrl","org":7}',
    ])
      assert.equal(sameTargetExceptValue(fprobe, jctl(body), jsonReplay), false, body)
    // Strict relations never read across encodings.
    const equal: ControlVariation = { kind: 'denied_control', principal: 'same', body: EQUAL }
    assert.equal(
      sameTargetExceptValue(fprobe, jctl(`{"bio":"${canary}","org":"org-b"}`), equal),
      false,
    )
  })

  it('c60-cd586bcd7f: an anonymous control binds only a credential-free arm, never the probe session or a caller credential', () => {
    const victim = persona('victim', 'org-a', OWNER_A_TOKEN)
    const anon: ControlVariation = {
      kind: 'denied_control',
      principal: 'credential_free',
      body: EQUAL,
    }
    const req = (id: SealedRequestPlanes['armIdentity']) =>
      planes('POST', '/api/profile', {}, '{"bio":"x"}', id)
    assert.equal(sameTargetExceptValue(req(victim), req(credentialFree()), anon), true)
    // Two sessionless zero-atom arms read `same_wire`: still credential-free.
    assert.equal(sameTargetExceptValue(req(credentialFree()), req(credentialFree()), anon), true)
    for (const control of [
      persona('victim', 'org-a', OWNER_A_TOKEN),
      callerBearer(ORG_B_BEARER),
      MISSING,
      null,
      KERNEL_LEGACY_MARKER,
    ])
      assert.equal(sameTargetExceptValue(req(victim), req(control), anon), false)
    // Two explicit pre-W1 records still defer to the wire planes.
    assert.equal(
      sameTargetExceptValue(req(KERNEL_LEGACY_MARKER), req(KERNEL_LEGACY_MARKER), anon),
      true,
    )
  })

  it('c60-cd586bcd7f: caller_bound and transition_read admit any attested pair of one HMAC domain, never an unattested arm', () => {
    const caller = callerBearer(ORG_B_BEARER)
    const ownerA = persona('owner_a', 'org-a', OWNER_A_TOKEN)
    const req = (id: SealedRequestPlanes['armIdentity']) =>
      planes('POST', '/oauth/token', {}, '{"client":"c1","secret":"s1"}', id)
    const bound: ControlVariation = {
      kind: 'denied_control',
      principal: 'caller_bound',
      body: { kind: 'shape_caller_bound' },
    }
    const read = (id: SealedRequestPlanes['armIdentity']) => planes('GET', '/api/me', {}, '', id)
    const transition: ControlVariation = { kind: 'transition_read' }
    const otherDomain = persona('owner_a', 'org-a', OWNER_A_TOKEN, [], hex('e'))
    assert.equal(sameTargetExceptValue(req(caller), req(ownerA), bound), true)
    assert.equal(sameTargetExceptValue(read(credentialFree()), read(ownerA), transition), true)
    for (const control of [otherDomain, MISSING, null, KERNEL_LEGACY_MARKER]) {
      assert.equal(sameTargetExceptValue(req(caller), req(control), bound), false)
      assert.equal(sameTargetExceptValue(read(credentialFree()), read(control), transition), false)
    }
  })

  it('c60-8c7ee98750: shape_caller_bound frees leaf values only; not_credited skips the body, never the identity', () => {
    const shape: ControlVariation = {
      kind: 'denied_control',
      principal: 'same',
      body: { kind: 'shape_caller_bound' },
    }
    const req = (body: string, id?: SealedRequestPlanes['armIdentity']) =>
      id === undefined
        ? planes('POST', '/oauth/token', {}, body)
        : planes('POST', '/oauth/token', {}, body, id)
    const probe = req('{"client":"c1","secret":"s1"}')
    assert.equal(sameTargetExceptValue(probe, req('{"client":"c2","secret":"s2"}'), shape), true)
    assert.equal(sameTargetExceptValue(probe, req('{"client":"c2"}'), shape), false)
    assert.equal(
      sameTargetExceptValue(probe, req('{"client":"c2","secret":"s2","scope":"admin"}'), shape),
      false,
    )
    const loose: ControlVariation = {
      kind: 'denied_control',
      principal: 'credential_free',
      body: { kind: 'not_credited' },
    }
    const victim = persona('victim', 'org-a', OWNER_A_TOKEN)
    const login = req('{"account":"alice"}', victim)
    assert.equal(sameTargetExceptValue(login, req('{}', credentialFree()), loose), true)
    assert.equal(sameTargetExceptValue(login, req('{}', victim), loose), false)
    assert.equal(
      sameTargetExceptValue(
        login,
        { ...req('{}', credentialFree()), pathAndQuery: '/oauth/other' },
        loose,
      ),
      false,
    )
  })

  it('recall pin: a step-up wrong-factor control adds exactly the attested factor field to the probe body', () => {
    const wrong: ControlVariation = {
      kind: 'denied_control',
      principal: 'same',
      body: { kind: 'factor_added', fields: ['/code'] },
    }
    const req = (body: string) => planes('PATCH', '/api/account/email', {}, body)
    const probe = req('{"email":"new@app-a.test"}')
    assert.equal(
      sameTargetExceptValue(probe, req('{"email":"new@app-a.test","code":"000000"}'), wrong),
      true,
    )
    for (const body of [
      '{"email":"other@app-a.test","code":"000000"}',
      '{"code":"000000"}',
      '{"email":"new@app-a.test","code":"000000","role":"admin"}',
      '{"email":"new@app-a.test","otp":"000000"}',
    ])
      assert.equal(sameTargetExceptValue(probe, req(body), wrong), false, body)
    // A factorless probe sending its own empty factor varies only the attested factor slot; a control dropping it, a
    // container in the slot or any other drift never binds.
    const empty = req('{"email":"new@app-a.test","code":""}')
    assert.equal(
      sameTargetExceptValue(empty, req('{"email":"new@app-a.test","code":"000000"}'), wrong),
      true,
    )
    for (const body of [
      '{"email":"new@app-a.test"}',
      '{"email":"new@app-a.test","code":{"v":"000000"}}',
      '{"email":"other@app-a.test","code":"000000"}',
    ])
      assert.equal(sameTargetExceptValue(empty, req(body), wrong), false, body)
    const form = { 'content-type': 'application/x-www-form-urlencoded' }
    const fp = planes('PATCH', '/api/account/email', form, 'email=new&code=')
    const fc = (b: string) => planes('PATCH', '/api/account/email', form, b)
    assert.equal(sameTargetExceptValue(fp, fc('email=new&code=000000'), wrong), true)
    assert.equal(sameTargetExceptValue(fp, fc('email=other&code=000000'), wrong), false)
    assert.equal(sameTargetExceptValue(fp, fc('email=new'), wrong), false)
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
    // A receipt transcript entry's schema carries no identity: its record seam reads two omitted keys pre-W1.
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
 * A recorded identity re-sealed by the port codec; an omitted key stays `undefined` (never a pre-W1 record on a sealed
 * plane, c60-cd586bcd7f) and `null` stays `null`. The explicit pre-W1 record (`legacy_pre_w1`) is the kernel's own
 * reading, not a codec-decodable record (systemic-7f3a7c1298: the codec reads a recorded one `malformed_record`), so it
 * reaches the kernel verbatim.
 */
const sealId = (raw: RecordedIdentity | undefined): SealedRequestPlanes['armIdentity'] =>
  raw === undefined
    ? MISSING
    : raw === null
      ? null
      : JSON.stringify(raw) === JSON.stringify(KERNEL_LEGACY_MARKER)
        ? KERNEL_LEGACY_MARKER
        : freezeHostArmIdentity(raw)
const sealPlanes = (p: PinPlanes): SealedRequestPlanes => ({
  ...p,
  armIdentity: sealId(p.armIdentity),
})
/** A receipt transcript entry keeps an omitted key absent: its record seam (`armIdentityOfRecord`) owns that reading. */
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
    'r305-arm-id-w1-r4-gql-inline-denied-control-fp',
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

describe('W1 R3c: the minted pre-W1 marker survives KIS hydration; a recorded one never does', () => {
  const LEGACY = { kind: 'legacy_pre_w1' } as const
  const MALFORMED = { kind: 'unattested', reason: 'malformed_record' } as const
  const UNBOUND = { kind: 'unattested', reason: 'fact_log_unbound' } as const
  const fact = (exchangeId: string, extra: object = {}) => ({
    exchangeId,
    seq: 1,
    origin: 'http://app-a.test',
    method: 'GET',
    path: '/api/doc/1',
    status: 200,
    actorPersona: null,
    actorTenant: null,
    ...extra,
  })
  const tenancyCapsule = (facts: readonly object[], extra: object = {}) =>
    JSON.stringify({
      schemaVersion: KIS_SCHEMA_VERSION,
      oracle: 'tenancy_canary',
      opId: null,
      outcome: 'rejected',
      reasonCode: null,
      failedStage: null,
      facts,
      personas: [],
      claims: { probe: 'ex-1', anonControls: [], controls: [], transcript: null },
      canaries: [],
      policyPremise: null,
      verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'r' },
      ...extra,
    })
  /** The hydrated oracle exchange's arm identity (the kernel's sealed-plane field; not on the exchange type). */
  const armOf = (ex: object): unknown => ('armIdentity' in ex ? ex.armIdentity : undefined)
  const read = (json: string) => {
    const r = readKernelInputSnapshot(json, KIS_INLINE_ONLY)
    assert.ok(r.ok, JSON.stringify(r))
    return r.snapshot
  }

  it('an unstamped pre-W1 exchange fact reads legacy_pre_w1 through readKernelInputSnapshot and toOracleExchange', () => {
    const s = read(tenancyCapsule([fact('ex-1')]))
    assert.deepEqual(s.facts[0]?.armIdentity, LEGACY)
    assert.ok(isMintedPreW1ArmIdentity(s.facts[0]?.armIdentity))
    assert.deepEqual(armOf(toOracleExchange(s.facts[0]!)), LEGACY)
    // Clean twin: a stamped capsule's stripped identity stays unbound through the same hydration step.
    const stamped = read(tenancyCapsule([fact('ex-1')], { armIdentitySchemaVersion: 1 }))
    assert.deepEqual(armOf(toOracleExchange(stamped.facts[0]!)), UNBOUND)
  })

  it('a forged recorded {kind:legacy_pre_w1} in a capsule still decodes malformed_record, stamped or not', () => {
    for (const extra of [{}, { armIdentitySchemaVersion: 1 }]) {
      const s = read(
        tenancyCapsule([fact('ex-1', { armIdentity: { kind: 'legacy_pre_w1' } })], extra),
      )
      assert.deepEqual(s.facts[0]?.armIdentity, MALFORMED, JSON.stringify(extra))
      assert.equal(isMintedPreW1ArmIdentity(s.facts[0]?.armIdentity), false)
      assert.deepEqual(armOf(toOracleExchange(s.facts[0]!)), MALFORMED, JSON.stringify(extra))
    }
  })

  it('the derived causal fact view (capsuleFactViewOf) keeps the pre-W1 ledger reading, never malformed_record', () => {
    const pin = JSON.parse(
      readFileSync(new URL('./parity/corpus/r305-gap2a-h1-h2-fp.json', import.meta.url), 'utf8'),
    ) as { causalSealerPins: { id: string; request: KisCausalProofInput }[] }
    const tp = pin.causalSealerPins.find(p => p.id === 'gap2a-h1h2-control-first-session-plane-tp')!
    const captured = captureCausalProofSnapshot(
      tp.request,
      createKernel().evaluateCausalProof(tp.request),
    )
    const json = JSON.parse(JSON.stringify(inlineKernelInputSnapshot(captured))) as Record<
      string,
      any
    >
    for (const arm of json.causal.ledger as Record<string, unknown>[]) delete arm.armIdentity
    const stampedJson = JSON.stringify(json)
    delete json.armIdentitySchemaVersion
    const pre = read(JSON.stringify(json))
    assert.ok(pre.facts.length > 0)
    assert.ok(pre.causal!.ledger.every(e => isMintedPreW1ArmIdentity(e.armIdentity)))
    assert.deepEqual(
      pre.facts.map(f => f.armIdentity),
      pre.facts.map(() => LEGACY),
    )
    assert.deepEqual(
      pre.facts.map(f => armOf(toOracleExchange(f))),
      pre.facts.map(() => LEGACY),
    )
    // Clean twin: the stamped capsule's stripped arms read unbound in the ledger and the view alike.
    const post = read(stampedJson)
    assert.deepEqual(
      post.facts.map(f => f.armIdentity),
      post.facts.map(() => UNBOUND),
    )
  })

  it('live capture still rejects the minted marker; hydration preserves only that one reference', () => {
    const minted = absentArmIdentityOf({ kind: 'pre_w1' })
    assert.ok(isMintedPreW1ArmIdentity(minted))
    assert.deepEqual(kisCapturedArmIdentityOf({ armIdentity: minted }), { armIdentity: MALFORMED })
    assert.equal(kisHydratedArmIdentityOf({ armIdentity: minted }).armIdentity, minted)
    // A structurally identical but separately built (or parsed) marker is never the minted one.
    for (const lookalike of [
      PRE_W1_ARM_IDENTITY,
      { kind: 'legacy_pre_w1' },
      JSON.parse(JSON.stringify(minted)),
    ]) {
      assert.equal(isMintedPreW1ArmIdentity(lookalike), false)
      assert.deepEqual(kisHydratedArmIdentityOf({ armIdentity: lookalike }), {
        armIdentity: MALFORMED,
      })
    }
    assert.deepEqual(kisHydratedArmIdentityOf({}), { armIdentity: UNBOUND })
  })
})
