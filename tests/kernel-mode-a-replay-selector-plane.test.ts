/**
 * @kernel c60-81a80963da: Mode-A replay selector plane, anonymous denied-control principal, unrecorded header planes.
 *
 * 1. `isBoundModeAReplay` binds a clean Mode-A replay to its terminal probe on every sealed request plane: a replay
 *    with a swapped / dropped / added selector header, a swapped org cookie, or an unrecorded header plane addresses
 *    another selector scope and never clears `replay_mode`.
 * 2. A pre-chain denied control (`any_operation` / `denied`, `principal_subset`) is the probe's own principal: an
 *    anonymous control never pairs with a credentialed probe; anonymous-vs-anonymous and attested-carrier additions
 *    still bind, and a credential-free same-principal readback (`same_or_anonymous`) keeps binding.
 * 3. `sameRequest` / `requestText` never fold an unrecorded (`null`) header record into `{}`.
 * Every rejecting case has a binding clean twin.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  hostAfterIn,
  isBoundModeAReplay,
  sealTranscriptView,
} from '../src/server/composite-terminal.ts'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { credentialPlaneMatch } from '../src/server/kernel/support/request-credentials.ts'
import {
  sameTargetExceptValue,
  type SealedRequestPlanes,
} from '../src/server/kernel/support/evidence-binding.ts'
import {
  requestText,
  sameRequest,
  type ProtocolExchange,
} from '../src/server/kernel/oracles/protocol-state-helpers.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'
import { LEGACY_UNSTAMPED } from './helpers/session-custody.ts'

const ORIGIN = 'https://api.mode-a-selector.example.test'
const MEMBER = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org-a',
  auth: 'bearer',
  sameSite: null,
} as ImpactStep['actor']
const ORG_A = {
  authorization: 'Bearer member-a',
  'x-org-id': 'org-a',
  cookie: 'sid=s1; current_org=org-a',
}

type Headers = Readonly<Record<string, string>> | null
const redeem = (
  id: string,
  status: number,
  headers: Headers,
  extra: Partial<HostTranscriptEntry>,
) =>
  ({
    exchangeId: id,
    origin: ORIGIN,
    actorPersona: MEMBER.handle,
    cleanSession: true,
    step: {
      id,
      arm: 'probe',
      actor: MEMBER,
      method: 'POST',
      status,
      route: '/api/org/roles',
      pathAndQuery: '/api/org/roles',
      requestJson: { inviteCode: 'inv-7f3a91c2' },
      requestHeaders: headers,
    } as ImpactStep,
    ...extra,
  }) as HostTranscriptEntry

const replayBinds = (replayHeaders: Headers): boolean => {
  const probe = redeem('probe', 200, ORG_A, { timestampMs: 1500 })
  const replay = redeem('mode_a', 410, replayHeaders, {
    timestampMs: 2200,
    replayAttempt: 'mode_a',
  })
  const after = hostAfterIn(sealTranscriptView([probe, replay]))
  const same = (a: HostTranscriptEntry, b: HostTranscriptEntry) => a.actorPersona === b.actorPersona
  return isBoundModeAReplay(replay, [probe], same, after, LEGACY_UNSTAMPED)
}

// --- 1. Mode-A replay selector plane ----------------------------------------------------------------------------

test('Mode-A replay: the probe own request on every sealed plane is bound (clean twin)', () => {
  assert.equal(replayBinds({ ...ORG_A }), true)
})

for (const [name, h] of [
  ['swapped X-Org-Id', { ...ORG_A, 'x-org-id': 'org-b' }],
  ['dropped X-Org-Id', { authorization: ORG_A.authorization, cookie: ORG_A.cookie }],
  ['added selector header', { ...ORG_A, 'x-tenant-id': 'org-b' }],
  ['swapped org cookie', { ...ORG_A, cookie: 'sid=s1; current_org=org-b' }],
  ['dropped credential', { 'x-org-id': 'org-a' }],
  ['unrecorded header plane', null],
] as const) {
  test(`Mode-A replay FP (c60-81a80963da): a replay with ${name} never binds to the probe`, () => {
    assert.equal(replayBinds(h), false)
  })
}

// --- 2. denied-control principal ---------------------------------------------------------------------------------

const plane = (h: Readonly<Record<string, string>>, attested: readonly string[] = []) => ({
  requestHeaders: h,
  attestedAuthHeaders: attested,
})
const AUTHED = plane({ authorization: 'Bearer member-a', 'x-org-id': 'org-a' })
const ANON = plane({ 'x-org-id': 'org-a' })

test('credentialPlaneMatch principal_subset: an anonymous control never matches a credentialed probe', () => {
  assert.equal(credentialPlaneMatch(AUTHED, ANON, 'principal_subset'), false)
  assert.equal(credentialPlaneMatch(AUTHED, ANON, 'identical'), false)
  // An anonymous `denied_control` (missing authentication) keeps its explicit `control_subset` shed.
  assert.equal(credentialPlaneMatch(AUTHED, ANON, 'control_subset'), true)
})

test('credentialPlaneMatch principal_subset: own plane, anonymous pair and attested carriers bind (clean twins)', () => {
  assert.equal(credentialPlaneMatch(AUTHED, AUTHED, 'principal_subset'), true)
  assert.equal(credentialPlaneMatch(ANON, ANON, 'principal_subset'), true)
  const withFactor = plane({ ...AUTHED.requestHeaders, 'x-csrf-token': 't1' }, ['x-csrf-token'])
  assert.equal(credentialPlaneMatch(AUTHED, withFactor, 'principal_subset'), true)
  const swapped = plane({ authorization: 'Bearer member-b', 'x-org-id': 'org-a' })
  assert.equal(credentialPlaneMatch(AUTHED, swapped, 'principal_subset'), false)
})

const planes = (
  h: Readonly<Record<string, string>> | null,
  method = 'POST',
): SealedRequestPlanes => ({
  origin: ORIGIN,
  method,
  pathAndQuery: '/api/org/roles',
  headers: h === null ? null : plane(h),
  body: '{"inviteCode":"inv-7f3a91c2"}',
  armIdentity: PRE_W1_ARM_IDENTITY,
})
const DENIED = { kind: 'any_operation', principal: 'denied', body: 'same_method' } as const
const SAME_OR_ANON = {
  kind: 'any_operation',
  principal: 'same_or_anonymous',
  body: 'free',
} as const

test('pre-chain denied control FP (c60-81a80963da P2): an anonymous control never pairs with a credentialed probe', () => {
  assert.equal(
    sameTargetExceptValue(planes(AUTHED.requestHeaders), planes(ANON.requestHeaders), DENIED),
    false,
  )
  assert.equal(sameTargetExceptValue(planes(AUTHED.requestHeaders), planes(null), DENIED), false)
})

test('pre-chain denied control: the probe own principal binds; a credential-free readback still binds (clean twins)', () => {
  const authed = AUTHED.requestHeaders
  assert.equal(sameTargetExceptValue(planes(authed), planes(authed), DENIED), true)
  assert.equal(
    sameTargetExceptValue(planes(ANON.requestHeaders), planes(ANON.requestHeaders), DENIED),
    true,
  )
  assert.equal(
    sameTargetExceptValue(planes(authed), planes(ANON.requestHeaders, 'GET'), SAME_OR_ANON),
    true,
  )
})

// --- 3. unrecorded header record ---------------------------------------------------------------------------------

type Wire = ProtocolExchange & { readonly requestHeaders?: Readonly<Record<string, string>> | null }
const wire = (
  id: string,
  requestHeaders: Readonly<Record<string, string>> | null | undefined,
): Wire => ({
  exchangeId: id,
  seq: id === 'a' ? 1 : 2,
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/api/org/roles',
  status: 200,
  requestJson: { inviteCode: 'inv-7f3a91c2' },
  ...(requestHeaders === undefined ? {} : { requestHeaders }),
})

test('sameRequest / requestText: recorded header planes compare by value (clean twins)', () => {
  assert.equal(
    sameRequest(wire('a', { 'x-org-id': 'org-a' }), wire('b', { 'x-org-id': 'org-a' })),
    true,
  )
  assert.equal(
    requestText(wire('a', { 'x-org-id': 'org-a' })),
    requestText(wire('b', { 'x-org-id': 'org-a' })),
  )
  // No header record on either side: no header was sent (the record shape the host emits for a header-less request).
  assert.equal(sameRequest(wire('a', undefined), wire('b', undefined)), true)
})

test('sameRequest / requestText FP (c60-81a80963da): an unrecorded header record never folds into {}', () => {
  assert.equal(sameRequest(wire('a', null), wire('b', null)), false)
  assert.equal(sameRequest(wire('a', null), wire('b', {})), false)
  assert.equal(sameRequest(wire('a', {}), wire('b', null)), false)
  assert.notEqual(requestText(wire('a', null)), requestText(wire('b', null)))
  assert.notEqual(requestText(wire('a', null)), requestText(wire('b', {})))
})
