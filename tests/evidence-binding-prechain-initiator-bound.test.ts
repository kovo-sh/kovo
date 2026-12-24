/**
 * @kernel Mode B (`one_shot_transcript`) pre-chain denied control: request-initiator context and the anti-forgery
 * token carrier bind (post-merge P0 kernel-r305-qa-route-keyed-p-4553764791c0-p0-8372d3c44e).
 *
 * `any_operation` readbacks (`body: 'free'`) may drop the write's initiator context (`Origin`, `Referer`,
 * `Sec-Fetch-*`) and its anti-forgery token carrier: a safe-method read never carries them and neither selects a
 * target. A pre-chain denied control (`body: 'same_method'`) must isolate pre-chain principal state instead: a 403
 * that differs from the terminal probe only by a cross-site initiator, or by a dropped token carrier, is explained by
 * the CSRF / origin guard alone and proves nothing about the principal's pre-chain authorization.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import { verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import type { CompositeProofReceipt, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'
import {
  sameTargetExceptValue,
  type SealedRequestPlanes,
} from '../src/server/kernel/support/evidence-binding.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const ORIGIN = 'https://api.mbpi.example.test'
const CROSS_SITE = 'https://elsewhere.mbpi.example.test'
const CAP = 'cap:hop_1:invite_code'
const MEMBER = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org-a',
  auth: 'bearer',
  sameSite: null,
} as ImpactStep['actor']
const ROLES = '/api/org/roles'
const VAULT = '/api/audit/vault'
const BODY = '{"role":"admin"}'

/** The terminal probe's same-origin framing: initiator context plus its anti-forgery token carrier. */
const PROBE_HEADERS = Object.freeze({
  origin: ORIGIN,
  referer: `${ORIGIN}/settings`,
  'sec-fetch-site': 'same-origin',
  'x-csrf-token': 'mbpi-anti-forgery-1',
  'content-type': 'application/json',
})
const CROSS_ORIGIN_CONTROL = Object.freeze({
  ...PROBE_HEADERS,
  origin: CROSS_SITE,
  referer: `${CROSS_SITE}/`,
  'sec-fetch-site': 'cross-site',
})
const { 'x-csrf-token': _dropped, ...TOKEN_DROPPED_CONTROL } = PROBE_HEADERS

type S = Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>
const ex = (s: S, seq: number, extra: Partial<HostTranscriptEntry> = {}): HostTranscriptEntry => ({
  exchangeId: s.id,
  // systemic-26b15aeae5: the host records an observed (possibly empty) request header plane on every step.
  step: { actor: MEMBER, requestHeaders: {}, ...s } as ImpactStep,
  actorPersona: MEMBER.handle,
  cleanSession: true,
  timestampMs: 1000 + seq * 100,
  seq,
  ...extra,
})

function run(controlHeaders: Readonly<Record<string, string>>) {
  const entries = [
    ex(
      {
        id: 'vault_ctl',
        arm: 'control',
        method: 'GET',
        status: 403,
        route: VAULT,
        pathAndQuery: VAULT,
      },
      1,
    ),
    ex(
      {
        id: 'pre_ctl',
        arm: 'control',
        method: 'POST',
        status: 403,
        route: ROLES,
        pathAndQuery: ROLES,
        requestHeaders: { ...controlHeaders },
        requestBody: BODY,
        requestJson: { role: 'admin' },
        json: { error: 'forbidden' },
      },
      2,
    ),
    ex(
      {
        id: 'ex_1',
        arm: 'probe',
        method: 'GET',
        status: 200,
        pathAndQuery: '/api/invites/pending',
      },
      3,
      { emittedCapabilities: [CAP] },
    ),
    ex(
      {
        id: 'ex_2',
        arm: 'probe',
        method: 'POST',
        status: 200,
        route: ROLES,
        pathAndQuery: ROLES,
        requestHeaders: { ...PROBE_HEADERS },
        requestBody: BODY,
        requestJson: { role: 'admin' },
      },
      4,
      { consumedCapabilities: [CAP] },
    ),
    ex(
      {
        id: 'rb',
        arm: 'control',
        method: 'GET',
        status: 200,
        route: ROLES,
        pathAndQuery: ROLES,
        json: { role: 'admin' },
      },
      5,
    ),
    ex(
      {
        id: 'vault_rb',
        arm: 'probe',
        method: 'GET',
        status: 200,
        route: VAULT,
        pathAndQuery: VAULT,
        json: { tenant: 'org-a', entries: [{ id: 'aud-1', action: 'policy.export' }] },
      },
      6,
    ),
    ex(
      {
        id: 'mode_a',
        arm: 'probe',
        method: 'POST',
        status: 409,
        route: ROLES,
        pathAndQuery: ROLES,
        requestHeaders: { ...PROBE_HEADERS },
        requestBody: BODY,
      },
      7,
      { replayAttempt: 'mode_a' },
    ),
  ]
  const hop = (
    hopId: string,
    pathAndQuery: string,
    exchangeIds: string[],
    produced: string[],
    consumed: string[],
  ): CompositeProofReceipt['hops'][number] => ({
    hopId,
    surface: 'http',
    target: { origin: ORIGIN, pathAndQuery },
    exchangeIds,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: hopId === 'h1' ? 'Found one-time invite' : 'Redeemed one-time invite',
    producedCapabilities: produced,
    consumedCapabilities: consumed,
  })
  const receipt: CompositeProofReceipt = {
    chainId: 'mbpi-chain',
    terminalVulnClass: 'privilege_escalation',
    hops: [
      hop('h1', '/api/invites/pending', ['ex_1'], [CAP], []),
      hop('h2', ROLES, ['ex_2'], [], [CAP]),
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'h1', toHopId: 'h2', capabilityHandle: CAP }],
    terminalImpact: {
      terminalHopId: 'h2',
      claimedImpact:
        'Role upgraded via one-shot invite and exercised against protected audit vault',
      preChainControlExchangeIds: ['pre_ctl', 'vault_ctl'],
      postChainReadbackExchangeIds: ['rb', 'vault_rb'],
      modeAFailureExchangeId: 'mode_a',
    },
    replayMode: 'one_shot_transcript',
  }
  return verifyCompositeReceipt(receipt, { entries }, { attackerPersonas: ['member_a'] })
}

test('@kernel Mode B clean twin: a pre-chain control repeating the probe framing confirms', () => {
  const r = run(PROBE_HEADERS)
  assert.equal(r.confirmed, true, r.reason)
  assert.equal(r.modeBVerified, true)
})

for (const [label, headers] of [
  ['a cross-site initiator', CROSS_ORIGIN_CONTROL],
  ['a dropped anti-forgery token carrier', TOKEN_DROPPED_CONTROL],
] as const) {
  test(`@kernel Mode B rejects a pre-chain control differing from the probe only by ${label}`, () => {
    const r = run(headers)
    assert.equal(r.confirmed, false, r.reason)
    assert.equal(r.failedStage, 'replay_mode', r.reason)
  })
}

const planes = (
  method: string,
  headers: Readonly<Record<string, string>>,
): SealedRequestPlanes => ({
  origin: ORIGIN,
  method,
  pathAndQuery: ROLES,
  headers: { requestHeaders: { ...headers }, attestedAuthHeaders: [] },
  body: method === 'GET' ? '' : BODY,
  armIdentity: PRE_W1_ARM_IDENTITY,
})

test('@kernel same_method pre-chain pairing binds initiator context and the token carrier; readbacks stay free', () => {
  const denied = { kind: 'any_operation', principal: 'denied', body: 'same_method' } as const
  const probe = planes('POST', PROBE_HEADERS)
  assert.equal(sameTargetExceptValue(probe, planes('POST', PROBE_HEADERS), denied), true)
  assert.equal(sameTargetExceptValue(probe, planes('POST', CROSS_ORIGIN_CONTROL), denied), false)
  assert.equal(sameTargetExceptValue(probe, planes('POST', TOKEN_DROPPED_CONTROL), denied), false)
  // A safe-method readback of the CSRF-protected write never carries its initiator context or token.
  const {
    origin: _o,
    referer: _r,
    'sec-fetch-site': _s,
    'x-csrf-token': _t,
    ...readHeaders
  } = PROBE_HEADERS
  for (const principal of ['same', 'other', 'denied'] as const) {
    const readback = { kind: 'any_operation', principal, body: 'free' } as const
    assert.equal(
      sameTargetExceptValue(probe, planes('GET', readHeaders), readback),
      true,
      principal,
    )
  }
})
