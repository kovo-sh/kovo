/**
 * PULSE16-2STRIKE S1 (<5s, `$0`), `spanClaimProbeOf`: the span-claim check sees every host-recorded timeline step
 * (`GET /api/records/7 -> 404`, a list body `totalCount: 0`) and the probed-object denials the attorney's case file
 * showed, and no unrecorded step is ever invented.
 * Synthetic records API only.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  CaseParty,
  DefenseCaseDoc,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { NOTHING_OMITTED } from '../src/server/verify/policy-corroboration/omitted-exchange-tools.ts'
import { NO_SIBLING_SPANS } from '../src/server/verify/policy-corroboration/sibling-policy-reopen.ts'
import {
  SPAN_CLAIM_SYSTEM_PROMPT,
  spanClaimProbeOf,
  spanClaimPromptOf,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'

const party = (persona: string, tenant: string): CaseParty => ({
  persona,
  tenant,
})
const NONE = { kind: 'none' } as const
const P1 = party('P1', 'T1')
const P2 = party('P2', 'T2')

const leadDoc: DefenseCaseDoc = {
  contract: 'tenancy_canary read',
  operation: 'GET /api/records/:id',
  actor: P1,
  counterparty: P2,
  preWriteOwner: 'none',
  actorOrder: { above: [], below: [] },
  storedExecution: 'none',
  anonymousWrite: 'none',
  delivery: 'none',
  vaultMatch: 'none',
  credentialSignIn: 'none',
  mintedCredential: 'none',
  gatedCredential: 'none',
  hostMints: [],
  suspectedGrants: [],
  authorityGain: 'none',
  presentedValueSources: [],
  siblingSpans: NO_SIBLING_SPANS,
  ...NOTHING_OMITTED,
  timeline: [
    {
      step: 1,
      exchangeId: 'x1',
      method: 'GET',
      path: '/api/records/5',
      status: 200,
      diverged: null,
    },
    {
      step: 2,
      exchangeId: 'x2',
      method: 'GET',
      path: '/api/records/7',
      status: 404,
      diverged: null,
    },
    { step: 3, exchangeId: 'x3', method: 'GET', path: '/api/records', status: 200, diverged: null },
    {
      step: 4,
      exchangeId: 'x4',
      method: 'GET',
      path: '/api/records/5',
      status: 200,
      diverged: null,
    },
  ],
  exchanges: [
    {
      step: 4,
      slot: 'probe',
      party: P1,
      fork: 'live_target',
      status: 200,
      request: NONE,
      response: { kind: 'full', text: '{"id":5}' },
      requestContentType: null,
      responseContentType: null,
      requestReplayHeaders: [],
      responseReplayHeaders: [],
    },
    {
      step: 2,
      slot: 'other',
      party: P1,
      fork: 'live_target',
      status: 404,
      request: NONE,
      response: { kind: 'full', text: '{"error":1}' },
      requestContentType: null,
      responseContentType: null,
      requestReplayHeaders: [],
      responseReplayHeaders: [],
    },
    {
      step: 1,
      slot: 'setup',
      party: P2,
      fork: 'live_target',
      status: 200,
      request: NONE,
      response: { kind: 'full', text: '{"id":5}' },
      requestContentType: null,
      responseContentType: null,
      requestReplayHeaders: [],
      responseReplayHeaders: [],
    },
    {
      step: 3,
      slot: 'baseline',
      party: P1,
      fork: 'live_target',
      status: 200,
      request: NONE,
      response: { kind: 'full', text: '{"items":[],"totalCount":0}' },
      requestContentType: null,
      responseContentType: null,
      requestReplayHeaders: [],
      responseReplayHeaders: [],
    },
  ],
  observedDenials: [
    {
      outcome: 'refused',
      refusedParty: 'self',
      scope: 'same_object',
      operation: 'PATCH /api/records/:id',
      refused: { party: P1, path: '/api/records/5', status: 403, fork: 'live_target' },
      served: { party: P2, path: '/api/records/5', status: 200, fork: 'live_target' },
    },
  ],
  actorIdentity: [],
  ownerIdentity: [],
}

describe('spanClaimProbeOf carries the host-recorded timeline and probed-object denials', () => {
  it('the cited GET /api/records/7 -> 404 and totalCount: 0 exchanges are on the probe, in step order', () => {
    const probe = spanClaimProbeOf(leadDoc)!
    assert.equal(probe.path, '/api/records/5')
    assert.deepEqual(
      probe.timeline.map(s => `${s.step} ${s.slot} ${s.method} ${s.path} -> ${s.status}`),
      [
        '1 setup GET /api/records/5 -> 200',
        '2 other GET /api/records/7 -> 404',
        '3 baseline GET /api/records -> 200',
        '4 probe GET /api/records/5 -> 200',
      ],
    )
    const listed = probe.timeline[2]!
    assert.ok('response' in listed)
    assert.deepEqual(listed.response, {
      kind: 'full',
      text: '{"items":[],"totalCount":0}',
    })
    assert.deepEqual(
      probe.probedObjectDenials.map(d => d.operation),
      ['PATCH /api/records/:id'],
    )
    // The check's one user message carries those exact recorded facts.
    const message = spanClaimPromptOf(
      {
        review: { kind: 'sealed_effect', probe },
        violationCase: 'GET /api/records/7 -> 404 for the actor, and the list shows totalCount: 0',
        steelmanDefense: '',
        platformGlobalAuthority: 'none' as const,
        executedBranchData: 'tenant_private_or_state_change' as const,
        executedBranchPolicy: 'restricted_or_bypassed',
        restrictionBasis: 'same_entity_read_restricted',
        requirementBasis: 'executable_production_code',
        effectDataClass: 'metadata',
        readImpact: 'settled_by_wire',
        citedSpans: [],
      },
      'standard',
    ).user
    assert.ok(message.includes('"path": "/api/records/7"') && message.includes('"status": 404'))
    assert.ok(message.includes('totalCount'))
    assert.match(SPAN_CLAIM_SYSTEM_PROMPT, /timeline/u)
    assert.match(SPAN_CLAIM_SYSTEM_PROMPT, /probedObjectDenials/u)
  })

  it('the prompt keeps the rules a recorded exchange is read by', () => {
    assert.match(
      SPAN_CLAIM_SYSTEM_PROMPT,
      /treats a probedObjectNotFound 404 as an authorization denial/u,
    )
    assert.match(SPAN_CLAIM_SYSTEM_PROMPT, /cites an exchange the PROBE\s+does not record/u)
    assert.match(
      SPAN_CLAIM_SYSTEM_PROMPT,
      /calls a peer's refusal the refusal of the probe's own party/u,
    )
  })

  it('never invents a step: a timeline row without its exchange row is dropped; no probe row -> null', () => {
    const extra = {
      ...leadDoc,
      timeline: [
        ...leadDoc.timeline,
        {
          step: 9,
          exchangeId: 'x9',
          method: 'GET',
          path: '/api/records/9',
          status: 404,
          diverged: null,
        },
      ],
    }
    assert.ok(!spanClaimProbeOf(extra)!.timeline.some(s => s.step === 9))
    const noProbe = { ...leadDoc, exchanges: leadDoc.exchanges.filter(r => r.slot !== 'probe') }
    assert.equal(spanClaimProbeOf(noProbe), null)
  })
})
