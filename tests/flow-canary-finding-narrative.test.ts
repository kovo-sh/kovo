/**
 * `flow_canary` confirmation rendering: a same-path anonymous control recorded AFTER the cross-tenant probe must stay a
 * control. Regression for a confirmed cross-tenant read rendered as "Missing authentication ... the server answered
 * HTTP 401".
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  composeKernelFindingNarrative,
  kernelFindingVulnClass,
  kernelReceiptShape,
  type ReplayTranscriptExchange,
} from '../src/server/engine/finding-narrative.ts'
import { agentProofAttribution } from '../src/server/verify/inline/exec-verify-finding-identity.ts'

/** Host-recorded exchange cited by a live claim adjudication (test fixture shape). */
interface CitedClaimExchange {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly persona?: string
}

const ORIGIN = 'http://tenant-lab.test'
const TARGET = '/api/storages/s3/?project=4'

/** Chronological order: victim seed (201) -> cross-tenant probe (200) -> anonymous control (401). */
const cited: CitedClaimExchange[] = [
  {
    exchangeId: 'gx-seed',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/storages/s3/',
    status: 201,
    persona: 'org_b_owner',
  },
  {
    exchangeId: 'gx-probe',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: TARGET,
    status: 200,
    persona: 'org_a_member',
  },
  { exchangeId: 'gx-anon', origin: ORIGIN, method: 'GET', pathAndQuery: TARGET, status: 401 },
]
/** Host-tagged transcript: the named exchange is the probe, everything else a control. */
function tagged(probeExchangeId: string): ReplayTranscriptExchange[] {
  return cited.map(ex => ({
    exchangeId: ex.exchangeId,
    origin: ex.origin,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    status: ex.status,
    personaHandle: ex.persona ?? null,
    sessionRole: ex.exchangeId === probeExchangeId ? 'probe' : 'control',
  }))
}

function narrate(steps: readonly ReplayTranscriptExchange[]) {
  const shape = kernelReceiptShape(
    {},
    steps.map(ex => ex.personaHandle),
  )
  const vulnClass = kernelFindingVulnClass({
    vulnClass: 'cross_tenant_data_access',
    hopActors: shape.hopActors,
    method: 'GET',
    path: TARGET,
    exchanges: steps,
  })
  return composeKernelFindingNarrative({
    vulnClass,
    attribution: agentProofAttribution(vulnClass),
    method: 'GET',
    path: TARGET,
    ...shape,
    exchanges: steps,
  })
}

describe('flow_canary finding narrative', () => {
  it('renders a cross-tenant read with probe HTTP 200 and control HTTP 401', () => {
    const story = narrate(tagged('gx-probe'))
    assert.equal(story.title, 'Cross-tenant data access on GET /api/storages/s3/')
    assert.equal(story.actorMode, 'cross_account')
    assert.match(story.reason, /signed in as org_a_member/)
    assert.match(story.reason, /belongs to org_b_owner/)
    assert.match(
      story.reason,
      /the server answered HTTP 200 \(the control request received HTTP 401\)/,
    )
    assert.doesNotMatch(story.title, /Missing authentication/)
  })

  it('does not describe a rejected anon control as a missing-authentication probe even when roles arrive inverted', () => {
    const story = narrate(tagged('gx-anon'))
    assert.doesNotMatch(story.title, /Missing authentication/)
    assert.doesNotMatch(story.reason, /answered HTTP 401/)
    assert.match(story.reason, /the server answered HTTP 200/)
  })
})
