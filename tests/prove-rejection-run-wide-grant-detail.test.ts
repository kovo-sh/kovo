/**
 * `intervening_share_or_grant` detail for a grant the kernel names OUTSIDE the rejecting round (`priorRunGrantVeto`'s
 * `run-wide grant <id>`): the id resolves off the run fact log to `actor METHOD masked-path -> status`, so the author sees
 * WHICH earlier exchange vetoed the proof. Secret-free: token-shaped path segments masked, query / body never rendered.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ProveGuardAnchorPort } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { proveRejectionDetailOf } from '../src/server/verify/coding-prove/prove-rejection-detail.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const ORIGIN = 'http://127.0.0.1:9'
const INVITE = '9f86d081884c7d659a2feaa0c55ad015'
const noGuards: ProveGuardAnchorPort = { kind: 'unavailable', reason: 'no_repo' }

const probe: RecordedProveExchange = {
  exchangeId: 'round-probe',
  seq: 7,
  origin: ORIGIN,
  method: 'GET',
  path: '/api/docs/d1',
  pathAndQuery: '/api/docs/d1',
  query: {},
  rawRequestUrl: '/api/docs/d1',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'intruder',
  actorTenant: 'tenant-b',
  actorRole: null,
  credentialFingerprint: 'fp-b',
  roleTag: 'probe',
  usedHandles: [],
}

function runLogWithGrant(): HostFactLog {
  const log = new HostFactLog({ signingKey: 'run-wide-grant-detail-test-key' })
  log.recordExchange({
    exchangeId: 'earlier-grant',
    method: 'POST',
    origin: ORIGIN,
    pathAndQuery: `/api/invites/${INVITE}/accept?token=${INVITE}`,
    status: 201,
    actor: 'owner',
    actorTenant: 'tenant-a',
    rawRequestBody: JSON.stringify({ token: INVITE }),
  })
  return log
}

const recorded = (factLog: HostFactLog) =>
  ({ kind: 'recorded', factLog, recordedIds: new Set<string>() }) as const

const result = {
  reasonCode: 'intervening_share_or_grant',
  failedStage: 'intervening_share_or_grant',
  hint: 'intervening_share_or_grant: run-wide grant earlier-grant',
  citations: { exchangeIds: ['earlier-grant'], scope: 'run_wide', role: 'grant' } as const,
}

describe('intervening_share_or_grant names a run-wide grant off the run fact log', () => {
  it('renders the vetoing exchange id, actor, method, masked path and status', () => {
    const lines = proveRejectionDetailOf({
      result,
      exchanges: [probe],
      guardAnchors: noGuards,
      evidence: recorded(runLogWithGrant()),
    })
    assert.equal(
      lines[0],
      'grant hop: run-wide earlier-grant owner POST /api/invites/<hex:32>/accept -> 201 (recorded outside this round)',
    )
    assert.match(
      lines[1]!,
      /^redeemer hop \(probe\): #1 intruder \[probe\] GET \/api\/docs\/d1 -> 200/,
    )
    for (const line of lines) assert.ok(!line.includes(INVITE), `token leaked: ${line}`)
  })

  it('an unknown id or an unbound evidence binding keeps the outside-the-round line', () => {
    const unknown = proveRejectionDetailOf({
      result: {
        ...result,
        hint: 'intervening_share_or_grant: run-wide grant never-recorded',
        citations: { exchangeIds: ['never-recorded'], scope: 'run_wide', role: 'grant' } as const,
      },
      exchanges: [probe],
      guardAnchors: noGuards,
      evidence: recorded(runLogWithGrant()),
    })
    assert.match(unknown[0]!, /^grant hop: outside this round's transcript/)
    const unbound = proveRejectionDetailOf({
      result,
      exchanges: [probe],
      guardAnchors: noGuards,
      evidence: { kind: 'unbound', reason: 'no run fact log' },
    })
    assert.match(unbound[0]!, /^grant hop: outside this round's transcript/)
  })

  it('an in-round grant renders as its round step, never a duplicate run-wide line', () => {
    const log = runLogWithGrant()
    const inRound = {
      ...probe,
      exchangeId: 'earlier-grant',
      roleTag: 'victimSetup',
      actorPersona: 'owner',
    }
    const lines = proveRejectionDetailOf({
      result,
      exchanges: [inRound, probe],
      guardAnchors: noGuards,
      evidence: recorded(log),
    })
    assert.equal(lines.filter(l => l.startsWith('grant hop:')).length, 1)
    assert.match(lines[0]!, /^grant hop: #1 owner \[victimSetup\] GET /)
  })
})
