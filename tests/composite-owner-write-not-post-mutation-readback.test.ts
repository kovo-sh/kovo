/**
 * @kernel c60-e4f5019ac5: a write is never the post-mutation readback of a bare-ack terminal. The owner's later
 * control-arm write returns the state the owner itself just wrote, so it proves nothing about the terminal; the
 * `control` arm and the `post_chain_readback` role are labels, not reads.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import { verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import type { CompositeProofReceipt, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { selectVerifiedPostMutationReadback } from '../src/server/kernel/invariants/state-witness.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'

const ORIGIN = 'https://api.app-a.example.test'
const OBJ = '/api/v1/orgs/org_b/projects/prj_58213/settings'
const actor = (
  handle: string,
  role: ImpactStep['actor']['role'],
  tenant: string,
): ImpactStep['actor'] => ({
  handle,
  role,
  tenant,
  auth: 'bearer',
  sameSite: null,
})
const MEMBER = actor('member_a', 'member', 'org_a')
const OWNER = actor('owner_b', 'owner', 'org_b')
const WRITE = { visibility: 'public' }
const STATE = { projectId: 'prj_58213', tenantId: 'org_b', visibility: 'public' }

const ex = (
  exchangeId: string,
  timestampMs: number,
  s: Partial<ImpactStep>,
  json: unknown,
  extra: Partial<HostTranscriptEntry> = {},
): HostTranscriptEntry => ({
  exchangeId,
  timestampMs,
  origin: ORIGIN,
  cleanSession: true,
  actorPersona: s.actor?.handle ?? MEMBER.handle,
  step: {
    id: exchangeId,
    arm: 'control',
    status: 200,
    actor: MEMBER,
    route: OBJ,
    pathAndQuery: OBJ,
    requestHeaders: { 'content-type': 'application/json' },
    responseHeaders: { 'content-type': 'application/json' },
    body: JSON.stringify(json),
    json,
    ...s,
  } as ImpactStep,
  ...extra,
})
const denied = ex(
  'ctl',
  50,
  { method: 'PATCH', status: 403, requestJson: WRITE },
  { error: 'forbidden' },
)
const terminal = ex('prb', 100, { arm: 'probe', method: 'PATCH', requestJson: WRITE }, { ok: true })
const ownerWrite = (method: string, extra: Partial<HostTranscriptEntry> = {}) =>
  ex('rb', 200, { method, actor: OWNER, requestJson: WRITE }, STATE, extra)
const ownerRead = ex('rb', 200, { method: 'GET', actor: OWNER }, STATE)

function verify(rb: HostTranscriptEntry) {
  const receipt: CompositeProofReceipt = {
    chainId: 'owner-write-readback',
    terminalVulnClass: 'broken_access_control',
    hops: [
      {
        hopId: 'h1',
        surface: 'http',
        target: { origin: ORIGIN, pathAndQuery: OBJ },
        exchangeIds: ['prb'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'A member of org_a changed the visibility of an org_b project',
        producedCapabilities: [],
        consumedCapabilities: [],
      },
    ],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'h1',
      terminalExchangeId: 'prb',
      claimedImpact: 'A member of org_a changed the visibility of an org_b project',
      preChainControlExchangeIds: ['ctl'],
      postChainReadbackExchangeIds: ['rb'],
    },
    replayMode: 'fresh_clean_replay',
  }
  return verifyCompositeReceipt(
    receipt,
    { entries: [denied, terminal, rb] },
    { attackerPersonas: ['member_a'] },
  )
}

const select = (rb: HostTranscriptEntry) =>
  selectVerifiedPostMutationReadback(
    ['rb'],
    terminal,
    new Map([denied, terminal, rb].map(e => [e.exchangeId, e] as const)),
    true,
    () => false,
    () => true,
    () => false,
  ).postMutRb?.exchangeId ?? null

test('@kernel an owner control-arm PATCH after a no-op terminal is no persisted impact', () => {
  const r = verify(ownerWrite('PATCH'))
  assert.equal(r.confirmed, false, 'the control-arm owner PATCH was accepted as persisted impact')
  assert.match(r.reason ?? '', /terminal_impact_unproven/)
})

test('@kernel TP twin: an owner GET showing the terminal write persisted confirms', () => {
  const r = verify(ownerRead)
  assert.equal(r.confirmed, true, r.reason)
})

test('@kernel no label makes a write a readback, whatever the write verb', () => {
  for (const method of ['PATCH', 'PUT', 'POST', 'DELETE'])
    for (const extra of [{}, { evidenceRole: 'post_chain_readback' as const }])
      assert.equal(select(ownerWrite(method, extra)), null, `${method} ${JSON.stringify(extra)}`)
  const labelled = ownerWrite('PATCH')
  labelled.step.evidenceRole = 'post_chain_readback'
  assert.equal(select(labelled), null, 'step-level readback role')
})

test('@kernel TP twin: a read of the terminal object is a readback on any arm', () => {
  assert.equal(select(ownerRead), 'rb')
  assert.equal(select({ ...ownerRead, step: { ...ownerRead.step, arm: 'probe' } }), 'rb')
})
