/**
 * @kernel recall-e95226b824: a REST `POST`-body read (`POST /tables/:id/query`) witnesses persisted impact when the same
 * owner request, sent before and after the terminal, moves to a value the terminal wrote and the reader never sent.
 * Clean twins beside the same boundary: an owner write echoing its own mutation (c60-e4f5019ac5) stays no readback.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import { verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import type { CompositeProofReceipt, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'

const ORIGIN = 'https://api.app-a.example.test'
const TABLE = '/api/v1/tables/tbl_58213'
const QUERY = `${TABLE}/query`
const actor = (
  handle: string,
  role: ImpactStep['actor']['role'],
  tenant: string,
): ImpactStep['actor'] => ({ handle, role, tenant, auth: 'bearer', sameSite: null })
const MEMBER = actor('member_a', 'member', 'org_a')
const OWNER = actor('owner_b', 'owner', 'org_b')
const WRITE = { visibility: 'public' }
const READ_BODY = { fields: ['visibility'], limit: 10 }
const state = (visibility: string) => ({ tableId: 'tbl_58213', tenantId: 'org_b', visibility })

const ex = (
  exchangeId: string,
  timestampMs: number,
  s: Partial<ImpactStep>,
  json: unknown,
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
    route: s.pathAndQuery ?? TABLE,
    pathAndQuery: TABLE,
    requestHeaders: { 'content-type': 'application/json' },
    responseHeaders: { 'content-type': 'application/json' },
    body: JSON.stringify(json),
    json,
    ...s,
  } as ImpactStep,
})
const denied = ex(
  'ctl',
  50,
  { method: 'PATCH', status: 403, requestJson: WRITE },
  { error: 'forbidden' },
)
const terminal = ex('prb', 100, { arm: 'probe', method: 'PATCH', requestJson: WRITE }, { ok: true })
const ownerPost = (
  id: string,
  ts: number,
  visibility: string,
  requestJson: unknown = READ_BODY,
  extra: Partial<ImpactStep> = {},
) =>
  ex(
    id,
    ts,
    { method: 'POST', actor: OWNER, pathAndQuery: QUERY, requestJson, ...extra },
    state(visibility),
  )
const baseline = ownerPost('base', 60, 'private')
const readback = ownerPost('rb', 200, 'public')

function verify(...owner: HostTranscriptEntry[]) {
  const claim = 'A member of org_a changed the visibility of an org_b table'
  const receipt: CompositeProofReceipt = {
    chainId: 'post-body-owner-read',
    terminalVulnClass: 'broken_access_control',
    hops: [
      {
        hopId: 'h1',
        surface: 'http',
        target: { origin: ORIGIN, pathAndQuery: TABLE },
        exchangeIds: ['prb'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: claim,
        producedCapabilities: [],
        consumedCapabilities: [],
      },
    ],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'h1',
      terminalExchangeId: 'prb',
      claimedImpact: claim,
      preChainControlExchangeIds: ['ctl'],
      postChainReadbackExchangeIds: ['rb'],
    },
    replayMode: 'fresh_clean_replay',
  }
  const entries = [denied, terminal, ...owner].sort((a, b) => a.timestampMs! - b.timestampMs!)
  return verifyCompositeReceipt(receipt, { entries }, { attackerPersonas: ['member_a'] })
}
const refused = (why: string, ...owner: HostTranscriptEntry[]) => {
  const r = verify(...owner)
  assert.equal(r.confirmed, false, why)
  assert.match(r.reason ?? '', /terminal_impact_unproven/, why)
}

test('@kernel TP: an owner POST-body read moving to the terminal write confirms', () => {
  const r = verify(baseline, readback)
  assert.equal(r.confirmed, true, r.reason)
})

test('@kernel TP: a later repeat of the same read serving the same state still confirms', () => {
  const r = verify(baseline, readback, ownerPost('again', 300, 'public'))
  assert.equal(r.confirmed, true, r.reason)
})

test('@kernel FP twin: an owner POST that sent the value itself is no readback', () => {
  const sql = { sql: "update tables set visibility = 'PUBLIC'" }
  for (const body of [WRITE, { set: ['public'] }, { set: { public: true } }, sql])
    refused(
      JSON.stringify(body),
      ownerPost('base', 60, 'private', body),
      ownerPost('rb', 200, 'public', body),
    )
  const form = {
    requestJson: undefined,
    requestBody: 'visibility=public',
    requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
  }
  refused(
    'form write',
    ownerPost('base', 60, 'private', undefined, form),
    ownerPost('rb', 200, 'public', undefined, form),
  )
})

test('@kernel FP twin: without a differing same-request baseline there is no delta', () => {
  refused('no baseline', readback)
  refused('unchanged state', ownerPost('base', 60, 'public'), readback)
  refused('another request', ownerPost('base', 60, 'private', { limit: 1 }), readback)
  refused('baseline after the terminal', ownerPost('base', 150, 'private'), readback)
  refused('failed baseline', ownerPost('base', 60, 'private', READ_BODY, { status: 500 }), readback)
  const other = { actor: actor('viewer_b', 'member', 'org_b') }
  refused('another actor', ownerPost('base', 60, 'private', READ_BODY, other), readback)
})

test('@kernel FP twin: another write in the window, or a POST whose state keeps moving, is no witness', () => {
  const ownerWrite = ex(
    'own',
    150,
    { method: 'PATCH', actor: OWNER, requestJson: WRITE },
    state('public'),
  )
  refused('owner write in the window', baseline, ownerWrite, readback)
  refused('toggling POST', baseline, readback, ownerPost('again', 300, 'private'))
})
