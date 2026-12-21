// @kernel
/**
 * QA-P1 c60-ae7d119643: the composite terminal-control dot-segment fallback (`selectTerminalControl` `dotNorm`) never
 * binds a control that `matchesBoundTerminalControl` itself would refuse.
 *
 * A non-normalizing server (raw wire path, e.g. `rawWirePath: true` local-lab admission) answers `404` on a
 * dot-segment spelling such as `/api/v1/projects/zz/../prj_48213` simply because that literal route does not exist;
 * that `404` says nothing about the terminal object, so it never stands in as the clean denied control. A
 * dot-normalized control binds only as an explicit `401`/`403` auth denial that addresses the same object (entity id,
 * request plane, body arguments). The exact-path denied control keeps binding.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://api.example.test'
const KEY = 'qa-p1-c60-ae7d119643-dotnorm-control-key-0123456789'
const MEMBER_A = {
  handle: 'member_a',
  role: 'member',
  tenant: 'tenant-a',
  label: 'member (tenant-a)',
} as const
const PATH = '/api/v1/projects/prj_48213'
const PATCH = { visibility: 'public' }

let clock = 1_000
function entry(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  status: number,
  path: string,
  o: { json: unknown; requestJson?: unknown; extra?: Partial<HostTranscriptEntry> },
): HostTranscriptEntry {
  clock += 100
  const step: ImpactStep = {
    id,
    arm,
    method,
    status,
    route: path.split('?')[0] ?? '/',
    pathAndQuery: path,
    actor: {
      handle: MEMBER_A.handle,
      role: MEMBER_A.role,
      tenant: MEMBER_A.tenant,
      auth: 'bearer',
      sameSite: null,
    },
    json: o.json,
    body: JSON.stringify(o.json),
    requestHeaders: {
      authorization: `Bearer tok-${MEMBER_A.handle}`,
      ...(o.requestJson !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    responseHeaders: { 'content-type': 'application/json' },
    ...(o.requestJson !== undefined
      ? { requestJson: o.requestJson as ImpactStep['requestJson'] }
      : {}),
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    seq: clock,
    origin: ORIGIN,
    timestampMs: clock,
    cleanSession: true,
    step,
    actorPersona: MEMBER_A.handle,
    actorRoleLabel: MEMBER_A.label,
    ...o.extra,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}
const hop = (
  hopId: string,
  exs: HostTranscriptEntry[],
  produced: string[],
  consumed: string[],
) => ({
  hopId,
  surface: 'http' as const,
  target: {
    origin: ORIGIN,
    method: exs.at(-1)!.step.method,
    pathAndQuery: exs.at(-1)!.step.pathAndQuery!,
  },
  exchangeIds: exs.map(e => e.exchangeId),
  oobEventIds: [],
  browserTraceIds: [],
  claimedDelta: `hop ${hopId}`,
  producedCapabilities: produced,
  consumedCapabilities: consumed,
})

interface CtlSpec {
  status: number
  path: string
  requestJson?: unknown
  entityId?: string
}
/** Join → PATCH chain whose terminal-hop control (recorded before the terminal) is `ctl`. */
function joinThenUpdate(tag: string, ctl: CtlSpec, termEntityId?: string) {
  const cap = `cap:hop_1:prj_join_ticket_${tag}`
  const join = entry(`${tag}-h1`, 'probe', 'POST', 200, `${PATH}/join`, {
    json: { id: 'prj_48213', joined: true },
    requestJson: { inviteCode: 'public' },
    extra: { emittedCapabilities: [cap] },
  })
  const c = entry(`${tag}-ctl`, 'control', 'PATCH', ctl.status, ctl.path, {
    json: { error: ctl.status === 404 ? 'not_found' : 'forbidden' },
    requestJson: ctl.requestJson ?? PATCH,
    ...(ctl.entityId ? { extra: { entityId: ctl.entityId } } : {}),
  })
  const upd = entry(`${tag}-h2`, 'probe', 'PATCH', 200, PATH, {
    json: { id: 'prj_48213', name: 'roadmap', visibility: 'public' },
    requestJson: PATCH,
    extra: { consumedCapabilities: [cap], ...(termEntityId ? { entityId: termEntityId } : {}) },
  })
  const receipt: CompositeProofReceipt = {
    chainId: `qa-p1-ae7d-${tag}`,
    terminalVulnClass: 'broken_access_control',
    replayMode: 'fresh_clean_replay',
    hops: [hop('hop_1', [join], [cap], []), hop('hop_2', [c, upd], [], [cap])],
    causalEdges: [
      { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: upd.exchangeId,
      claimedImpact: 'Project visibility changed after a host-bound join capability.',
      summary: 'Project visibility changed after a host-bound join capability.',
      preChainControlExchangeIds: [],
      postChainReadbackExchangeIds: [],
    },
  }
  return verifyCompositeReceipt(
    receipt,
    { entries: [join, c, upd] },
    { signingKey: KEY, attackerPersonas: ['member_a'] },
  )
}

const DOT_PATH = '/api/v1/projects/zz/../prj_48213'

test('@kernel c60-ae7d119643 clean twin: an exact-path 403/404 denied control still binds and confirms', () => {
  for (const status of [403, 404]) {
    const r = joinThenUpdate(`exact-${status}`, { status, path: PATH })
    assert.equal(r.confirmed, true, `exact ${status}: ${r.reason}`)
  }
})

test('@kernel c60-ae7d119643 FP: a same-credential 404 on a dot-segment path spelling never binds as the clean denied control', () => {
  for (const path of [
    DOT_PATH,
    '/api/v1/./projects/prj_48213',
    '/api/v1/projects/prj_48213/../prj_48213',
  ]) {
    const r = joinThenUpdate(`dot404-${path.length}`, { status: 404, path })
    assert.equal(r.confirmed, false, `${path} must reject`)
    assert.match(r.reason ?? '', /Missing clean denied control/, path)
  }
})

test('@kernel c60-ae7d119643 FP: a dot-normalized denial addressing another entity id never binds', () => {
  const idMismatch = joinThenUpdate(
    'dot403-eid',
    { status: 403, path: DOT_PATH, entityId: 'prj_99120' },
    'prj_48213',
  )
  assert.equal(idMismatch.confirmed, false, 'entity-id mismatch must reject')
  assert.match(idMismatch.reason ?? '', /Missing clean denied control/)
})

test('@kernel c60-ae7d119643 FP: a dot-normalized denial carrying other body args never binds', () => {
  const argsMismatch = joinThenUpdate('dot403-args', {
    status: 403,
    path: DOT_PATH,
    requestJson: { visibility: 'private', owner: 'usr_7' },
  })
  assert.equal(argsMismatch.confirmed, false, 'body-args mismatch must reject')
  assert.match(argsMismatch.reason ?? '', /Missing clean denied control/)
})

test('@kernel c60-ae7d119643 clean twin: a dot-normalized explicit 403 on the same object and args still binds', () => {
  const r = joinThenUpdate('dot403-ok', { status: 403, path: DOT_PATH })
  assert.equal(r.confirmed, true, r.reason)
})
