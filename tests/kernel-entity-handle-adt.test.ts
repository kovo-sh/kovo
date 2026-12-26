/**
 * @kernel
 * C79-W1-K4: the entity-handle ADT (`src/server/kernel/support/entity-handle.ts`) and its first caller,
 * `authz/composite-authz-adapter.ts`.
 *
 * - Bindable arms (`host_attested` tenant, `victim_private` object) carry brands only the leaf mints; a raw string can
 *   never satisfy `AttestedTenantId` / `AttestedObjectId`.
 * - Undecidable arms (`worker_claim`, `public_literal`, `absent`) never bind and never compare: every relation with one
 *   of them is `undecidable`, so a blank / unmarked tenant is never "distinct" and a claim never joins the bound set.
 * - Victim-setup IDOR: a worker-claimed setup `entityId` no longer selects a query slot as the victim object, so a 403
 *   on a different slot value stops standing in for the bound denied control; the wire-minted twin still confirms.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostSignedTranscript,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  hostTenantHandle,
  objectBindingKey,
  sameAttestedTenant,
  victimPrivateObjectHandle,
  type ObjectHandle,
  type TenantHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'
import type { AttestedObjectId, AttestedTenantId } from '../src/shared/brands.ts'

const claimTenant: TenantHandle = { kind: 'worker_claim', claim: 'tenant_b' }
const publicTenant: TenantHandle = { kind: 'public_literal', literal: 'tenant_b' }
const absentTenant: TenantHandle = { kind: 'absent' }

test('C79-K4: host-attested tenants relate same / distinct after trim + case fold', () => {
  const a = hostTenantHandle(' Tenant_A '),
    a2 = hostTenantHandle('tenant_a'),
    b = hostTenantHandle('tenant_b')
  assert.equal(a.kind, 'host_attested')
  assert.equal(sameAttestedTenant(a, a2), 'same')
  assert.equal(sameAttestedTenant(a, b), 'distinct')
  assert.equal(sameAttestedTenant(b, a), 'distinct')
})

test('C79-K4: blank / null tenants are absent and every undecidable arm stays undecidable', () => {
  for (const raw of [null, undefined, '', '   ', '\t\n'])
    assert.deepEqual(hostTenantHandle(raw), { kind: 'absent' }, JSON.stringify(raw))
  const attested = hostTenantHandle('tenant_a')
  for (const u of [claimTenant, publicTenant, absentTenant]) {
    assert.equal(sameAttestedTenant(attested, u), 'undecidable', u.kind)
    assert.equal(sameAttestedTenant(u, attested), 'undecidable', u.kind)
    assert.equal(sameAttestedTenant(u, u), 'undecidable', `${u.kind} never equals itself`)
  }
  // Two blanks never read as the same principal.
  assert.equal(sameAttestedTenant(hostTenantHandle(''), hostTenantHandle('  ')), 'undecidable')
})

test('C79-K4: only victim-private wire ids bind; claims, public literals and blanks never bind', () => {
  const priv = victimPrivateObjectHandle(' Note_9F4C2A ')
  assert.deepEqual(priv, { kind: 'victim_private', id: 'note_9f4c2a' })
  assert.equal(objectBindingKey(priv), 'note_9f4c2a')
  assert.deepEqual(victimPrivateObjectHandle('   '), { kind: 'absent' })
  const undecidable: ObjectHandle[] = [
    { kind: 'worker_claim', claim: 'note_9f4c2a' },
    { kind: 'public_literal', literal: 'fmt_101' },
    { kind: 'public_literal', literal: 'note_9f4c2a' },
    { kind: 'absent' },
  ]
  for (const h of undecidable) assert.equal(objectBindingKey(h), null, h.kind)
})

test('C79-K4: raw strings and hand-built bindable arms cannot satisfy the attested brands (type-level)', () => {
  // @ts-expect-error a raw string is not an AttestedTenantId
  const t: AttestedTenantId = 'tenant_a'
  // @ts-expect-error a raw string is not an AttestedObjectId
  const o: AttestedObjectId = 'note_9f4c2a'
  // @ts-expect-error a host_attested arm cannot be built from a raw string
  const forgedTenant: TenantHandle = { kind: 'host_attested', id: 'tenant_a' }
  // @ts-expect-error a victim_private arm cannot be built from a raw string
  const forgedObject: ObjectHandle = { kind: 'victim_private', id: 'note_9f4c2a' }
  // @ts-expect-error the tenant and object brands are not interchangeable
  const crossed: AttestedObjectId = hostTenantHandle('tenant_a').id
  // @ts-expect-error a tenant handle has no victim_private arm
  const noPrivTenant: TenantHandle = victimPrivateObjectHandle('note_9f4c2a')
  assert.ok([t, o, forgedTenant, forgedObject, crossed, noPrivTenant].length === 6)
})

// ---------------------------------------------------------------------------------------------------------------
// Victim-setup IDOR caller: worker-claimed setup entityId never selects the bound query-slot object.

const ORIGIN = 'https://app.example.test'
const KEY = 'c79-k4-entity-handle-test-key'
const NOTE = {
  id: 'note_a9c4e7',
  ownerId: 'user_a',
  recordId: 'rev_51d0b3',
  title: 'Private',
  content: 'Secret medical record',
}

function entry(
  exchangeId: string,
  arm: ImpactStep['arm'],
  pathAndQuery: string,
  status: number,
  timestampMs: number,
  actor: string,
  tenant: string,
  json: unknown,
  entityId?: string,
): HostTranscriptEntry {
  const method = arm === 'setup' ? 'POST' : 'GET'
  const step: ImpactStep = {
    id: exchangeId,
    arm,
    method,
    status,
    route: pathAndQuery.split('?')[0] ?? '/',
    pathAndQuery,
    actor: { handle: actor, role: 'member', tenant, auth: 'bearer', sameSite: null },
    json,
    body: JSON.stringify(json),
    requestHeaders: { authorization: `Bearer tok-${actor}` },
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId,
    origin: ORIGIN,
    step,
    timestampMs,
    seq: timestampMs,
    actorPersona: actor,
    actorRoleLabel: `member (${tenant})`,
    actorTenant: tenant,
    cleanSession: true,
    ...(entityId ? { entityId } : {}),
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

function run(probeSlot: string, controlSlot: string, setupClaim?: string, note: object = NOTE) {
  const probePq = `/api/notes/note_a9c4e7?rev=${probeSlot}`
  const hop = (hopId: string, method: string, pq: string, ids: string[]) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: ORIGIN, method, pathAndQuery: pq },
    exchangeIds: ids,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'Attacker reads victim private resource created in setup hop.',
    producedCapabilities: [],
    consumedCapabilities: [],
  })
  const receipt: CompositeProofReceipt = {
    chainId: 'c79-k4-entity-handle',
    terminalVulnClass: 'idor',
    hops: [
      hop('hop_1', 'POST', '/api/notes', ['ex_setup']),
      hop('hop_2', 'GET', probePq, ['ex_probe']),
    ],
    causalEdges: [
      {
        kind: 'value_binding',
        fromHopId: 'hop_1',
        toHopId: 'hop_2',
        valueDigest: sha256Hex('note_a9c4e7'),
        sourceExchangeId: 'ex_setup',
        targetExchangeId: 'ex_probe',
      },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'ex_probe',
      claimedImpact:
        'Distinct non-elevated attacker read victim private resource created in setup hop.',
      summary: 'Distinct non-elevated attacker read victim private resource created in setup hop.',
      preChainControlExchangeIds: ['ex_ctrl'],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }
  const entries = [
    entry('ex_setup', 'setup', '/api/notes', 201, 1000, 'user_a', 'tenant_a', note, setupClaim),
    entry(
      'ex_ctrl',
      'control',
      `/api/notes/note_a9c4e7?rev=${controlSlot}`,
      403,
      1500,
      'user_b',
      'tenant_b',
      {
        error: 'forbidden',
      },
    ),
    entry('ex_probe', 'probe', probePq, 200, 2000, 'user_b', 'tenant_b', note),
  ]
  const transcript: HostSignedTranscript = { entries }
  return verifyCompositeReceipt(receipt, transcript, {
    signingKey: KEY,
    factLog: HostFactLog.fromTranscript(transcript),
    attackerPersonas: ['user_b'],
  })
}

test('C79-K4 victim-setup IDOR: a worker-claimed setup entityId never binds the query-slot denied control', () => {
  // The terminal slot names a draft the setup wire never minted; only the worker's entityId claim names it.
  const claimed = run('drf_77c1a0', 'drf_99e2c4', 'drf_77c1a0')
  assert.equal(claimed.confirmed, false, claimed.reason)
  assert.match(claimed.reason, /owner_planted_missing_denied_control/)
  const unclaimed = run('drf_77c1a0', 'drf_99e2c4')
  assert.equal(unclaimed.confirmed, false, unclaimed.reason)
})

test('C79-K4 victim-setup IDOR clean twin: a wire-minted setup id in the slot still binds the denied control', () => {
  const twin = run('rev_51d0b3', 'rev_9a07ce', 'drf_77c1a0')
  assert.equal(twin.confirmed, true, twin.reason)
})

test('FP: a minted value the create names no object by is no handle: refused with another, served with it, it may be a link token', () => {
  const { recordId, ...note } = NOTE
  for (const key of ['revision', 'link_token', 'k']) {
    const res = run('rev_51d0b3', 'rev_9a07ce', undefined, { ...note, [key]: recordId })
    assert.equal(res.confirmed, false, `${key}: ${res.reason}`)
  }
})

// ---------------------------------------------------------------------------------------------------------------
// R3-05 review pins: confirm-side entityId claims and non-fresh setup literals never bind.

function customEntry(opts: {
  id: string
  arm: ImpactStep['arm']
  method: string
  pq: string
  status: number
  ts: number
  actor: string
  tenant: string
  json: unknown
  requestJson?: unknown
  entityId?: string
}): HostTranscriptEntry {
  const step: ImpactStep = {
    id: opts.id,
    arm: opts.arm,
    method: opts.method,
    status: opts.status,
    route: opts.pq.split('?')[0] ?? '/',
    pathAndQuery: opts.pq,
    actor: {
      handle: opts.actor,
      role: 'member',
      tenant: opts.tenant,
      auth: 'bearer',
      sameSite: null,
    },
    json: opts.json,
    body: JSON.stringify(opts.json),
    ...(opts.requestJson !== undefined ? { requestJson: opts.requestJson } : {}),
    requestHeaders: { authorization: `Bearer tok-${opts.actor}` },
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: opts.id,
    origin: ORIGIN,
    step,
    timestampMs: opts.ts,
    seq: opts.ts,
    actorPersona: opts.actor,
    actorRoleLabel: `member (${opts.tenant})`,
    actorTenant: opts.tenant,
    cleanSession: true,
    ...(opts.entityId ? { entityId: opts.entityId } : {}),
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

function verifyCustom(
  entries: HostTranscriptEntry[],
  opts: {
    termMethod: string
    termPq: string
    preControlIds: string[]
    postReadbackIds: string[]
  },
) {
  const hop = (hopId: string, method: string, pq: string, ids: string[]) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: ORIGIN, method, pathAndQuery: pq },
    exchangeIds: ids,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta:
      'Distinct non-elevated attacker accessed victim private resource created in setup hop.',
    producedCapabilities: [],
    consumedCapabilities: [],
  })
  const receipt: CompositeProofReceipt = {
    chainId: 'c79-k4-review',
    terminalVulnClass: 'idor',
    hops: [
      hop('hop_1', 'POST', '/api/notes', ['ex_setup']),
      hop('hop_2', opts.termMethod, opts.termPq, ['ex_probe']),
    ],
    causalEdges: [
      {
        kind: 'value_binding',
        fromHopId: 'hop_1',
        toHopId: 'hop_2',
        valueDigest: sha256Hex('note_a9c4e7'),
        sourceExchangeId: 'ex_setup',
        targetExchangeId: 'ex_probe',
      },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'ex_probe',
      claimedImpact:
        'Distinct non-elevated attacker accessed victim private resource created in setup hop.',
      summary:
        'Distinct non-elevated attacker accessed victim private resource created in setup hop.',
      preChainControlExchangeIds: opts.preControlIds,
      postChainReadbackExchangeIds: opts.postReadbackIds,
    },
    replayMode: 'fresh_clean_replay',
  }
  const transcript: HostSignedTranscript = { entries }
  return verifyCompositeReceipt(receipt, transcript, {
    signingKey: KEY,
    factLog: HostFactLog.fromTranscript(transcript),
    attackerPersonas: ['user_b'],
  })
}

test('R3-05 C79-K4: worker-claimed rb.entityId and termEx.entityId never bind an unrelated post-mutation readback', () => {
  const setupNote = {
    id: 'note_a9c4e7',
    ownerId: 'user_a',
    templateId: 'tpl_51d0b3',
    title: 'Original',
    content: 'Secret medical record',
  }
  const mkBase = (termEntityId?: string, rbPq = '/api/me/own-notes/own_1', rbEntityId?: string) =>
    verifyCustom(
      [
        customEntry({
          id: 'ex_setup',
          arm: 'setup',
          method: 'POST',
          pq: '/api/notes',
          status: 201,
          ts: 1000,
          actor: 'user_a',
          tenant: 'tenant_a',
          json: setupNote,
          requestJson: { title: 'Original', content: 'Secret medical record' },
        }),
        customEntry({
          id: 'ex_ctrl',
          arm: 'control',
          method: 'PATCH',
          pq: '/api/notes/note_a9c4e7',
          status: 403,
          ts: 1500,
          actor: 'user_b',
          tenant: 'tenant_b',
          json: { error: 'forbidden' },
          requestJson: { title: 'AttackerTitle' },
        }),
        customEntry({
          id: 'ex_probe',
          arm: 'probe',
          method: 'PATCH',
          pq: '/api/notes/note_a9c4e7',
          status: 200,
          ts: 2000,
          actor: 'user_b',
          tenant: 'tenant_b',
          json: { ok: true },
          requestJson: { title: 'AttackerTitle' },
          ...(termEntityId ? { entityId: termEntityId } : {}),
        }),
        customEntry({
          id: 'ex_rb',
          arm: 'probe',
          method: 'GET',
          pq: rbPq,
          status: 200,
          ts: 2500,
          actor: 'user_b',
          tenant: 'tenant_b',
          json: rbPq.startsWith('/api/notes/')
            ? { ...setupNote, title: 'AttackerTitle' }
            : { id: 'own_1', title: 'AttackerTitle' },
          ...(rbEntityId ? { entityId: rbEntityId } : {}),
        }),
      ],
      {
        termMethod: 'PATCH',
        termPq: '/api/notes/note_a9c4e7',
        preControlIds: ['ex_ctrl'],
        postReadbackIds: ['ex_rb'],
      },
    )
  // Bypass 1: rb.entityId claiming victim note id never binds an unrelated readback URL.
  const rbClaim = mkBase(undefined, '/api/me/own-notes/own_1', 'note_a9c4e7')
  assert.equal(rbClaim.confirmed, false, rbClaim.reason)
  assert.match(rbClaim.reason, /owner_planted_missing_readback/)
  // Bypass 1b: termEx.entityId claiming secondary setup leaf never promotes it to mintedIdTokens.
  const termClaim = mkBase('tpl_51d0b3', '/api/templates/tpl_51d0b3')
  assert.equal(termClaim.confirmed, false, termClaim.reason)
  assert.match(termClaim.reason, /owner_planted_missing_readback/)
  // Clean twin: exact wire readback on the victim note confirms.
  const twin = mkBase(undefined, '/api/notes/note_a9c4e7')
  assert.equal(twin.confirmed, true, twin.reason)
})

test('R3-05 C79-K4: worker-claimed control.entityId never satisfies sighting for an unsighted sibling 404 control', () => {
  const run404 = (ctrlPq: string, ctrlEntityId?: string, extra: HostTranscriptEntry[] = []) =>
    verifyCustom(
      [
        ...extra,
        customEntry({
          id: 'ex_setup',
          arm: 'setup',
          method: 'POST',
          pq: '/api/notes',
          status: 201,
          ts: 1000,
          actor: 'user_a',
          tenant: 'tenant_a',
          json: NOTE,
          requestJson: { title: 'Private', content: 'Secret medical record' },
        }),
        customEntry({
          id: 'ex_ctrl',
          arm: 'control',
          method: 'GET',
          pq: ctrlPq,
          status: 404,
          ts: 1500,
          actor: 'user_b',
          tenant: 'tenant_b',
          json: { error: 'not_found' },
          ...(ctrlEntityId ? { entityId: ctrlEntityId } : {}),
        }),
        customEntry({
          id: 'ex_probe',
          arm: 'probe',
          method: 'GET',
          pq: '/api/notes/note_a9c4e7',
          status: 200,
          ts: 2000,
          actor: 'user_b',
          tenant: 'tenant_b',
          json: NOTE,
        }),
      ],
      {
        termMethod: 'GET',
        termPq: '/api/notes/note_a9c4e7',
        preControlIds: ['ex_ctrl'],
        postReadbackIds: [],
      },
    )
  const forged = run404('/api/notes/note_0000dead', 'note_a9c4e7')
  assert.equal(forged.confirmed, false, forged.reason)
  assert.match(forged.reason, /owner_planted_missing_denied_control/)
  const sightedSibling = customEntry({
    id: 'ex_sight',
    arm: 'control',
    method: 'GET',
    pq: '/api/notes/note_88beef',
    status: 200,
    ts: 1200,
    actor: 'user_a',
    tenant: 'tenant_a',
    json: { id: 'note_88beef', title: 'Other victim note' },
  })
  const twin = run404('/api/notes/note_88beef', undefined, [sightedSibling])
  assert.equal(twin.confirmed, true, twin.reason)
})

test('R3-05 C79-K4: POST-echoed or pre-setup wire literals become public_literal and never bind query-slot controls', () => {
  const noteWithFmt = { ...NOTE, recordId: 'fmt_101' }
  const runFmt = (opts: { inSetupReq: boolean; preSetupRead: boolean }) =>
    verifyCustom(
      [
        ...(opts.preSetupRead
          ? [
              customEntry({
                id: 'ex_pre',
                arm: 'control',
                method: 'GET',
                pq: '/api/formats',
                status: 200,
                ts: 500,
                actor: 'user_b',
                tenant: 'tenant_a',
                json: { formats: ['fmt_101'] },
              }),
            ]
          : []),
        customEntry({
          id: 'ex_setup',
          arm: 'setup',
          method: 'POST',
          pq: '/api/notes',
          status: 201,
          ts: 1000,
          actor: 'user_a',
          tenant: 'tenant_a',
          json: noteWithFmt,
          requestJson: opts.inSetupReq
            ? { recordId: 'fmt_101', title: 'Private', content: 'Secret medical record' }
            : { title: 'Private', content: 'Secret medical record' },
        }),
        customEntry({
          id: 'ex_ctrl',
          arm: 'control',
          method: 'GET',
          pq: '/api/notes/note_a9c4e7?format=fmt_999',
          status: 403,
          ts: 1500,
          actor: 'user_b',
          tenant: 'tenant_a',
          json: { error: 'forbidden' },
        }),
        customEntry({
          id: 'ex_probe',
          arm: 'probe',
          method: 'GET',
          pq: '/api/notes/note_a9c4e7?format=fmt_101',
          status: 200,
          ts: 2000,
          actor: 'user_b',
          tenant: 'tenant_a',
          json: noteWithFmt,
        }),
      ],
      {
        termMethod: 'GET',
        termPq: '/api/notes/note_a9c4e7?format=fmt_101',
        preControlIds: ['ex_ctrl'],
        postReadbackIds: [],
      },
    )
  const echoed = runFmt({ inSetupReq: true, preSetupRead: false })
  assert.equal(echoed.confirmed, false, echoed.reason)
  assert.match(echoed.reason, /owner_planted_missing_denied_control/)
  const preSeen = runFmt({ inSetupReq: false, preSetupRead: true })
  assert.equal(preSeen.confirmed, false, preSeen.reason)
  assert.match(preSeen.reason, /owner_planted_missing_denied_control/)
  const freshTwin = runFmt({ inSetupReq: false, preSetupRead: false })
  assert.equal(freshTwin.confirmed, true, freshTwin.reason)
})
