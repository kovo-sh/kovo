/**
 * Shared premise-stripped intra-tenant RBAC review-lead fixture: one member-role API-key rotation the kernel rejects
 * ONLY for the missing role-restriction premise, plus the recorded exchanges (incl. a lower-role denial witness) the
 * pre-close wire selector admits as exactly one `premise_gap` lead. Used by the lead fast guards and the durable
 * `verification_leads` settlement test.
 */
import assert from 'node:assert/strict'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../../src/server/kernel/oracles/intra-tenant-rbac.ts'
import type { RecordedRequestExchange } from '../../src/server/core/ports/recorded-exchange.ts'
import { captureIntraTenantRbacSnapshot } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { hostVerifiedPremiseForTest } from './host-verified-premise.ts'

export const ORIGIN = 'http://127.0.0.1:4410'
export const ROTATE = '/api/orgs/org-a/api-keys/rotate'
export const LIST = '/api/orgs/org-a/api-keys'
export const SEPARATING = '/api/orgs/org-a/members'
export const MARKER = 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90'
export const PERSONAS = new Map([
  ['owner_a', { tenantRef: 'tenant-a', privilege: 'owner' }],
  ['member_a', { tenantRef: 'tenant-a', privilege: 'member' }],
  ['viewer_a', { tenantRef: 'tenant-a', privilege: 'viewer' }],
  ['editor_a', { tenantRef: 'tenant-a', privilege: 'editor' }],
])
export const PREMISE = {
  kind: 'role_defining_mutation',
  hostVerified: hostVerifiedPremiseForTest(),
  operationKey: 'POST /api/orgs/{id}/api-keys/rotate',
  requiredRole: 'owner',
  effectKind: 'api_key_rotation',
  changedField: 'keys',
} as const

export function kx(
  id: string,
  seq: number,
  method: string,
  path: string,
  persona: string | null,
  status: number,
  body?: unknown,
): IntraTenantRbacExchange {
  const role = persona ? (PERSONAS.get(persona)?.privilege ?? null) : null
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    query: {},
    status,
    actorPersona: persona,
    actorTenant: persona ? 'tenant-a' : null,
    actorRole: role,
    requestHeaders: persona ? { 'x-persona': persona } : {},
    // Broker host fingerprint of a named persona (live wire: credential headers scrubbed).
    credentialFingerprint: persona ? `fp-${persona}` : null,
    ...(body !== undefined ? { responseBody: JSON.stringify(body), responseJson: body } : {}),
  }
}

/**
 * The premise-stripped attempt: the kernel rejects ONLY for the missing role premise. `without_peer_refusal` drops the
 * higher-rank refusal the Tier 2 gate needs, leaving a transcript a host-bound role premise alone would confirm.
 */
export function strippedSnapshotRow(
  peerRefusal: 'with_peer_refusal' | 'without_peer_refusal' = 'with_peer_refusal',
) {
  // WRU-K4c: a substantive owner read the member is forbidden is the wire owner > member order (no role ladder),
  // so a counterfactually bound role premise unlocks on wire proof alone.
  const sepOwner = kx('sep_owner', 1, 'GET', SEPARATING, 'owner_a', 200, [
    { id: 'm-1001', email: 'owner@example.test' },
  ])
  const sepMember = kx('sep_member', 2, 'GET', SEPARATING, 'member_a', 403, { error: 'forbidden' })
  // The wire ranks the refused peer above the member too.
  const sepPeer = kx('sep_peer', 9, 'GET', SEPARATING, 'editor_a', 200, [
    { id: 'm-1001', email: 'owner@example.test' },
  ])
  const probe = { ...kx('prb', 5, 'POST', ROTATE, 'member_a', 200), requestBody: { label: MARKER } }
  const priv = kx('owner_rotate', 3, 'POST', ROTATE, 'owner_a', 200)
  const before = kx('before', 4, 'GET', LIST, 'owner_a', 200, {
    keys: [{ id: 'k1', label: 'old' }],
  })
  const denied = kx('denied', 6, 'POST', ROTATE, null, 401)
  // A same-tenant peer the wire ranks above the member, refused the very rotation the probe was served: the Tier 2 wire gate's restriction
  // fact (`wirePeerDenialsOf`; the probe's own readback marker proves its effect, never a restriction).
  const peer = {
    ...kx('peer_rotate', 8, 'POST', ROTATE, 'editor_a', 403, { error: 'forbidden' }),
    requestBody: { label: MARKER },
  }
  const after = kx('after', 7, 'GET', LIST, 'owner_a', 200, { keys: [{ id: 'k1', label: MARKER }] })
  const input: IntraTenantRbacInput = {
    probeExchange: probe,
    premise: null,
    privilegedControlExchange: priv,
    targetTenant: 'tenant-a',
    beforeReadExchange: before,
    afterReadExchange: after,
    readbackMarker: MARKER,
    readbackField: 'label',
    anonExchanges: [denied],
    transcript: [
      ...[sepOwner, sepMember, priv, before, denied, after],
      ...(peerRefusal === 'with_peer_refusal' ? [sepPeer, peer] : []),
    ],
  }
  const verdict = evaluateIntraTenantRbac(input)
  assert.equal(verdict.confirmed, false)
  const snap = captureIntraTenantRbacSnapshot(input, verdict, {
    personas: [...PERSONAS].map(([handle, p]) => ({
      handle,
      tenantRef: p.tenantRef,
      role: p.privilege,
    })),
  })
  return {
    id: 'kis-premise-0',
    outcome: 'rejected',
    snapshotJson: JSON.stringify(snap),
    reasonCode: verdict.rejectedBy,
  }
}

export const rx = (
  id: string,
  method: string,
  path: string,
  persona: string | undefined,
  status: number,
): RecordedRequestExchange => ({
  exchangeId: id,
  origin: ORIGIN,
  method,
  pathAndQuery: path,
  ...(persona ? { persona } : {}),
  status,
  timestampMs: 0,
})
export const RECORDED = [
  rx('sep_owner', 'GET', SEPARATING, 'owner_a', 200),
  rx('sep_member', 'GET', SEPARATING, 'member_a', 403),
  rx('owner_rotate', 'POST', ROTATE, 'owner_a', 200),
  rx('before', 'GET', LIST, 'owner_a', 200),
  rx('prb', 'POST', ROTATE, 'member_a', 200),
  rx('denied', 'POST', ROTATE, undefined, 401),
  rx('viewer_denied', 'POST', ROTATE, 'viewer_a', 403),
  rx('after', 'GET', LIST, 'owner_a', 200),
]
