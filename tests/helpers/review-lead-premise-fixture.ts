/**
 * Shared open-policy role review-lead fixture: one member-role API-key rotation nothing refused the member, sealed as the
 * live round seals it (a non-codec `effect_policy_open` capsule), plus the recorded exchanges (incl. a lower-role denial
 * witness) the pre-close wire selector admits as exactly one `premise_gap` lead. Used by the lead fast guards and the durable
 * `verification_leads` settlement test.
 */
import type { IntraTenantRbacExchange } from '../../src/server/kernel/index.ts'
import type { RecordedRequestExchange } from '../../src/server/core/ports/recorded-exchange.ts'
import { EFFECT_POLICY_OPEN } from '../../src/server/core/ports/reject-reason-codes.ts'
import {
  type KernelInputSnapshotV1,
  kisFactOf,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureHostGapSnapshot } from '../../src/server/verify/replay/kis-host-gap-capsule.ts'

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
 * The open-policy attempt: the wire shows the effect and no refusal of the prober. `without_peer_refusal` drops the
 * higher-rank refusal the Tier 2 gate needs.
 */
export function strippedSnapshotRow(
  peerRefusal: 'with_peer_refusal' | 'without_peer_refusal' = 'with_peer_refusal',
) {
  // A substantive owner read the member is forbidden is the wire owner > member order (no role ladder).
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
  const round = [
    ...[sepOwner, sepMember, priv, before, probe, denied, after],
    ...(peerRefusal === 'with_peer_refusal' ? [peer, sepPeer] : []),
  ]
  const snap = captureHostGapSnapshot(
    {
      oracle: 'access_control',
      reasonCode: EFFECT_POLICY_OPEN,
      reason: 'the target served the lower-role probe and never refused it',
      missingFact: null,
      facts: round.map(kisFactOf),
      claims: {
        probe: probe.exchangeId,
        privilegedControl: priv.exchangeId,
        before: before.exchangeId,
        after: after.exchangeId,
        anonControls: [denied.exchangeId],
        controls: [],
        transcript: round.map(e => e.exchangeId),
        targetTenant: 'tenant-a',
        readbackMarker: MARKER,
        readbackField: 'label',
      },
      canaries: [],
    },
    {
      personas: [...PERSONAS].map(([handle, p]) => ({
        handle,
        tenantRef: p.tenantRef,
        role: p.privilege,
      })),
    },
  )
  return {
    id: 'kis-premise-0',
    outcome: 'rejected',
    snapshotJson: JSON.stringify(snap),
    reasonCode: snap.reasonCode,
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

/** The same round rejected under another reject code by a kernel that keeps no replayable input. */
export function rejectedAs(s: KernelInputSnapshotV1, reasonCode: string): KernelInputSnapshotV1 {
  const verdict = { ...s.verdict, reasonCode, rejectedBy: reasonCode }
  return { ...s, custody: 'kernel_direct', reasonCode, verdict } as KernelInputSnapshotV1
}

/** SYNTHETIC: the same round as a kernel capsule that confirmed it (a sealed rejection is never a confirmation). */
export function confirmedOf({
  custody: _rejected,
  ...s
}: KernelInputSnapshotV1): KernelInputSnapshotV1 {
  const verdict = { ...s.verdict, confirmed: true, reasonCode: null, rejectedBy: null }
  return { ...s, outcome: 'confirmed', reasonCode: null, verdict }
}
