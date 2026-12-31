/**
 * A capsule as the deleted `role_defining_mutation` arm of the wire RBAC core recorded it. No live capture writes the claim
 * any more, so a round sealed under the live claim gets the recorded members put back.
 */
import assert from 'node:assert/strict'
import type { KernelInputSnapshotV1 } from '../../src/server/verify/replay/kernel-input-snapshot.ts'

/** The exchange ids the recorded claim cites. */
export interface RetiredRoleArms {
  readonly assigned: string
  readonly refused: string
  readonly unlocked: string
  readonly superior: string
}

export function asRetiredRoleMutation(
  live: KernelInputSnapshotV1,
  arms: RetiredRoleArms,
  subject: { readonly principal: string; readonly id: string },
  confirmed: boolean,
): KernelInputSnapshotV1 {
  assert.ok('authzCore' in live && live.authzCore?.family === 'wire_rbac')
  const code = confirmed ? null : 'wire_rbac_capability_unlock_unproven'
  const reason = code ?? 'role_defining_mutation'
  return {
    ...live,
    outcome: confirmed ? 'confirmed' : 'rejected',
    reasonCode: code,
    verdict: { confirmed, reasonCode: code, rejectedBy: code, reason },
    claims: {
      ...live.claims,
      controls: [arms.assigned, arms.refused, arms.unlocked, arms.superior],
    },
    canaries: [],
    authzCore: {
      ...live.authzCore,
      claim: {
        kind: 'role_defining_mutation',
        roles: { member: 'member', superior: 'owner' },
        subject,
        ...arms,
      },
    },
  }
}
