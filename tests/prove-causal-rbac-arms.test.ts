/**
 * Rung-1 (<5s, `$0`, loopback-free) pins for the fresh-proof peer retarget: `retargetPeerTenancy` retargets a pivoting
 * rejection only on bound peer owner custody; the fresh proof input fixes the tenancy oracle + mode for both rounds and
 * never chains from a tenancy proof.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { freshPeerTenancyProofOf } from '../src/server/verify/coding-prove/oracles/intra-tenant-rbac/tenant-wide.variant.ts'
import {
  type ProveRbacSettlementResult,
  rbacRoundResultOf,
  retargetPeerTenancy,
} from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import type { RolePremisePeerPivot } from '../src/server/verify/coding-prove/prove-round-state.ts'

const SETTINGS = '/api/projects/prj-owner-77/settings'

describe('C93 M4 fresh-proof peer tenancy retarget', () => {
  const pivot: RolePremisePeerPivot = {
    route: 'cross_tenant_write',
    mode: 'write',
    peers: ['alice'],
  }
  /** An open-policy verdict carrying `peerPivot` as its typed gap fact. */
  const gap = (peerPivot: RolePremisePeerPivot | null): ProveRbacSettlementResult => ({
    confirmed: false,
    pathTemplate: SETTINGS,
    failedStage: 'effect_policy_open',
    reasonCode: 'effect_policy_open',
    hint: 'gap',
    facts: {
      kind: 'role_premise_gap',
      probeMethod: 'PUT',
      probeIsReadOperation: false,
      probePath: SETTINGS,
      probePersona: 'alice',
      probeServed: true,
      denialWitnessCount: 1,
      writeDenialWitnesses: 0,
      writeDenialRoutes: [],
      peerPivot,
      crossTenantPivot: null,
      wireEffectSealed: false,
    },
  })
  const rejected = gap(null)
  const names: string[] = []
  const count = (n: string) => void names.push(n)

  it('bound peer owner custody (the peer owns the victim canary): retarget_peer_tenancy', () => {
    const verdict = gap(pivot)
    const outcome = retargetPeerTenancy(
      verdict,
      [{ kind: 'victimCanary', ownerPersona: 'alice' as never }],
      count,
    )
    assert.equal(outcome.kind, 'retarget_peer_tenancy')
    const result = rbacRoundResultOf(outcome)
    assert.deepEqual(result.peerRetarget, {
      route: 'cross_tenant_write',
      mode: 'write',
      peerOwner: 'alice',
    })
    // The round's own verdict is never re-judged: it stands exactly as the RBAC kernel settled it.
    assert.deepEqual(
      { ...result, peerRetarget: undefined },
      { ...verdict, peerRetarget: undefined },
    )
    assert.ok(names.includes('coding_prove.rbac.peer_tenancy_retarget_planned'))
  })

  it('clean twins: no pivot, an unowned / mutation-only mint, or a non-peer owner never retarget', () => {
    const cases = [
      { pivot: null, mints: [{ kind: 'victimCanary' as const, ownerPersona: 'alice' as never }] },
      { pivot, mints: [{ kind: 'victimCanary' as const }] },
      { pivot, mints: [{ kind: 'mutationCanary' as const, ownerPersona: 'alice' as never }] },
      { pivot, mints: [{ kind: 'victimCanary' as const, ownerPersona: 'carol' as never }] },
    ]
    for (const c of cases) {
      const outcome = retargetPeerTenancy(gap(c.pivot), c.mints, count)
      assert.equal(outcome.kind, 'settled')
      assert.equal(rbacRoundResultOf(outcome).peerRetarget, undefined)
    }
    const confirmed: ProveRbacSettlementResult = {
      ...gap(pivot),
      confirmed: true,
      reasonCode: 'kernel_confirmed',
      receipt: { decidingExchangeId: 'x1' },
    }
    assert.equal(retargetPeerTenancy(confirmed, cases[0]!.mints, count).kind, 'settled')
  })

  it('the fresh proof fixes the tenancy oracle + mode for both rounds and never chains', () => {
    const r1 = {
      ...rejected,
      peerRetarget: { route: 'cross_tenant_read', mode: 'read' as const, peerOwner: 'alice' },
    }
    const called = {
      oracle: 'intra_tenant_rbac',
      script: 'user.fetch(...)',
      mode: 'write',
      rolePremise: { kind: 'x' },
    }
    const fresh = freshPeerTenancyProofOf(called, r1, count)
    assert.deepEqual(fresh, {
      oracle: 'cross_tenant_read',
      script: 'user.fetch(...)',
      mode: 'read',
    })
    assert.ok(names.includes('coding_prove.rbac.peer_tenancy_retargeted'))
    // A tenancy proof never retargets again; a confirmed / un-pivoted round never retargets.
    assert.equal(
      freshPeerTenancyProofOf({ ...called, oracle: 'cross_tenant_read' }, r1, count),
      null,
    )
    assert.equal(freshPeerTenancyProofOf(called, rejected, count), null)
  })
})
