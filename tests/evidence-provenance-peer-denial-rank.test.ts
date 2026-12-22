/**
 * C60-C6BA79EDA0: `isBoundPeerDenial` credits a denied peer only when that peer ranks at least as the probe principal
 * (`comparePrivilege` equal or above). A lower-ranked peer's denial is a role gate the probe may legitimately pass; a
 * missing, incomparable or transcript-contradicted rank fails closed. Every rejecting control has a clean twin that
 * differs only in rank. Parity pin: `tests/parity/corpus/r305-c60-c6ba79eda0-peer-denial-rank-fp.json`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { isBoundPeerDenial } from '../src/server/evidence-provenance.ts'
import type { HostAttestedTier } from '../src/server/kernel/ir/oracle-invariants-types.ts'
import type { ImpactStep, RoleName } from '../src/server/oracle-invariants.ts'

type Actor = ImpactStep['actor']

const actor = (handle: string, role: RoleName | null, attestedTier?: HostAttestedTier): Actor => ({
  handle,
  role,
  tenant: 'tenant-one',
  auth: 'bearer',
  sameSite: null,
  ...(attestedTier ? { attestedTier } : {}),
})

const step = (id: string, arm: 'control' | 'probe', who: Actor, status: number): ImpactStep => ({
  id,
  arm,
  method: 'GET',
  pathAndQuery: '/api/keys',
  status,
  actor: who,
  requestHeaders: { authorization: `Bearer ${who.handle ?? 'anon'}-token` },
})

const tier = (label: string, n: number): HostAttestedTier => ({
  ladder: 'app-roles',
  label,
  tier: n,
})

/** Control `who` denied (403) the probe principal's exact read, then `probeActor`'s 200 on it. */
function denied(who: Actor, probeActor: Actor, extra: readonly ImpactStep[] = []): boolean {
  const control = step('ctl', 'control', who, 403)
  const probe = step('prb', 'probe', probeActor, 200)
  return isBoundPeerDenial(control, probe, [control, ...extra, probe])
}

describe('isBoundPeerDenial: privilege order of the denied peer', () => {
  it('credits a same-rank peer denial (clean twin)', () => {
    assert.equal(denied(actor('member_b', 'member'), actor('member_a', 'member')), true)
  })

  it('credits a higher-rank peer denial of a lower-rank probe (clean twin)', () => {
    assert.equal(denied(actor('admin_b', 'admin'), actor('viewer_a', 'viewer')), true)
  })

  it('rejects a lower-ranked peer denial: an admin passing the gate a viewer hits is no boundary', () => {
    assert.equal(denied(actor('viewer_b', 'viewer'), actor('admin_a', 'admin')), false)
    assert.equal(denied(actor('member_b', 'member'), actor('owner_a', 'owner')), false)
  })

  it('fails closed when either rank is missing', () => {
    assert.equal(denied(actor('peer_b', null), actor('member_a', 'member')), false)
    assert.equal(denied(actor('member_b', 'member'), actor('peer_a', null)), false)
    assert.equal(denied(actor('peer_b', null), actor('peer_a', null)), false)
  })

  it('orders attested custom tiers on one shared ladder only', () => {
    assert.equal(
      denied(actor('b', null, tier('editor', 2)), actor('a', null, tier('editor', 2))),
      true,
    )
    assert.equal(
      denied(actor('b', null, tier('lead', 3)), actor('a', null, tier('editor', 2))),
      true,
    )
    assert.equal(
      denied(actor('b', null, tier('reader', 1)), actor('a', null, tier('editor', 2))),
      false,
    )
    // An attested tier on one side only, or on different ladders, is incomparable (builtin roles never stand in).
    assert.equal(denied(actor('b', 'owner', tier('lead', 3)), actor('a', 'member')), false)
    const other: HostAttestedTier = { ladder: 'other-app', label: 'lead', tier: 9 }
    assert.equal(denied(actor('b', null, other), actor('a', null, tier('editor', 2))), false)
  })

  it('fails closed when the transcript contradicts the attested ladder', () => {
    const peer = actor('b', null, tier('lead', 3))
    const probeActor = actor('a', null, tier('editor', 2))
    // The same label `lead` is attested at two tiers elsewhere in the cited steps.
    const contradiction = step('ctx', 'control', actor('c', null, tier('lead', 1)), 200)
    assert.equal(denied(peer, probeActor, [contradiction]), false)
    // Clean twin: a consistent extra attestation keeps the peer denial.
    const consistent = step('ctx', 'control', actor('c', null, tier('lead', 3)), 200)
    assert.equal(denied(peer, probeActor, [consistent]), true)
  })
})
