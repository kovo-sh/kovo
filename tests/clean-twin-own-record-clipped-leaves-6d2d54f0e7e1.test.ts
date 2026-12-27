// @kernel @fixes kernel-r305-harden-w4-k-json-f1a5c171729e-p0-43911dc22f
/**
 * R3-05 closed loop: an own-tenant or self-read veto over a JSON walk that ran past its budget holds unless a foreign
 * value was seen, so a principal reading its own tenant-local record never confirms as `cross_tenant_read` (mutator family
 * `r305_cg_own_record_clipped_leaves`). The other counter-evidence readers of the same leaves fail closed the same way.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  R305_CG_FACTORIES,
  R305_CG_KEY,
  R305_CG_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-cg-own-record-clipped-leaves-6d2d54f0e7e1.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { leaves, victimWrittenValues } from '../src/server/proof-kernel/owner-binding.ts'
import {
  crossTenantReadBindsVictimRecord,
  isTenantWideValue,
  probeOwnsServedRecord,
  responseScopedToOwnTenant,
} from '../src/server/proof-kernel/publicness.ts'

const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
const VARIANTS = R305_CG_VARIANTS.serveOwnRecordPastWalk
const nested = (levels: number): object => (levels === 0 ? {} : { child: nested(levels - 1) })
const PAST_WALK = { depth: nested(20), nodes: Array.from({ length: 4200 }, () => 0) }

const step = (
  id: string,
  handle: string,
  tenant: string,
  json: unknown,
  over = {},
): ImpactStep => ({
  id,
  arm: 'control',
  method: 'GET',
  route: '/api/records/42',
  pathAndQuery: '/api/records/42',
  status: 200,
  actor: { handle, role: 'member', tenant, auth: 'bearer', sameSite: null },
  json,
  body: JSON.stringify(json),
  requestHeaders: {},
  responseHeaders: { 'content-type': 'application/json' },
  ...over,
})
const victimRead = step('ctl', 'owner_a', 'tenant-a', { title: 'Plan', tenant_id: 'tenant-a' })
const probeOf = (json: unknown): ImpactStep =>
  step('prb', 'member_b', 'tenant-b', json, { arm: 'probe' })

test('the pins: an own record past the walk rejects, a foreign one the walk saw confirms', () => {
  const at = (side: string): CorpusCase =>
    corpus.find(c => c.id === `own-record-veto-clipped-leaves-6d2d54f0e7e1-${side}`)!
  assert.equal(replayCase(at('fp')).confirmed, false)
  assert.equal(replayCase(at('tp')).confirmed, true)
})

test('Family CG: every confirming cross-tenant read rejects once it serves the own record past the walk', () => {
  const seeds = corpus.filter(
    c => c.side === 'tp' && c.proofReceipt?.vulnClass === 'cross_tenant_read',
  )
  for (const variant of VARIANTS) {
    const mutate = R305_CG_FACTORIES.serveOwnRecordPastWalk(variant)
    let applied = 0
    for (const c of seeds) {
      if (!replayCase(c).confirmed) continue
      const r = mutate({ kind: 'oracle_input', oracle: 'cross_tenant_read_receipt', input: c })
      if (!r.applied || r.mutated.kind !== 'oracle_input') continue
      applied += 1
      const mutant = r.mutated.input as CorpusCase
      assert.equal(replayCase(mutant).confirmed, false, `${c.id} ${variant}`)
      assert.ok(mutant.exchanges.some(e => e.body?.includes(R305_CG_KEY)))
      assert.equal(mutate(r.mutated).applied, false, 'never mutates twice')
    }
    assert.ok(applied > 0, `${variant} applies`)
  }
})

for (const variant of VARIANTS) {
  const pad = PAST_WALK[variant]

  test(`${variant}: both ownership vetoes hold past the walk and lift on a foreign value it saw`, () => {
    const own = probeOf({ note: 'x', pad, owner: 'member_b', tenant_id: 'tenant-b' })
    assert.equal(leaves(own.json).kind, 'exhausted')
    assert.equal(responseScopedToOwnTenant(own, [victimRead, own]), true)
    assert.equal(probeOwnsServedRecord(own, [victimRead, own]), true)
    const foreign = probeOf({ title: 'Plan', tenant_id: 'tenant-a', pad })
    assert.equal(responseScopedToOwnTenant(foreign, [victimRead, foreign]), false)
    assert.equal(probeOwnsServedRecord(foreign, [victimRead, foreign]), false)
    // A whole walk that never names the principal still proves no ownership.
    const unnamed = probeOf({ note: 'x' })
    assert.equal(responseScopedToOwnTenant(unnamed, [victimRead, unnamed]), false)
    assert.equal(probeOwnsServedRecord(unnamed, [victimRead, unnamed]), false)
  })

  test(`${variant}: a value a clipped peer read may also hold is neither victim-only nor private`, () => {
    const probe = probeOf({ title: 'Plan' })
    const peer = (json: unknown): ImpactStep => step('peer', 'viewer_b', 'tenant-b', json)
    const binds = (p: ImpactStep): boolean =>
      crossTenantReadBindsVictimRecord(probe, { steps: [victimRead, p, probe], objectScoped: true })
        .bound
    assert.equal(binds(peer({ pad, title: 'Plan' })), false)
    assert.equal(binds(peer({ note: 'x' })), true)
    assert.equal(isTenantWideValue(probe, [peer({ pad, title: 'Plan' }), probe])('Plan'), true)
    assert.equal(isTenantWideValue(probe, [peer({ note: 'x' }), probe])('Plan'), false)
  })

  test(`${variant}: a victim-written value is not fresh once an earlier read ran past the walk`, () => {
    const probe = probeOf({ title: 'Plan-7731' })
    const write = step(
      'w',
      'owner_a',
      'tenant-a',
      { ok: true },
      {
        method: 'POST',
        requestJson: { title: 'Plan-7731' },
      },
    )
    const written = (earlier: unknown): number =>
      victimWrittenValues({
        probe,
        steps: [step('r0', 'owner_a', 'tenant-a', earlier), write, probe],
        isVictim: a => a.tenant === 'tenant-a',
        isWrite: s => s.method === 'POST',
        isUnread: () => false,
      }).size
    assert.equal(written({ pad, title: 'Plan-7731' }), 0)
    assert.equal(written({ note: 'x' }), 1)
  })
}
