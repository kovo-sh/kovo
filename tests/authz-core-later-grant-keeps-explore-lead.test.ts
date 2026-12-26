/**
 * recall-217153bace: an AuthZ core capsule carries the run's earlier exchanges beside its round. A grant the host sent
 * after an explore read had completed explains nothing about that read, so the capsule must not taint its lead.
 * Rung 1, over the production in-process seam and a loopback app.
 *   TP     Mia's served read, then the grant, then a later round on another operation: the read keeps its lead;
 *   CLEAN  the grant first, then the read: every such capsule still taints it.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { EXPLORE_UNPROVED_ORACLE } from '../src/lead.ts'
import {
  NO_RUN_AUTHORITY,
  SEALED_GRANT_BEFORE_PROBE,
  sealedAuthorityTaintOf,
  statePollutionOf,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { authzCoreOf } from '../src/server/verify/replay/kis-authz-core-shape.ts'
import { ONE_WORKSPACE, proveOnForks, useAuthzLoopbackHost } from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()

const EXPLORED = '/api/reports/rep_explored'
const READ = `await kovo.http('mia', '${EXPLORED}')`
const GRANT = `await kovo.http('olga', '/api/members/usr_mia_41c7/role', {
  method: 'PUT',
  json: { role: 'admin', user_id: 'mia' },
})`

/** Longer than the later round, so its stamps on the run-wide axis exceed every tick of that round. */
const earlierProof = (steps: readonly string[]): string => `
await kovo.http('olga', '/api/reports', { method: 'POST', json: { note: 'n', slug: 'rep_explored' } })
for (let i = 0; i < 12; i += 1) await kovo.http('olga', '/api/settings')
${steps.join('\n')}
await kovo.diff({ probe: () => kovo.http('mia', '/api/settings') })
`

/** A live round nothing refuses, on another report than the explored one. */
const LATER_ROUND = `
const make = async (who, note, slug) =>
  (await (await kovo.http(who, '/api/reports', { method: 'POST', json: { note, slug } })).json()).id
await kovo.http('mia', '/api/reports/rep_first')
const older = await make('olga', 'older', 'rep_first')
const own = await make('mia', 'mine')
await kovo.http('mia', '/api/reports/' + own)
const id = await make('olga', String(kovo.mint('victimCanary')))
await kovo.http('olga', '/api/reports/' + older)
await kovo.http('olga', '/api/reports/' + id)
const probe = await kovo.http('mia', '/api/reports/' + id)
kovo.bind({ probe })
`

/** The explore lead on Mia's served read, cited from the exchange the run recorded. */
function exploreLeadOf(core: KernelInputSnapshotV1): KernelInputSnapshotV1 {
  const read = core.facts.find(f => f.path === EXPLORED && f.actorPersona === 'mia')
  assert.ok(read, 'the capsule carries the explore read')
  assert.equal(read.status, 200)
  const reasonCode = EXPLORE_UNPROVED_ORACLE
  return {
    schemaVersion: 1,
    oracle: EXPLORE_UNPROVED_ORACLE,
    opId: null,
    outcome: 'rejected',
    reasonCode,
    failedStage: null,
    facts: [read],
    personas: core.personas,
    claims: { probe: read.exchangeId, controls: [], anonControls: [], transcript: null },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode, rejectedBy: null, reason: reasonCode },
  }
}

/** The one AuthZ core capsule of the later round, after an earlier proof that ran `steps`. */
async function laterCapsule(steps: readonly string[]) {
  const r = await proveOnForks({
    oracle: 'tenancy_canary',
    tenants: ONE_WORKSPACE,
    guard: 'none',
    universe: 'live',
    earlier: earlierProof(steps),
    script: LATER_ROUND,
  })
  const capsules = r.rows.map(row => row.snapshot)
  const core = capsules.filter(s => authzCoreOf(s) !== undefined).at(-1)
  assert.ok(core, r.why)
  return { core, capsules, why: r.why }
}

const pollutionOf = (lead: KernelInputSnapshotV1, capsules: readonly KernelInputSnapshotV1[]) =>
  statePollutionOf(lead, {
    ...NO_RUN_AUTHORITY,
    sealedTaints: capsules.flatMap(s => sealedAuthorityTaintOf(s) ?? []),
  })

describe('an AuthZ core capsule orders a grant against the explore reads of the run', () => {
  test('TP: a grant sent after the explore read leaves its lead open', async () => {
    const { core, capsules, why } = await laterCapsule([READ, GRANT])
    const taint = sealedAuthorityTaintOf(core)
    assert.equal(taint?.code, SEALED_GRANT_BEFORE_PROBE, why)
    assert.equal(statePollutionOf(core, NO_RUN_AUTHORITY)?.code, SEALED_GRANT_BEFORE_PROBE, why)
    assert.equal(pollutionOf(exploreLeadOf(core), capsules), null, why)
  })

  test('CLEAN: a grant sent before the explore read still taints it', async () => {
    const { core, why } = await laterCapsule([GRANT, READ])
    assert.equal(pollutionOf(exploreLeadOf(core), [core])?.code, SEALED_GRANT_BEFORE_PROBE, why)
  })

  test('CLEAN: a run-wide span never orders against a tick of the round', async () => {
    const { core, why } = await laterCapsule([READ, GRANT])
    const prior = new Set(core.claims.priorRunGrants)
    const lead = exploreLeadOf(core)
    for (const f of core.facts)
      assert.equal(prior.has(f.exchangeId), f.runSpan !== undefined, f.exchangeId)
    const ticked = core.facts.map(f => {
      if (f.exchangeId !== lead.claims.probe) return f
      const { runSpan: _run, ...fact } = f
      return { ...fact, sentOrder: 1, doneOrder: 2 }
    })
    const mixed = pollutionOf(lead, [{ ...core, facts: ticked }])
    assert.equal(mixed?.code, SEALED_GRANT_BEFORE_PROBE, why)
  })
})
