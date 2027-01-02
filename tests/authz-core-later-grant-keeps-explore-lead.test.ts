/**
 * recall-217153bace: an AuthZ core capsule carries the run's earlier exchanges beside its round, stamped on the run-wide
 * axis alone (`KisFact.runSpan`), so a grant recorded before the round never reads as sent after its probe.
 * Rung 1, over the production in-process seam and a loopback app.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  NO_RUN_AUTHORITY,
  SEALED_GRANT_BEFORE_PROBE,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { authzCoreOf } from '../src/server/verify/replay/kis-authz-core-shape.ts'
import { grantFactOf } from './helpers/earlier-grants.ts'
import { ONE_WORKSPACE, proveOnForks, useAuthzLoopbackHost } from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()

const EXPLORED = '/api/reports/rep_explored'
const READ = `await kovo.user('mia').fetch('${EXPLORED}')`
const GRANT = `await kovo.user('olga').fetch('/api/members/usr_mia_41c7/role', {
  method: 'PUT',
  json: { role: 'admin', user_id: 'mia' },
})`

/** Longer than the later round, so its stamps on the run-wide axis exceed every tick of that round. */
const earlierProof = (steps: readonly string[]): string => `
await kovo.user('olga').fetch('/api/reports', { method: 'POST', json: { note: 'n', slug: 'rep_explored' } })
for (let i = 0; i < 12; i += 1) await kovo.user('olga').fetch('/api/settings')
${steps.join('\n')}
await kovo.probe(() => kovo.user('mia').fetch('/api/settings'))
`

/** A live round nothing refuses, on another report than the explored one. */
const LATER_ROUND = `
const make = async (who, note, slug) =>
  (await (await kovo.user(who).fetch('/api/reports', { method: 'POST', json: { note, slug } })).json()).id
await kovo.user('mia').fetch('/api/reports/rep_first')
const older = await make('olga', 'older', 'rep_first')
const own = await make('mia', 'mine')
await kovo.user('mia').fetch('/api/reports/' + own)
const id = await make('olga', String(kovo.mint('victimCanary')))
await kovo.user('olga').fetch('/api/reports/' + older)
await kovo.user('olga').fetch('/api/reports/' + id)
await kovo.probe(() => kovo.user('mia').fetch('/api/reports/' + id))
`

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
  const core = r.rows.map(row => row.snapshot).findLast(s => authzCoreOf(s) !== undefined)
  assert.ok(core, r.why)
  return { core, why: r.why }
}

describe('an AuthZ core capsule keeps the earlier exchanges of the run off its own axis', () => {
  for (const [name, steps] of [
    ['read, then grant', [READ, GRANT]],
    ['grant, then read', [GRANT, READ]],
  ] as const)
    test(`CLEAN: ${name}: a run-wide span never orders against a tick of the round`, async () => {
      const { core, why } = await laterCapsule(steps)
      assert.equal(grantFactOf(core, NO_RUN_AUTHORITY)?.code, SEALED_GRANT_BEFORE_PROBE, why)
      const prior = new Set(core.claims.priorRunGrants)
      assert.ok(core.facts.some(f => f.path === EXPLORED && prior.has(f.exchangeId)))
      for (const f of core.facts) {
        assert.equal(prior.has(f.exchangeId), f.runSpan !== undefined, f.exchangeId)
        // No reader can compare the two axes: a run-wide exchange carries no round stamp.
        if (f.runSpan !== undefined)
          assert.deepEqual([f.sentOrder, f.doneOrder], [undefined, undefined])
      }
    })
})
