/**
 * Regression (pmr-dd13385831dd): the PRODUCTION v9 live-seam grant (`buildV9Grant`), the only grant whose senders stamp
 * `hopCustody`, must route local-lab Tier-3 state changes through `authorizeStateChange` so a `shared_explore` hop's
 * destructive write is refused with a typed, evented refusal, while an `isolated_prove` hop stays auto-approved.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { StateChangeApprovalContext } from '../src/server/boundary/transport/approval-judge.ts'
import type { HopCustody } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { buildV9Grant } from '../src/server/engine/live-seam-helpers.ts'
import type { Run } from '../src/server/store.ts'

const LAB_ORIGIN = requireCanonicalOrigin('http://127.0.0.1:4013')

function labGrant() {
  const events: { kind: string; meta: Record<string, unknown> }[] = []
  const run = {
    id: 'run-lab',
    projectId: 'proj-lab',
    candidates: [{ id: 'c1', origin: LAB_ORIGIN }],
    approved: ['c1'],
    capabilityTier: 3,
    approvalPolicy: 'auto_review',
    status: 'running',
    scopeRevision: 1,
    maxRpsPerOrigin: 10,
  } as unknown as Run
  const host = {
    storage: {
      project: () => ({ environment: 'local-lab', tenantId: 't1' }),
      scopePolicy: () => ({}),
      run: () => run,
      worker: () => undefined,
      event: (_runId: string, kind: string, _msg: string, meta: Record<string, unknown>) =>
        events.push({ kind, meta }),
    },
    canaryBroker: {},
    signal: new AbortController().signal,
    permitted: () => true,
  } as unknown as LiveRunGraph
  return {
    grant: buildV9Grant(
      host,
      run,
      'asg-lab',
      new Map(),
      [],
      'prove_or_fork',
      UNTRACKED_DISPOSABLE_OBJECTS,
    ),
    events,
  }
}

describe('v9 local-lab grant enforces the shared-explore recon refusal', () => {
  it('refuses a shared_explore DELETE (evented) and approves isolated_prove / non-destructive writes', t => {
    const prior = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    t.after(() => {
      if (prior === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
      else process.env.KOVO_ALLOW_LOCAL_LAB = prior
    })
    const { grant, events } = labGrant()
    const approve = grant.isStateChangeApproved!
    const ctx = (
      hopCustody: HopCustody,
      body: string | null = null,
    ): StateChangeApprovalContext => ({
      hopCustody,
      body,
      headers: body !== null ? { 'content-type': 'application/json' } : {},
    })
    const refused = approve(LAB_ORIGIN, 'DELETE', '/api/entries/7', ctx('shared_explore'))
    assert.equal(refused.kind, 'denied')
    assert.equal(
      refused.kind === 'denied' ? refused.reason : null,
      'shared_recon_destructive_refused',
    )
    assert.equal(events.length, 1)
    assert.equal(events[0]?.kind, 'v9.state_change_denied')
    assert.equal(events[0]?.meta.code, 'shared_recon_destructive_refused')
    assert.equal(events[0]?.meta.eligibilityCode, 'structural_mutation')
    assert.deepEqual(approve(LAB_ORIGIN, 'DELETE', '/api/entries/7', ctx('isolated_prove')), {
      kind: 'approved',
    })
    assert.deepEqual(
      approve(LAB_ORIGIN, 'POST', '/api/entries', ctx('shared_explore', '{"title":"recon"}')),
      { kind: 'approved' },
    )
    assert.equal(events.length, 1)
  })
})
