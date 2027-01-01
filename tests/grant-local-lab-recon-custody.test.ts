/**
 * Regression (pmr-0ad148844b37): the PRODUCTION v9 live-seam grant (`buildV9Grant`) must honour the host-stamped
 * `hopCustody` on a local-lab project. A shared explore/recon hop's destructive write (DELETE, structural JSON-RPC
 * delete) is refused and audited; an isolated prove round and a benign shared-explore create stay approved.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { runCommand } from '../src/domain.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { buildV9Grant } from '../src/server/engine/live-seam-helpers.ts'
import type { StateChangeDecision } from '../src/server/boundary/transport/request-admission.ts'
import { Store } from '../src/server/store.ts'
import { placeRun } from './helpers/place-run.ts'
import { placeWorker } from './helpers/place-worker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const LAB_ORIGIN = requireCanonicalOrigin('http://127.0.0.1:43117')

function labGrant(t: { after(fn: () => void): void }, origin = LAB_ORIGIN) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-v9-lab-custody-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = storage.createProject({
    requestId: randomUUID(),
    name: `Lab custody ${randomUUID().slice(0, 6)}`,
    seeds: [origin],
    environment: 'local-lab',
  })
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'v9 local-lab recon custody',
    sourceMode: 'public',
    capabilityTier: 3,
  } as Parameters<Store['createRun']>[0])
  storage.command(
    runCommand.parse({ requestId: randomUUID(), runId, action: 'discover', consent: true }),
  )
  const discovered = storage.run(runId)
  storage.command(
    runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'scope',
      assetIds: discovered.candidates.map(c => c.id),
      expectedScopeRevision: discovered.scopeRevision,
      consent: true,
    }),
  )
  placeRun(storage, runId, { phase: 'investigation', status: 'running' })
  const run = storage.run(runId)
  const created = storage.makeWorker(
    run,
    'investigation',
    run.candidates[0],
    'Lab worker',
    'Lab custody',
    {
      sourceOrigins: [origin],
    },
  )
  const worker = placeWorker(storage, created.id, { status: 'running', lease: randomUUID() })!
  const host = {
    storage,
    canaryBroker: {},
    signal: new AbortController().signal,
    permitted: () => true,
  } as unknown as LiveRunGraph
  const grant = buildV9Grant(
    host,
    storage.run(runId),
    worker.id,
    new Map(),
    [],
    'prove_or_fork',
    UNTRACKED_DISPOSABLE_OBJECTS,
  )
  assert.ok(grant.isStateChangeApproved)
  return { approve: grant.isStateChangeApproved, storage, runId }
}

const JSON_HEADERS = { 'content-type': 'application/json' }
const reasonOf = (d: StateChangeDecision) => (d.kind === 'approved' ? 'approved' : d.reason)

describe('buildV9Grant local-lab state changes honour hopCustody', () => {
  test('shared explore DELETE and JSON-RPC delete are refused; isolated prove sends both', t => {
    const { approve, storage, runId } = labGrant(t)
    const rpcBody = '{"id":"org_1"}'
    assert.equal(
      reasonOf(
        approve(LAB_ORIGIN, 'DELETE', '/api/entries/7', {
          headers: {},
          hopCustody: 'shared_explore',
        }),
      ),
      'shared_recon_destructive_refused',
    )
    assert.equal(
      reasonOf(
        approve(LAB_ORIGIN, 'POST', '/api/rpc/organisation.delete', {
          body: rpcBody,
          headers: JSON_HEADERS,
          hopCustody: 'shared_explore',
        }),
      ),
      'shared_recon_destructive_refused',
    )
    assert.equal(
      reasonOf(
        approve(LAB_ORIGIN, 'DELETE', '/api/entries/7', {
          headers: {},
          hopCustody: 'isolated_prove',
        }),
      ),
      'approved',
    )
    assert.equal(
      reasonOf(
        approve(LAB_ORIGIN, 'POST', '/api/rpc/organisation.delete', {
          body: rpcBody,
          headers: JSON_HEADERS,
          hopCustody: 'isolated_prove',
        }),
      ),
      'approved',
    )
    const denials = storage.listApprovalRequests(runId).filter(a => a.status === 'denied')
    assert.ok(denials.length >= 2, 'each refused recon write is audited')
  })

  test('an approved host outside the lab address rule is never auto-approved', t => {
    const origin = requireCanonicalOrigin('http://app.localhost:43117')
    const { approve } = labGrant(t, origin)
    for (const hopCustody of ['shared_explore', 'isolated_prove'] as const)
      assert.notEqual(
        approve(origin, 'POST', '/api/entries', {
          body: '{"title":"canary"}',
          headers: JSON_HEADERS,
          hopCustody,
        }).kind,
        'approved',
        hopCustody,
      )
  })

  test('a benign shared explore create stays approved', t => {
    const { approve } = labGrant(t)
    assert.equal(
      reasonOf(
        approve(LAB_ORIGIN, 'POST', '/api/entries', {
          body: '{"title":"canary"}',
          headers: JSON_HEADERS,
          hopCustody: 'shared_explore',
        }),
      ),
      'approved',
    )
  })
})
