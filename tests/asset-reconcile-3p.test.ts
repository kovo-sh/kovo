/** A repeated candidate suggestion never changes what is stored about a host: its class is the operator's to change. */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { Store } from '../src/server/store.ts'

const SEED = 'https://acme.example'

test('a repeated suggestion never flips third-party, for suggested, operator-added and operator-edited hosts', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-asset-reconcile-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'Reconcile',
    seeds: [SEED],
    environment: 'public',
    includeSubdomains: false,
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'Assess the acme example app',
    sourceMode: 'public',
    capabilityTier: 1,
    budgetUsd: 5,
    budgetRequests: 0,
    maxRpsPerOrigin: 3,
    workerConcurrency: 2,
    workerMaxTurns: 20,
  })
  store.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
  const assetOf = (origin: string) => {
    const row = store.projectDetail(projectId).assets.find(a => a.origin === origin)
    assert.ok(row, `expected project asset ${origin}`)
    return row
  }
  const aliased = {
    zone: 'acme.example',
    recordTypes: ['CNAME' as const],
    externalAliases: ['t.vendor.example'],
  }

  const suggested = 'https://cdn.acme.example'
  assert.equal(
    store.suggestCandidateHost(store.run(runId), suggested, 'worker guess', false).added,
    true,
  )
  store.suggestCandidateHost(store.run(runId), suggested, 'worker guess', true)
  store.suggestCandidateHost(store.run(runId), suggested, 'worker guess', true, aliased)
  assert.equal(assetOf(suggested).thirdParty, false)
  assert.equal(store.run(runId).candidates.find(c => c.origin === suggested)?.thirdParty, false)

  const manual = 'https://admin.acme.example'
  store.addProjectAsset({
    requestId: randomUUID(),
    projectId,
    origin: manual,
    source: 'Operator inventory',
    thirdParty: false,
  })
  store.suggestCandidateHost(store.run(runId), manual, 'worker guess', true, aliased)
  assert.equal(assetOf(manual).thirdParty, false)
  assert.ok(
    store.project(projectId).defaultScope.includes(manual),
    'operator approval is preserved',
  )

  const edited = 'https://sso.acme.example'
  store.suggestCandidateHost(store.run(runId), edited, 'worker guess', false)
  store.projectsRepo.updateProjectAsset({
    requestId: randomUUID(),
    projectId,
    assetId: assetOf(edited).id,
    thirdParty: true,
  })
  store.suggestCandidateHost(store.run(runId), edited, 'worker guess', false)
  assert.equal(assetOf(edited).thirdParty, true)
})
