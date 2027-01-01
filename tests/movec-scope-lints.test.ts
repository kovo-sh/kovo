import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { isSecretWorkspaceDir, isSecretWorkspacePath } from '../src/server/core/fs/secret-workspace-path.ts'
import { Store } from '../src/server/store.ts'
import { canonicalPathAndQuery, hasUnsafeAdmissionPath } from '../src/server/core/scope/policy.ts'

function tempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix))
}

test('R2-H-5: setScope persists operator-declined hosts, blocks re-admission, and admitDynamicOrigin bumps scopeRevision + emits event', () => {
  const dir = tempDir('kovo-r2h5-declined-')
  try {
    let store = new Store(dir)
    const proj = store.createProject({
      requestId: randomUUID(),
      name: 'Anchored Scope Project',
      seeds: ['https://app.corp.example'],
      environment: 'public',
      includeSubdomains: true,
    })
    const created = store.createRun({
      requestId: randomUUID(),
      projectId: proj.id,
      goal: 'Verify dynamic admission and declined set',
      sourceMode: 'public',
      capabilityTier: 1,
      budgetUsd: 5,
      budgetRequests: 0,
      maxRpsPerOrigin: 3,
      workerConcurrency: 1,
      workerMaxTurns: 10,
    })

    // Candidates the operator will decline
    store.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
    store.suggestCandidateHost(store.run(created.id), 'https://api.corp.example', 'subdomain_discovery', false)
    store.suggestCandidateHost(store.run(created.id), 'https://admin.app.corp.example', 'subdomain_discovery', false)

    const reviewRun = store.run(created.id)
    const appSeed = reviewRun.candidates.find(c => c.origin === 'https://app.corp.example')!
    const apiCand = reviewRun.candidates.find(c => c.origin === 'https://api.corp.example')!
    const adminCand = reviewRun.candidates.find(c => c.origin === 'https://admin.app.corp.example')!

    // Operator approves ONLY app.corp.example and explicitly declines api.corp.example and admin.app.corp.example
    store.command({
      requestId: randomUUID(),
      runId: created.id,
      action: 'scope',
      assetIds: [appSeed.id],
      expectedScopeRevision: reviewRun.scopeRevision,
      consent: true,
      capabilityTier: 1,
    })
    const revAfterScope = store.run(created.id).scopeRevision
    assert.equal(revAfterScope, 1)

    // Reopen Store to verify declined_origins persists on disk across restarts
    store.close()
    store = new Store(dir)
    assert.deepEqual(
      store.runsRepo.getDeclinedOrigins(created.id).sort(),
      ['https://admin.app.corp.example', 'https://api.corp.example'],
    )

    // Direct admitDynamicOrigin refuses operator-declined host without bumping scopeRevision
    const directRefused = store.runsRepo.admitDynamicOrigin({
      runId: created.id,
      origin: 'https://admin.app.corp.example',
      source: 'lab_runner',
    })
    assert.equal(directRefused.admitted, false)
    assert.equal(directRefused.reason, 'declined_by_operator')
    assert.equal(store.run(created.id).scopeRevision, revAfterScope)

    const siblingRefused = store.runsRepo.admitDynamicOrigin({
      runId: created.id,
      origin: 'https://api.corp.example',
      source: 'lab_runner',
    })
    assert.equal(siblingRefused.reason, 'declined_by_operator')

    // A new host nobody declined is admitted, bumps scopeRevision and emits the event.
    const admitted = store.runsRepo.admitDynamicOrigin({
      runId: created.id,
      origin: 'https://x.app.corp.example',
      source: 'lab_runner',
      anchor: 'app.corp.example',
    })
    assert.equal(admitted.admitted, true)

    const afterRun = store.run(created.id)
    assert.equal(afterRun.scopeRevision, revAfterScope + 1, 'auto-admission must bump scopeRevision')
    assert.equal(afterRun.approved.includes(apiCand.id), false)
    assert.equal(afterRun.approved.includes(adminCand.id), false)

    const autoEvent = store.client
      .prepare('SELECT kind, detail FROM events WHERE run_id = ? AND kind = ?')
      .get(created.id, 'asset.auto_admitted') as { kind: string; detail: string | null } | undefined
    assert.ok(autoEvent, 'asset.auto_admitted event must be recorded')
    const detail = JSON.parse(autoEvent.detail ?? '{}') as Record<string, unknown>
    assert.equal(detail.origin, 'https://x.app.corp.example')
    assert.equal(detail.anchor, 'app.corp.example')
    assert.equal(detail.scopeRevision, revAfterScope + 1)

    // Operator explicitly approving a previously declined host in a subsequent setScope clears it
    store.command({
      requestId: randomUUID(),
      runId: created.id,
      action: 'scope',
      assetIds: [appSeed.id, adminCand.id],
      expectedScopeRevision: afterRun.scopeRevision,
      consent: true,
      capabilityTier: 1,
    })
    assert.equal(store.runsRepo.isOriginDeclined(created.id, 'https://admin.app.corp.example'), false)
    assert.equal(store.runsRepo.isOriginDeclined(created.id, 'https://api.corp.example'), true)
    store.close()
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('H-39 sibling: repo-entry sensitivity primitives refuse secrets, keys, and VCS internals', () => {
  assert.equal(isSecretWorkspacePath('.env'), true)
  assert.equal(isSecretWorkspacePath('.env.production.js'), true)
  assert.equal(isSecretWorkspaceDir('.ssh'), true)
  assert.equal(isSecretWorkspacePath('.ssh/helper.ts'), true)
  assert.equal(isSecretWorkspacePath('.git/config'), true)
  assert.equal(isSecretWorkspacePath('src/sibling.ts'), false)
})

test('C1 path canonicalization: allows %2F in query parameters while rejecting unsafe pathname syntax and query control chars', () => {
  const oauthQuery = '/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&next=%2Fs%2F123'
  assert.equal(hasUnsafeAdmissionPath(oauthQuery), false)
  assert.equal(canonicalPathAndQuery(oauthQuery), oauthQuery)
  assert.equal(hasUnsafeAdmissionPath('https://idp.example' + oauthQuery), false)
  assert.equal(canonicalPathAndQuery('https://idp.example' + oauthQuery), oauthQuery)

  for (const unsafe of [
    '/api/../admin',
    '/api/%2e%2e/admin',
    '/api/%2fadmin',
    '/api/%5cadmin',
    '/api\\admin',
    'https://idp.example/api/%2e%2e/admin?ok=1',
    '/authorize?next=ok\r\nX-Injected: 1',
    '/authorize?next=ok\0',
  ]) {
    assert.equal(hasUnsafeAdmissionPath(unsafe), true, `expected unsafe: ${unsafe}`)
    assert.equal(canonicalPathAndQuery(unsafe), null, `expected null canonical: ${unsafe}`)
  }
})
