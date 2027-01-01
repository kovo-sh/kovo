import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { Store } from '../src/server/store.ts'

describe('Project host scope: bulk store operations', { timeout: 120_000 }, () => {
  describe('Store transactional bulk inventory operations', () => {
    it('manual Inventory → Add host auto-approves first-party hosts and leaves third-party hosts under Needs approval', t => {
      const dir = mkdtempSync(join(tmpdir(), 'kovo-manual-add-'))
      t.after(() => rmSync(dir, { recursive: true, force: true }))
      const store = new Store(dir, { ftsMode: 'preview' })
      t.after(() => store.close())

      const proj = store.createProject({
        requestId: randomUUID(),
        name: 'Manual Add Project',
        seeds: ['https://app.gamma.example'],
        environment: 'public',
        includeSubdomains: false,
      })
      const firstParty = store.addProjectAsset({
        requestId: randomUUID(),
        projectId: proj.id,
        origin: 'https://academy.gamma.example',
        source: 'Manual entry',
        thirdParty: false,
        includeSubdomains: false,
      })
      assert.equal(firstParty.approvedInDefaultScope, true)
      const thirdParty = store.addProjectAsset({
        requestId: randomUUID(),
        projectId: proj.id,
        origin: 'https://cdn.vendor.example',
        source: 'Manual entry',
        thirdParty: true,
        includeSubdomains: false,
      })
      assert.equal(thirdParty.approvedInDefaultScope, false)
      // Re-adding the same first-party host is idempotent (no duplicate scope entry).
      store.addProjectAsset({
        requestId: randomUUID(),
        projectId: proj.id,
        origin: 'https://academy.gamma.example',
        source: 'Manual entry',
        thirdParty: false,
        includeSubdomains: false,
      })
      assert.deepEqual(store.project(proj.id).defaultScope, [
        'https://app.gamma.example',
        'https://academy.gamma.example',
      ])

      const events = store.client
        .prepare(`SELECT detail FROM events WHERE kind = 'inventory.asset_scope_updated'`)
        .all() as Array<{ detail: string }>
      assert.equal(events.length, 1, 'exactly one audit event for the single newly approved host')
      assert.equal(JSON.parse(events[0]!.detail).origin, 'https://academy.gamma.example')
    })

    it('bulkUpdateProjectAssetScope approves/unapproves 20 hosts in 1 transaction with 1 audit event and ignores cross-project IDs', t => {
      const dir = mkdtempSync(join(tmpdir(), 'kovo-bulk-store-'))
      t.after(() => rmSync(dir, { recursive: true, force: true }))
      const store = new Store(dir, { ftsMode: 'preview' })
      t.after(() => store.close())

      const projA = store.createProject({
        requestId: randomUUID(),
        name: 'Bulk Project A',
        seeds: ['https://app.alpha.example'],
        environment: 'public',
        includeSubdomains: false,
      })
      const projB = store.createProject({
        requestId: randomUUID(),
        name: 'Bulk Project B',
        seeds: ['https://app.beta.example'],
        environment: 'public',
        includeSubdomains: false,
      })

      // Discovered (not operator-added) hosts land via `saveCandidate` and start under Needs approval;
      // `addProjectAsset` is the manual Inventory → Add host action, which auto-approves first-party hosts.
      const addedIdsA: string[] = []
      for (let i = 1; i <= 20; i += 1) {
        const res = store.projectsRepo.saveCandidate(projA.id, {
          origin: `https://svc-${i}.alpha.example`,
          source: 'phase0_subdomain_discovery',
          thirdParty: i > 18,
          includeSubdomains: false,
        })
        addedIdsA.push(res.id)
      }
      assert.deepEqual(
        store.project(projA.id).defaultScope,
        ['https://app.alpha.example'],
        'discovered hosts must start unapproved',
      )
      const foreignAssetB = store.addProjectAsset({
        requestId: randomUUID(),
        projectId: projB.id,
        origin: 'https://secret.beta.example',
        source: 'Manual entry',
        thirdParty: false,
        includeSubdomains: false,
      })

      // 1. Bulk approve 20 hosts + 1 foreign ID in a single transaction
      const approveReqId = randomUUID()
      const approved = store.projectsRepo.bulkUpdateProjectAssetScope({
        requestId: approveReqId,
        projectId: projA.id,
        assetIds: [...addedIdsA, foreignAssetB.id, 'non-existent-id'],
        approveInDefaultScope: true,
        includeSubdomains: true,
      })
      assert.equal(approved.updatedCount, 20)
      assert.deepEqual(approved.ignoredIds.sort(), [foreignAssetB.id, 'non-existent-id'].sort())
      assert.equal(approved.defaultScope.length, 21, '1 seed + 20 newly approved hosts')

      // Verify idempotent replay returns identical payload without emitting another audit event
      const approvedReplay = store.projectsRepo.bulkUpdateProjectAssetScope({
        requestId: approveReqId,
        projectId: projA.id,
        assetIds: [...addedIdsA, foreignAssetB.id, 'non-existent-id'],
        approveInDefaultScope: true,
        includeSubdomains: true,
      })
      assert.deepEqual(approvedReplay, approved)

      // Verify third-party assets did NOT get includeSubdomains=true while first-party assets did
      const detailA = store.projectDetail(projA.id)
      const firstPartyEnabled = detailA.assets.filter(
        a => addedIdsA.includes(a.id) && !a.thirdParty && a.includeSubdomains,
      )
      const thirdPartyEnabled = detailA.assets.filter(
        a => addedIdsA.includes(a.id) && a.thirdParty && a.includeSubdomains,
      )
      assert.equal(firstPartyEnabled.length, 18)
      assert.equal(thirdPartyEnabled.length, 0)

      // Verify Project B was completely untouched
      // (secret.beta was approved at manual add time — Inventory → Add host auto-approves first-party
      // hosts — and Project A's bulk operations must leave that untouched.)
      const detailB = store.projectDetail(projB.id)
      assert.deepEqual(detailB.project.defaultScope, [
        'https://app.beta.example',
        'https://secret.beta.example',
      ])
      assert.equal(detailB.assets.length, 2)

      // Verify exactly 1 bulk audit event emitted for the 20-host approval
      const bulkEventsAfterApprove = store.client
        .prepare(
          `SELECT kind, message, detail FROM events WHERE kind = 'inventory.assets_scope_bulk_updated'`,
        )
        .all() as Array<{ kind: string; message: string; detail: string }>
      assert.equal(
        bulkEventsAfterApprove.length,
        1,
        '20 hosts must emit exactly 1 summary audit event',
      )
      assert.match(bulkEventsAfterApprove[0]!.message, /Approved 20 hosts/)

      // 2. Bulk unapprove all 20 hosts in 1 transaction
      const unapproved = store.projectsRepo.bulkUpdateProjectAssetScope({
        requestId: randomUUID(),
        projectId: projA.id,
        assetIds: addedIdsA,
        approveInDefaultScope: false,
      })
      assert.equal(unapproved.updatedCount, 20)
      assert.deepEqual(unapproved.defaultScope, ['https://app.alpha.example'])

      // 3. Bulk remove 10 hosts + foreign ID safely in 1 transaction
      const toRemove = addedIdsA.slice(0, 10)
      const removed = store.projectsRepo.bulkRemoveProjectAssets({
        requestId: randomUUID(),
        projectId: projA.id,
        assetIds: [...toRemove, foreignAssetB.id],
      })
      assert.equal(removed.removedCount, 10)
      assert.deepEqual(removed.ignoredIds, [foreignAssetB.id])
      assert.equal(store.projectDetail(projA.id).assets.length, 11, '1 seed + 10 remaining hosts')
      assert.equal(
        store.projectDetail(projB.id).assets.length,
        2,
        'Foreign project asset must NOT be deleted',
      )

      const deleteEvents = store.client
        .prepare(`SELECT kind, message FROM events WHERE kind = 'inventory.assets_bulk_deleted'`)
        .all() as Array<{ kind: string; message: string }>
      assert.equal(deleteEvents.length, 1, 'Bulk removal must emit 1 summary audit event')
      assert.match(deleteEvents[0]!.message, /Removed 10 hosts/)
    })
  })
})
