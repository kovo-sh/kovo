/**
 * `src/server/verify/inline/exec-verify.ts` module split: finding identity and persistence live only in
 * their sibling modules (no facade re-export, no pass-through `ExecVerifier` wrapper), and the pruned
 * inline paths stay deleted.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import * as facade from '../src/server/verify/inline/exec-verify.ts'
import * as identity from '../src/server/verify/inline/exec-verify-finding-identity.ts'
import {
  restoreSupersededFindings,
  selectBaselineFindingRow,
  upsertBaselineFinding,
} from '../src/server/verify/inline/exec-verify-finding-store.ts'
import * as replayVerifier from '../src/server/verify/replay/replay-verifier.ts'
import { persistedAgentScriptOf } from '../src/server/verify/replay/replay-verifier.ts'
import { responseReview } from '../src/server/response-checks.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

describe('inline verifier has one path per helper', () => {
  test('exec-verify.ts exports only the verifier and the receipt-mode reader', () => {
    assert.deepEqual(Object.keys(facade).sort(), ['ExecVerifier', 'effectiveProofReceiptMode'])
  })

  test('ExecVerifier keeps no pass-through wrapper', () => {
    for (const member of [
      'capabilityVaultFor',
      'restoreSupersededDependents',
      'demoteFindingToNonConfirmed',
      'baselineFinding',
      'saveBaselineFinding',
    ])
      assert.equal(member in facade.ExecVerifier.prototype, false, `${member} must stay retired`)
  })

})

describe('finding store helpers', () => {
  test('a baseline row persists its verification class, reads back, and supersedes nothing', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-exec-verify-split-'))
    const store = openPrimedStore(dir)
    t.after(() => {
      store.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const { runId } = await setupApprovedRun(store, {
      environment: 'public',
      seeds: ['https://app.example.invalid'],
    })
    const run = store.run(runId)
    const asset = run.candidates[0]!
    const review = responseReview(null, undefined, ['hsts'])[0]!
    assert.equal(selectBaselineFindingRow(store, run, asset, review), undefined)

    upsertBaselineFinding(store, run, asset, review, 'inconclusive', 'no record', ['ev1'])
    const row = selectBaselineFindingRow(store, run, asset, review)
    assert.ok(row)
    assert.equal(row.verificationClass, 'open_proof_gap')
    assert.equal(row.finding.title, `${review.rule.title} could not be assessed`)
    assert.equal(row.finding.scopeRevision, run.scopeRevision)
    assert.deepEqual(restoreSupersededFindings(store, run, row.id), [])

    upsertBaselineFinding(store, run, asset, review, 'dismissed', 'met', ['ev2'], row.id)
    const updated = selectBaselineFindingRow(store, run, asset, review)
    assert.equal(updated?.id, row.id, 'the existing row is updated in place')
    assert.equal(updated?.verificationClass, 'dismissed')
  })
})

describe('retired replay-verifier shim stays pruned', () => {
  test('verifier exposes only its own entrypoints plus the persisted-envelope reader', () => {
    assert.deepEqual(Object.keys(replayVerifier).sort(), [
      'RETIRED_LEGACY_SPEC_REASON',
      'persistedAgentScriptOf',
      'retestReplaySpec',
    ])
    assert.equal(replayVerifier.persistedAgentScriptOf, persistedAgentScriptOf)
    assert.equal('extractSpecEndpointAndMethod' in facade, false)
    assert.equal('extractSpecEndpointAndMethod' in identity, false)
  })

})
