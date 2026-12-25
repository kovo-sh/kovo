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
import * as replayFeedback from '../src/server/replay-feedback.ts'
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

  test('live-runtime classification excludes prepared runs', () => {
    const live = { capabilityTier: 1, sourceMode: 'public' } as const
    assert.equal(identity.isLiveRuntimeVerificationRun(live, true), true)
    assert.equal(
      identity.isLiveRuntimeVerificationRun({ ...live, sourceMode: 'prepared' }, true),
      false,
    )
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
      'verifyReplaySpec',
    ])
    assert.equal(replayVerifier.persistedAgentScriptOf, persistedAgentScriptOf)
    assert.deepEqual(Object.keys(replayFeedback), ['buildInlineVerifyFeedback'])
    assert.equal('extractSpecEndpointAndMethod' in facade, false)
    assert.equal('extractSpecEndpointAndMethod' in identity, false)
  })

  test('a retired spec settles with zero-retry feedback and no wire exchanges', async () => {
    const audits: string[] = []
    const grant = {
      canRead: () => true,
      audit: (decision: string) => {
        audits.push(decision)
      },
    }
    const spec = {
      version: 1,
      kind: 'http_chain',
      origin: 'https://app.test',
      title: 'Retired DSL',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'Retired DSL kind',
      impact: 'Cross-tenant read',
      remediation: 'Enforce ownership checks',
      recheckInstructions: 'Replay the probe step',
      assertionsJq: '{ controlPassed: true, confirmed: true, observed: "x", expected: "x" }',
      steps: [
        {
          id: 'c1',
          role: 'control',
          description: 'C',
          request: { origin: 'https://app.test', method: 'GET', pathAndQuery: '/c' },
        },
        {
          id: 'p1',
          role: 'probe',
          description: 'P',
          request: { origin: 'https://app.test', method: 'GET', pathAndQuery: '/p' },
        },
      ],
    }
    const replay = await replayVerifier.verifyReplaySpec({
      spec,
      grant,
      signal: AbortSignal.timeout(2_000),
    } as unknown as Parameters<typeof replayVerifier.verifyReplaySpec>[0])
    assert.equal(replay.verdict, 'dismissed')
    assert.deepEqual(replay.exchanges, [])
    assert.deepEqual(audits, [])
    const feedback = replayFeedback.buildInlineVerifyFeedback(spec, replay, 1)
    assert.equal(feedback.retriesRemaining, 0)
    assert.equal(feedback.assertionSummary?.reason, replayVerifier.RETIRED_LEGACY_SPEC_REASON)
  })
})
