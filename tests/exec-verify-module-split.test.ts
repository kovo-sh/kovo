/**
 * `src/server/verify/inline/exec-verify.ts` module split: finding identity and persistence live only in
 * their sibling modules (no facade re-export, no pass-through `ExecVerifier` wrapper), and the pruned
 * inline paths stay deleted.
 */
import assert from 'node:assert/strict'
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
import type { Candidate, Finding } from '../src/domain.ts'
import type { EvidenceReview } from '../src/server/evidence-checks.ts'
import type { Run, Store } from '../src/server/store.ts'

type QueryResult = { all: () => unknown[]; get: () => unknown }

function fakeStorage(opts: { rows?: unknown[]; row?: unknown; runThrows?: boolean } = {}) {
  const calls: Array<{ op: string; args: unknown[] }> = []
  const query: QueryResult = { all: () => opts.rows ?? [], get: () => opts.row }
  const storage = {
    db: { select: () => ({ from: () => ({ where: () => query }) }) },
    run: (runId: string) => {
      calls.push({ op: 'run', args: [runId] })
      if (opts.runThrows) throw new Error('store closed')
      return { id: runId, status: 'finalizing' }
    },
    updateProposedFinding: (...args: unknown[]) => {
      calls.push({ op: 'updateProposedFinding', args })
      return {}
    },
    upsertFindingRecord: (record: unknown) => {
      calls.push({ op: 'upsertFindingRecord', args: [record] })
    },
    findingsRepo: {
      resolveRunOriginPolicy: () => {
        calls.push({ op: 'resolveRunOriginPolicy', args: [] })
        return undefined
      },
    },
  }
  return { storage: storage as unknown as Store, calls }
}

const RUN = {
  id: 'run-split',
  goalRevision: 1,
  scopeRevision: 2,
  candidates: [],
  approved: [],
} as unknown as Run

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
  test('restoreSupersededFindings and selectBaselineFindingRow read through the storage', () => {
    const row = { id: 'baseline-row' }
    const { storage, calls } = fakeStorage({ rows: [], row })
    assert.deepEqual(restoreSupersededFindings(storage, RUN, 'finding-1'), [])
    assert.equal(calls.length, 0, 'no dependents → no origin-policy lookup or updates')
    const review = { rule: { id: 'hsts' }, coverage: { caseId: 'c1' } } as unknown as EvidenceReview
    assert.equal(selectBaselineFindingRow(storage, RUN, { id: 'a1' } as Candidate, review), row)
  })

  test('upsertBaselineFinding persists the verification-class mapping', () => {
    const { storage, calls } = fakeStorage()
    const review = {
      rule: { id: 'hsts', title: 'HSTS', category: 'misconfig-exposure', cwe: 'CWE-319' },
      coverage: { caseId: 'c1', expected: 'x', observed: 'y' },
    } as unknown as EvidenceReview
    const asset = { id: 'a1', origin: 'https://app.test' } as Candidate
    upsertBaselineFinding(storage, RUN, asset, review, 'inconclusive', 'no record', ['ev1'], 'f1')
    const [call] = calls
    assert.equal(call?.op, 'upsertFindingRecord')
    const record = call?.args[0] as Record<string, unknown> & { finding: Finding }
    assert.equal(record.verificationClass, 'open_proof_gap')
    assert.equal(record.existingId, 'f1')
    assert.equal(record.finding.title, 'HSTS could not be assessed')
    assert.equal(record.finding.scopeRevision, 2)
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
