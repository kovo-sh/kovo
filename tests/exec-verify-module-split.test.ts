/**
 * `src/server/verify/inline/exec-verify.ts` module split: the facade keeps re-exporting the exact
 * sibling bindings (no wrapper drift), and `ExecVerifier` methods whose bodies moved into sibling
 * modules still delegate to the host's storage with unchanged early-exit behavior.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { mintKernelConfirmedVerdict } from '../src/server/kernel/index.ts'
import * as facade from '../src/server/verify/inline/exec-verify.ts'
import { ExecVerifier, type ExecVerifyHost } from '../src/server/verify/inline/exec-verify.ts'
import * as identity from '../src/server/verify/inline/exec-verify-finding-identity.ts'
import * as findingStore from '../src/server/verify/inline/exec-verify-finding-store.ts'
import * as replayFeedback from '../src/server/replay-feedback.ts'
import * as replayVerifier from '../src/server/verify/replay/replay-verifier.ts'
import { persistedAgentScriptOf } from '../src/server/verify/replay/replay-verifier.ts'
import type { Candidate, Finding } from '../src/domain.ts'
import type { EvidenceReview } from '../src/server/evidence-checks.ts'
import type { Run } from '../src/server/store.ts'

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
  return { storage, calls }
}

function verifierWith(storage: unknown, approved = new Set<string>()): ExecVerifier {
  const host = { storage, approvedOriginsSet: () => approved } as unknown as ExecVerifyHost
  return new ExecVerifier(host)
}

const RUN = {
  id: 'run-split',
  goalRevision: 1,
  scopeRevision: 2,
  candidates: [],
  approved: [],
} as unknown as Run

describe('exec-verify facade re-exports', () => {
  test('finding-identity and OOB spec matching resolve to the sibling bindings', () => {
    const pairs: Array<[unknown, unknown]> = [
      [facade.agentProofAttribution, identity.agentProofAttribution],
      [facade.bindConfirmedFindingIdentity, identity.bindConfirmedFindingIdentity],
      [facade.cweFamilyForReceiptClass, identity.cweFamilyForReceiptClass],
      [facade.isLiveRuntimeVerificationRun, identity.isLiveRuntimeVerificationRun],
      [facade.probeCanaryClass, identity.probeCanaryClass],
      [facade.replayUnclassifiedConfirmationNote, identity.replayUnclassifiedConfirmationNote],
      [facade.findOobMatchingReplaySpec, findingStore.findOobMatchingReplaySpec],
    ]
    for (const [fromFacade, fromSibling] of pairs) assert.equal(fromFacade, fromSibling)
  })

  test('re-exported helpers keep their behavior', () => {
    assert.deepEqual(facade.probeCanaryClass('xxe:general_entity (https://app.test)'), {
      vulnClass: 'xxe',
      origin: 'https://app.test',
      param: null,
    })
    const live = { capabilityTier: 1, sourceMode: 'public' } as const
    assert.equal(facade.isLiveRuntimeVerificationRun(live, true), true)
    assert.equal(
      facade.isLiveRuntimeVerificationRun({ ...live, sourceMode: 'prepared' }, true),
      false,
    )
  })
})

describe('ExecVerifier delegation to split modules', () => {
  test('convertOobPromotions keeps its early exits (no promotions, closed store, non-running run)', () => {
    const { storage, calls } = fakeStorage({ runThrows: true })
    const verifier = verifierWith(storage)
    assert.equal(verifier.convertOobPromotions(RUN.id, []), 0)
    assert.equal(calls.length, 0, 'empty promotions never touch storage')
    const promotions = [
      { subscription: { id: 'sub-1', canaryId: 'canary-1' } },
    ] as unknown as Parameters<ExecVerifier['convertOobPromotions']>[1]
    assert.equal(verifier.convertOobPromotions(RUN.id, promotions), 0)
    // DA2-L08 P0-1: a closed store defers the claimed promotion to the outbox instead of dropping it.
    assert.equal(verifier.unackedOobPromotions(RUN.id), 1)
    const idle = fakeStorage()
    assert.equal(verifierWith(idle.storage).convertOobPromotions(RUN.id, promotions), 0)
    assert.deepEqual(
      idle.calls.map(c => c.op),
      ['run'],
    )
  })

  test('persistReceiptFinding refuses origins without an approved asset', () => {
    const { storage, calls } = fakeStorage()
    // H2: the input carries the kernel's minted witness, so the refusal tested here is the approved-asset exit.
    const verification = mintKernelConfirmedVerdict({ confirmed: true, reason: 'kernel confirmed' })
    const input = { origin: 'https://other.test', verification } as unknown as Parameters<
      ExecVerifier['persistReceiptFinding']
    >[1]
    assert.equal(verifierWith(storage).persistReceiptFinding(RUN, input), false)
    assert.equal(calls.length, 0)
  })

  test('restoreSupersededDependents and baselineFinding read through the host storage', () => {
    const row = { id: 'baseline-row' }
    const { storage, calls } = fakeStorage({ rows: [], row })
    const verifier = verifierWith(storage)
    const restore = (
      verifier as unknown as {
        restoreSupersededDependents: (run: Run, findingId: string) => string[]
      }
    ).restoreSupersededDependents.bind(verifier)
    assert.deepEqual(restore(RUN, 'finding-1'), [])
    assert.equal(calls.length, 0, 'no dependents → no origin-policy lookup or updates')
    const review = { rule: { id: 'hsts' }, coverage: { caseId: 'c1' } } as unknown as EvidenceReview
    assert.equal(verifier.baselineFinding(RUN, { id: 'a1' } as Candidate, review), row)
  })

  test('saveBaselineFinding persists the verification-class mapping', () => {
    const { storage, calls } = fakeStorage()
    const review = {
      rule: { id: 'hsts', title: 'HSTS', category: 'misconfig-exposure', cwe: 'CWE-319' },
      coverage: { caseId: 'c1', expected: 'x', observed: 'y' },
    } as unknown as EvidenceReview
    const asset = { id: 'a1', origin: 'https://app.test' } as Candidate
    const status: Finding['status'] = 'inconclusive'
    verifierWith(storage).saveBaselineFinding(
      RUN,
      asset,
      review,
      status,
      'no record',
      ['ev1'],
      'f1',
    )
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
