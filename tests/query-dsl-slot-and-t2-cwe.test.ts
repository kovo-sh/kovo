/**
 * What a rejection on a query-language slot says of its target, and which CWE a Tier 2 row carries (< 5s, `$0`): the real
 * kernel round and reject lattice, then one stored row read back through every export that names a class.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { openAdvisoryRun } from '../src/server/app/export/advisory-cluster.ts'
import {
  buildReviewedLeadsDocument,
  loadRunReviewedLeads,
} from '../src/server/app/export/leads-export.ts'
import { liveVerifiedWriteUpsOf } from '../src/server/app/export/reproduction/live-verified-write-up.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import { defaultHostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  classifyKernelRejectCode,
  isAttemptDefect,
  refutedReadingOf,
} from '../src/server/verify/leads/reject-lattice.ts'
import { advisoryRun, seedLiveVerified } from './helpers/advisory-run.ts'
import {
  settleQueryDiffFixture,
  withHostCanaries,
  type QueryDiffExchange,
} from './helpers/query-diff-canaries.ts'
import { nestedArmSeq } from './helpers/query-diff-send-order.ts'

const HIT = JSON.stringify({ rows: [{ id: 1, label: 'alpha-record' }] })
const MISS = JSON.stringify({ rows: [] })

/** One full host-minted round whose value stands behind `prefix` in `q`. */
function settleBehind(prefix: string) {
  const mint = (n: number) =>
    defaultHostMintedOracle.mintBooleanPair('1', {
      style: 'numeric',
      binding: { runId: `run-s4-${n}` },
    } as Parameters<typeof defaultHostMintedOracle.mintBooleanPair>[1])
  const step = (exchangeId: string, value: string, responseBody: string): QueryDiffExchange => ({
    ...{ exchangeId, seq: nestedArmSeq(exchangeId), method: 'GET', status: 200, responseBody },
    pathAndQuery: `/api/filter?q=${encodeURIComponent(prefix + value)}`,
    responseHeaders: { 'content-type': 'application/json' },
  })
  const [a, b] = [mint(1), mint(2)]
  return settleQueryDiffFixture(
    withHostCanaries({
      vulnClass: 'sqli_boolean' as const,
      baseline: step('base', '1', HIT),
      pair1: { trueStep: step('t1', a.trueValue, HIT), falseStep: step('f1', a.falseValue, MISS) },
      pair2: { trueStep: step('t2', b.trueValue, HIT), falseStep: step('f2', b.falseValue, MISS) },
    }),
  )
}

describe('a boolean pair in a query-language slot', () => {
  it('is still rejected, as a defect of the attempt and not as a safe target', () => {
    const { confirmed, reasonCode } = settleBehind('status<>closed and id=')
    assert.equal(confirmed, false)
    assert.equal(reasonCode, 'intentional_query_dsl_slot')
    const cls = classifyKernelRejectCode(reasonCode)
    assert.equal(cls, 'refuted')
    assert.equal(refutedReadingOf(reasonCode), 'attempt_defect')
    assert.equal(isAttemptDefect(cls, reasonCode), true)
  })

  it('leaves the plain-value twin confirmed and an unmoved false arm a safe target', () => {
    assert.equal(settleBehind('').confirmed, true)
    assert.equal(refutedReadingOf('false_arm_not_differs'), 'target_safe')
  })
})

/** The CWE each export gives the one Tier 2 row stored under `vulnClass`. */
async function exportedCwes(t: TestContext, vulnClass: string) {
  const fixture = await advisoryRun(t, [])
  const { store, runId } = fixture
  const id = seedLiveVerified(fixture, '/api/notes/{id}', 8.1, vulnClass)
  const reviewed = loadRunReviewedLeads(store, runId, () => true)
  const [lead] = buildReviewedLeadsDocument(runId, reviewed).judgedAssessments
  const advisory = openAdvisoryRun(store, runId)
  const [writeUp] = liveVerifiedWriteUpsOf(store, runId, reviewed.judged, advisory.policy)
  const rows = exportReportSarif(store, runId).log.runs[0]!.results
  const row = rows.find(r => r.ruleId === 'KOVO-JUDGED-policy-corroborated')
  assert.equal(lead?.assessmentId, id)
  return {
    leads: lead.cwe,
    writeUp: writeUp?.cwe,
    advisory: advisory.members.find(m => m.id === id)?.cwe,
    sarif: (row?.properties as { kovo?: { cwe?: string } } | undefined)?.kovo?.cwe,
  }
}

describe('the CWE of a Tier 2 row', () => {
  for (const [vulnClass, cwe] of [
    // An injection class, under its route name.
    ['query_differential', 'CWE-89'],
    // Access control: a registered class, and a kernel family the taxonomy has no entry for.
    ['bola', 'CWE-639'],
    ['tenancy_canary', 'CWE-639'],
  ] as const)
    it(`is ${cwe} for ${vulnClass} in every export`, async t => {
      assert.deepEqual(await exportedCwes(t, vulnClass), {
        ...{ leads: cwe, writeUp: cwe, advisory: cwe, sarif: cwe },
      })
    })
})
