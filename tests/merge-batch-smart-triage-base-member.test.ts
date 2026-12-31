/**
 * SMART-TRIAGE never ejects the carried `origin/<base>` member (QA f13de8358): blame and split refuse to, so triage
 * drops a model-named base culprit before planning and ledgers it as `refused_base_member`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  type TriageReply,
  planTriage,
  runSmartTriage,
} from '../scripts/lib/merge-batch-smart-triage.mts'
import { blameBranchDefect } from '../scripts/lib/merge-batch-defect-blame.mts'
import type { TriageDecision } from '../scripts/lib/merge-batch-decision-ledger.mts'

const base = { name: 'origin/main', sha: '0', carry: true }
const a = { name: 'a', sha: '1' }
const b = { name: 'b', sha: '2' }
const culprits = (...names: string[]): TriageReply => ({
  kind: 'verdicts',
  members: names.map(branch => ({
    branch,
    verdict: 'culprit' as const,
    confidence: 'high' as const,
    evidence: `${branch} broke it`,
  })),
})

test('planTriage never ejects the carried base member', () => {
  const plan = planTriage([base, a, b], culprits('origin/main', 'a'))
  assert.equal(plan.kind, 'eject')
  if (plan.kind !== 'eject') return
  assert.deepEqual(
    plan.culprits.map(c => c.member.name),
    ['a'],
  )
  assert.deepEqual(
    plan.rest.map(m => m.name),
    ['origin/main', 'b'],
  )
  assert.deepEqual(planTriage([base, a], culprits('origin/main')), {
    kind: 'fallback',
    reason: 'no culprit named',
  })
})

test('runSmartTriage ledgers the refused base member and re-gates it with the rest', async () => {
  const rows: TriageDecision[] = []
  const calls: string[] = []
  await runSmartTriage([base, a, b], {
    batch: 'tip',
    triage: async () => culprits('origin/main', 'a'),
    topUp: async () => [],
    regate: async members => {
      calls.push(members.map(m => m.name).join(','))
      return true
    },
    isPass: r => r,
    land: async () => {},
    failing: [],
    shortRun: async () => assert.fail('no failing test file: no short run'),
    settleLanded: members => members,
    roomBeside: async () => false,
    restFailed: async () => {},
    culpritsFailed: async () => {},
    fallback: async () => void calls.push('fallback'),
    record: row => void rows.push(row),
    say: () => {},
  })
  assert.deepEqual(calls, ['origin/main,b', 'a'])
  assert.deepEqual(
    rows.filter(r => r.kind === 'refused_base_member'),
    [
      {
        kind: 'refused_base_member',
        batch: 'tip',
        branch: 'origin/main',
        evidence: 'origin/main broke it',
      },
    ],
  )
  assert.deepEqual(
    rows.flatMap(r => (r.kind === 'triage_eject' ? [r.branch] : [])),
    ['a'],
  )
})

// QA-9D39-E: the generated-reset `branch_defect` blame loop never blames the carried base member either.
test('branch_defect blame skips the carried origin/<base> member', () => {
  assert.deepEqual(blameBranchDefect([base, a, b], ['origin/main', 'a']), {
    kind: 'blame',
    blamed: [a],
    rest: [b],
  })
  assert.deepEqual(blameBranchDefect([base, a, b], ['b']), {
    kind: 'blame',
    blamed: [b],
    rest: [base, a],
  })
  assert.deepEqual(blameBranchDefect([base, a], ['origin/main']), { kind: 'carry_only' })
})
