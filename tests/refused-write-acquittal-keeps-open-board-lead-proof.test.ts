/**
 * A shared-explore write the host refused is a board lead its worker's next `kovo-board` command stores. A Verifier can
 * rule it out before that, so its acquittal must never stand for a sibling's stored lead on the same operation: that lead
 * is still open, and the post-loop review must argue it. Real refusal sink, board, store and review; the reviewer's reply
 * and the span check are scripted.
 */
import assert from 'node:assert/strict'
import { after, before, describe, it, type TestContext } from 'node:test'
import type { SpanClaimCheck } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { createSeamScanSharedHost, type SeamScanSharedHost } from './helpers/seam-scan-runtime.ts'
import {
  lineOf,
  openTwoRoleRun,
  startTwoRoleFixture,
  type ScriptedReviewer,
} from './helpers/two-role-verifier-fixture.ts'

const SHAPE = '/api/invoices/:id'
const UPDATE = 'src/billing/update.mjs'
const READ = 'src/billing/read.mjs'
const CONSISTENT: SpanClaimCheck = { verify: async () => ({ kind: 'consistent' }) }
const NO_REVIEWER: ScriptedReviewer = () => assert.fail('nothing is reviewable')

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

async function scenario(t: TestContext, twin: 'vulnerable' | 'clean') {
  const fx = await startTwoRoleFixture(t, twin)
  const run = await openTwoRoleRun(t, host, fx)
  const board = run.openBoard()
  const ok = (workerId: string, ...argv: string[]): void => {
    const out = board.kovoBoard(workerId, ...argv)
    assert.equal(out.exitCode, 0, out.text)
  }
  const guard = lineOf(fx.tree, READ, 'row.tenant !== me.tenant')
  const acquit = (seq: string): void => {
    ok('w-verifier', 'claim', seq)
    ok(
      'w-verifier',
      ...['acquit', seq, '--basis', 'source', '--at', `${READ}:${guard}`, 'the guard runs first'],
    )
  }
  /** Lead #1: worker A's refused write, not stored yet. Lead #2: worker B's own reading of the same operation. */
  const postBoth = (): void => {
    board.refuseWrite('w-a', 'PATCH', SHAPE)
    ok('w-b', 'lead', 'src/billing', '--route', `PATCH ${SHAPE}`, 'Any tenant may edit an invoice.')
  }
  const cite = (path: string, line: number, role: 'unguarded_path' | 'restriction') => ({
    ...{ path, startLine: line, endLine: line, role },
  })
  const convicts: ScriptedReviewer = () => ({
    violationCase: 'The handler never compares the row tenant with the caller tenant.',
    steelmanDefense: 'The route table could mount a guard in front of it.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'restricted_or_bypassed',
    restrictionBasis: 'same_entity_read_restricted',
    requirementBasis: 'executable_production_code',
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    citations: [
      cite(UPDATE, lineOf(fx.tree, UPDATE, 'UPDATE invoices'), 'unguarded_path'),
      cite(READ, guard, 'restriction'),
    ],
  })
  return { run, board, ok, acquit, postBoth, convicts }
}

describe('an acquitted refused write and an open lead on the same operation', () => {
  for (const laterCommand of ['none', 'before the acquittal', 'after the acquittal'] as const)
    it(`the open lead is reviewed (worker A's later board command: ${laterCommand})`, async t => {
      const s = await scenario(t, 'vulnerable')
      s.postBoth()
      if (laterCommand === 'before the acquittal') s.ok('w-a', 'note', 'moving on')
      s.acquit('1')
      if (laterCommand === 'after the acquittal') s.ok('w-a', 'note', 'moving on')
      assert.deepEqual(s.board.states(), ['acquitted', 'open'])
      s.board.dispose()
      const briefs = await s.run.close(s.convicts, CONSISTENT)
      assert.equal(briefs.length, 1)
      assert.match(briefs[0]!.caseFile, /Any tenant may edit an invoice\./)
      // A lead ruled out before it was stored is argued by nobody.
      const refusedIsArgued = briefs[0]!.caseFile.includes('[refused_write]')
      assert.equal(refusedIsArgued, laterCommand === 'before the acquittal')
      assert.deepEqual(s.run.tiers(), { tier1: 0, tier2: 0, tier3: 1 })
    })

  for (const laterCommand of ['none', 'after the acquittals'] as const)
    it(`clean twin: both ruled out, nothing is reviewed (later board command: ${laterCommand})`, async t => {
      const s = await scenario(t, 'clean')
      s.postBoth()
      for (const seq of ['1', '2']) s.acquit(seq)
      if (laterCommand === 'after the acquittals') s.ok('w-a', 'note', 'moving on')
      assert.deepEqual(s.board.states(), ['acquitted', 'acquitted'])
      s.board.dispose()
      assert.deepEqual(await s.run.close(NO_REVIEWER), [])
      assert.deepEqual(s.run.tiers(), { tier1: 0, tier2: 0, tier3: 0 })
    })
})
