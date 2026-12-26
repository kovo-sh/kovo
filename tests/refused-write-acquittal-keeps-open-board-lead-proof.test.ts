/**
 * A shared-explore write the host refused is a board lead stored the moment the host posts it: acquitting it at once, or
 * its worker exiting without another `kovo-board` command, never loses it. It is the host's note (`refused_write`), so
 * the post-loop review never argues it, while a sibling's own lead on the same operation is still reviewed. Real refusal sink, board, store and review;
 * the reviewer's reply and the span check are scripted.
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
  /** Lead #1: worker A's refused write. Lead #2: worker B's own reading of the same operation. */
  const postBoth = (): void => {
    board.refuseWrite('w-a', 'PATCH', SHAPE)
    ok('w-b', 'lead', 'src/billing', '--route', `PATCH ${SHAPE}`, 'Any tenant may edit an invoice.')
  }
  const open: ScriptedReviewer = ({ scope }) => ({
    violationCase: 'Another tenant might edit it.',
    steelmanDefense: 'The handler compares the tenants first.',
    ...(scope === 'access_control'
      ? {
          platformGlobalAuthority: 'none',
          executedBranchData: 'tenant_private_or_state_change',
          executedBranchPolicy: 'unspecified',
          restrictionBasis: 'none',
        }
      : {
          platformGlobalAuthority: 'not_applicable',
          executedBranchData: 'not_applicable',
          executedBranchPolicy: 'not_applicable',
          restrictionBasis: 'not_applicable',
        }),
    requirementBasis: 'none_found',
    label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
    citations: [cite(READ, guard, 'unguarded_path')],
  })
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
  /** The durable rows of the refused writes, as the run board shows them. */
  const refusedRows = (): string[] =>
    run.storage
      .listBoardMessages(run.run.id, {})
      .map(m => m.body)
      .filter(body => body.startsWith('[refused_write '))
  return { run, board, ok, acquit, postBoth, convicts, open, refusedRows }
}

describe('an acquitted refused write and an open lead on the same operation', () => {
  it('the refused write is stored as it is posted, once, whatever its worker does next', async t => {
    const s = await scenario(t, 'vulnerable')
    s.board.refuseWrite('w-a', 'PATCH', SHAPE)
    const stored = s.refusedRows()
    assert.equal(stored.length, 1)
    assert.match(stored[0]!, /\n\[refused_write\] PATCH /)
    assert.deepEqual(s.run.storedLeads(), [], 'a host note is never source-review intake')
    s.acquit('1')
    s.ok('w-a', 'note', 'moving on')
    assert.deepEqual(s.refusedRows(), stored)
  })

  it('the open lead, which names no class, is reviewed once per fact set, without the host note', async t => {
    const s = await scenario(t, 'vulnerable')
    s.postBoth()
    s.acquit('1')
    assert.deepEqual(s.board.states(), ['acquitted', 'open'])
    s.board.dispose()
    const briefs = await s.run.close(s.convicts, CONSISTENT)
    assert.deepEqual(briefs.map(b => b.scope).toSorted(), ['access_control', 'not_access_control'])
    for (const { caseFile } of briefs) {
      assert.match(caseFile, /Any tenant may edit an invoice\./)
      assert.ok(!caseFile.includes('[refused_write]'))
    }
    assert.deepEqual(s.run.tiers(), { tier1: 0, tier2: 0, tier3: 1 })
  })

  it('clean twin: both ruled out on the board, the worker lead reviewed once per fact set, no row, and never again', async t => {
    const s = await scenario(t, 'clean')
    s.postBoth()
    for (const seq of ['1', '2']) s.acquit(seq)
    assert.deepEqual(s.board.states(), ['acquitted', 'acquitted'])
    s.board.dispose()
    assert.equal((await s.run.close(s.open)).length, 2)
    assert.deepEqual(await s.run.close(NO_REVIEWER), [])
    assert.deepEqual(s.run.tiers(), { tier1: 0, tier2: 0, tier3: 0 })
  })
})
