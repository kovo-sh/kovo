/**
 * A shared-explore write the host refused is a board lead stored the moment the host posts it: acquitting it at once, or
 * its worker exiting without another `kovo-board` command, never loses it. It is the host's note (`refused_write`),
 * never a stored lead, while a sibling's own lead on the same operation is stored as its own. The post-loop review argues
 * neither: no live effect was sealed. Real refusal sink, board, store and review.
 */
import assert from 'node:assert/strict'
import { after, before, describe, it, type TestContext } from 'node:test'
import { createSeamScanSharedHost, type SeamScanSharedHost } from './helpers/seam-scan-runtime.ts'
import {
  lineOf,
  openTwoRoleRun,
  startTwoRoleFixture,
  type ScriptedReviewer,
} from './helpers/two-role-verifier-fixture.ts'

const SHAPE = '/api/invoices/:id'
const READ = 'src/billing/read.mjs'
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
  /** The durable rows of the refused writes, as the run board shows them. */
  const refusedRows = (): string[] =>
    run.storage
      .listBoardMessages(run.run.id, {})
      .map(m => m.body)
      .filter(body => body.startsWith('[refused_write '))
  return { run, board, ok, acquit, postBoth, refusedRows }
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

  it('the open lead is stored as its own post, without the host note, and no review is opened', async t => {
    const s = await scenario(t, 'vulnerable')
    s.postBoth()
    s.acquit('1')
    assert.deepEqual(s.board.states(), ['acquitted', 'open'])
    s.board.dispose()
    const stored = s.run.storedLeads()
    assert.equal(stored.length, 1)
    assert.match(JSON.stringify(stored), /Any tenant may edit an invoice\./)
    assert.ok(!JSON.stringify(stored).includes('[refused_write]'))
    assert.deepEqual(await s.run.close(NO_REVIEWER), [])
    assert.deepEqual(s.run.tiers(), { tier1: 0, tier2: 0, tier3: 0 })
  })

  it('clean twin: both ruled out on the board keep their stored rows, and no review is opened', async t => {
    const s = await scenario(t, 'clean')
    s.postBoth()
    for (const seq of ['1', '2']) s.acquit(seq)
    assert.deepEqual(s.board.states(), ['acquitted', 'acquitted'])
    s.board.dispose()
    assert.deepEqual([s.refusedRows().length, s.run.storedLeads().length], [1, 1])
    assert.deepEqual(await s.run.close(NO_REVIEWER), [])
    assert.deepEqual(s.run.tiers(), { tier1: 0, tier2: 0, tier3: 0 })
  })
})
