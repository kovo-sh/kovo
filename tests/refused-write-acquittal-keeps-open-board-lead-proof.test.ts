/**
 * A shared-explore write the host refused is one open row of the run's `RefusedWriteFrontier`, never a board lead nor a
 * stored post, whatever its worker does next, while a sibling's own lead on the same operation is stored as its own and
 * settles alone. The post-loop review argues neither: no live effect was sealed. Real refusal sink, board, store and review.
 */
import assert from 'node:assert/strict'
import { after, before, describe, it, type TestContext } from 'node:test'
import { createSeamScanSharedHost, type SeamScanSharedHost } from './helpers/seam-scan-runtime.ts'
import {
  openTwoRoleRun,
  startTwoRoleFixture,
  type ScriptedReviewer,
} from './helpers/two-role-verifier-fixture.ts'

const SHAPE = '/api/invoices/:id'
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
  /** Worker A's refused write beside worker B's own reading of the same operation (lead #1). */
  const postBoth = (): void => {
    board.refuseWrite('w-a', 'PATCH', SHAPE)
    ok('w-b', 'lead', 'src/billing', '--route', `PATCH ${SHAPE}`, 'Any tenant may edit an invoice.')
  }
  const storedPosts = (): readonly string[] =>
    run.storage.listBoardMessages(run.run.id, {}).map(m => m.body)
  return { run, board, ok, postBoth, storedPosts }
}

const ROW = {
  method: 'PATCH',
  pathTemplate: SHAPE,
  refusal: { kind: 'shared_recon_destructive' },
}

describe('a refused write and an open lead on the same operation', () => {
  it('the refused write is one open frontier row, never a post, whatever its worker does next', async t => {
    const s = await scenario(t, 'vulnerable')
    for (let i = 0; i < 2; i += 1) s.board.refuseWrite('w-a', 'PATCH', SHAPE)
    s.ok('w-a', 'fact', '--basis', 'source_only', 'moving on')
    assert.deepEqual(s.board.refusedWrites(), [ROW])
    assert.deepEqual(s.board.states(), [])
    assert.ok(!s.storedPosts().some(body => body.includes('[refused_write')))
    assert.deepEqual(s.run.storedLeads(), [])
  })

  for (const twin of ['vulnerable', 'clean'] as const)
    it(`${twin}: only the worker's own lead is posted and stored, and no review is opened`, async t => {
      const s = await scenario(t, twin)
      s.postBoth()
      assert.deepEqual(s.board.states(), ['open'])
      assert.deepEqual(s.board.refusedWrites(), [ROW])
      s.board.dispose()
      const stored = s.run.storedLeads()
      assert.equal(stored.length, 1)
      assert.match(JSON.stringify(stored), /Any tenant may edit an invoice\./)
      assert.deepEqual(await s.run.close(NO_REVIEWER), [])
      assert.deepEqual(s.run.tiers(), { tier1: 0, tier2: 0, tier3: 0 })
    })
})
