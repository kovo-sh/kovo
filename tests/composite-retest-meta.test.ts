/**
 * Shared composite patch-retest resolver (`src/shared/composite-retest-meta.ts`): the UI DAG summary and
 * the signed ProofReceipt export resolve "patch broke at hop …" through this one fail-closed path.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { resolveCompositeRetestMeta } from '../src/shared/composite-retest-meta.ts'

const retest = (over: Record<string, unknown>) => ({
  id: 'rt-new',
  verdict: 'fixed',
  summary: '',
  evidenceIds: [] as string[],
  ...over,
})

describe('resolveCompositeRetestMeta fail-closed rules', () => {
  it('newest retest outranks a stale proof_receipt patchBrokeHopId', () => {
    const stale = { patchBrokeHopId: 'hop-stale', compositeVerdict: 'fixed', retestRunId: 'rt-old' }
    const meta = resolveCompositeRetestMeta(stale, retest({ verdict: 'reproduced' }))
    assert.equal(meta.patchBrokeHopId, null)
    assert.equal(meta.patchRetestVerdict, 'reproduced')
    assert.equal(
      resolveCompositeRetestMeta(stale, retest({ verdict: 'fixed' })).patchBrokeHopId,
      null,
      'unmatched spec meta is ignored',
    )
  })

  it('reproduced / inconclusive retests never carry a hop, even with a legacy summary', () => {
    for (const verdict of ['reproduced', 'inconclusive']) {
      const meta = resolveCompositeRetestMeta(
        {},
        retest({ verdict, summary: 'patchBrokeHopId: hop-2' }),
      )
      assert.equal(meta.patchBrokeHopId, null, verdict)
      assert.equal(meta.patchRetestVerdict, verdict)
    }
    const structured = resolveCompositeRetestMeta(
      {},
      retest({ verdict: 'fixed', compositeVerdict: 'still_vulnerable', patchBrokeHopId: 'hop-2' }),
    )
    assert.equal(structured.patchBrokeHopId, null)
    assert.equal(structured.patchRetestVerdict, 'reproduced')
    const unknown = resolveCompositeRetestMeta(
      { patchBrokeHopId: 'hop-1' },
      retest({ verdict: 'weird' }),
    )
    assert.equal(
      unknown.patchBrokeHopId,
      null,
      'unknown verdict on an existing retest fails closed',
    )
  })

  it('legacy summary parser runs only for unstructured fixed retests', () => {
    assert.equal(
      resolveCompositeRetestMeta({}, retest({ summary: 'ok patchBrokeHopId = "hop-2" done' }))
        .patchBrokeHopId,
      'hop-2',
    )
    assert.equal(
      resolveCompositeRetestMeta({}, retest({ summary: 'xpatchBrokeHopId: hop-2' }))
        .patchBrokeHopId,
      null,
      'needle must start a token',
    )
    const structured = retest({ summary: 'patchBrokeHopId: hop-2', patchBrokeHopId: null })
    assert.equal(
      resolveCompositeRetestMeta({}, structured).patchBrokeHopId,
      null,
      'structured null wins over summary prose',
    )
  })

  it('structured hop survives a fixed verdict; spec meta applies only without a retest or when it matches', () => {
    assert.equal(
      resolveCompositeRetestMeta(
        {},
        retest({ compositeVerdict: 'fixed', patchBrokeHopId: ' hop-1 ' }),
      ).patchBrokeHopId,
      'hop-1',
    )
    assert.equal(
      resolveCompositeRetestMeta({ patchBrokeHopId: 'hop-3' }, undefined).patchBrokeHopId,
      'hop-3',
    )
    const matched = {
      compositeRetest: {
        compositeVerdict: 'fixed',
        patchBrokeHopId: 'hop-3',
        retestRunId: 'rt-new',
      },
    }
    assert.equal(resolveCompositeRetestMeta(matched, retest({})).patchBrokeHopId, 'hop-3')
  })
})
