/**
 * SSRF / outbound-fetch and file-boundary / path-traversal Mode D routing (hermetic, <5s, no network):
 *   (a) the file-boundary recipe teaches `ctx.prove.fileBoundary` with the lab FS sentinel;
 *   (b) an `oob_external_blind_webhook_only` rejection keeps that exact `failedStage` (never `receipt_unbuildable` /
 *       `baseline_unhealthy`) and carries the Mode D `ctx.prove.oob` pivot hint;
 *   (c) unrelated rejections keep their existing routing (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { fileBoundaryProveRecipe } from '../src/server/engine/swarm-unit-planning.ts'
import {
  OOB_BLIND_WEBHOOK_PIVOT_HINT,
  oobBoundaryStageOf,
  withOobBoundaryPivot,
} from '../src/server/engine/verify-reject-telemetry.ts'

describe('file-boundary Mode D recipe', () => {
  it('the file-boundary recipe is ctx.prove.fileBoundary with the lab FS sentinel', () => {
    const r = fileBoundaryProveRecipe()
    for (const token of [
      'ctx.prove.fileBoundary',
      '{{sentinelPath}}',
      'out_of_root_read',
      'archive_slip',
    ])
      assert.ok(r.includes(token), token)
  })
})

describe('oob_external_blind_webhook_only stage preservation', () => {
  const receiptReason =
    'oob_external_blind_webhook_only: no K4 boundary tier (readback / IMDS) on the carrier.'

  for (const failedStage of ['receipt_unbuildable', 'baseline_unhealthy', 'claims_missing']) {
    it(`a ${failedStage} relabel keeps the exact boundary stage + Mode D pivot`, () => {
      const verdict = {
        reason: failedStage,
        rejectedBy: 'receipt',
        detail: `Host proof rejected: ${receiptReason}`,
      }
      const out = withOobBoundaryPivot(
        {
          codes: { failedStage, rejectedBy: 'receipt' },
          diag: { usageHint: 'generic' },
          adj: null,
        },
        [verdict, null, 'kernel rejected script'],
      )
      assert.deepEqual(out.codes, {
        failedStage: 'oob_external_blind_webhook_only',
        rejectedBy: 'receipt',
      })
      assert.equal(out.diag.usageHint, OOB_BLIND_WEBHOOK_PIVOT_HINT)
      assert.equal(out.adj, null)
    })
  }

  it('an adjudicated rejection carrying the code gets the pivot as its recovery hint', () => {
    const adj = { reason: receiptReason, rejectedBy: 'oob_custody', recoveryHint: 'generic' }
    const out = withOobBoundaryPivot(
      {
        codes: { failedStage: 'transcript_adjudication_rejected', rejectedBy: 'oob_custody' },
        diag: {},
        adj,
      },
      [{ reason: 'receipt_unbuildable' }, adj, receiptReason],
    )
    assert.equal(out.codes.failedStage, 'oob_external_blind_webhook_only')
    assert.equal(out.adj?.recoveryHint, OOB_BLIND_WEBHOOK_PIVOT_HINT)
  })

  it('the pivot hint names ctx.prove.oob + readbackJsonUrl + readback + imdsUrl within the 320-char bound', () => {
    for (const token of ['ctx.prove.oob', '{{readbackJsonUrl}}', 'readback:', '{{imdsUrl}}'])
      assert.ok(OOB_BLIND_WEBHOOK_PIVOT_HINT.includes(token), token)
    assert.ok(OOB_BLIND_WEBHOOK_PIVOT_HINT.length <= 320)
  })

  it('never fires on other rejections or embedded sub-tokens (0 FP)', () => {
    const rejection = {
      codes: { failedStage: 'receipt_unbuildable', rejectedBy: 'receipt' },
      diag: {},
      adj: null,
    }
    const fields = [{ reason: 'receipt_unbuildable', detail: 'oob_missing_inert_control' }, null, 7]
    assert.equal(withOobBoundaryPivot(rejection, fields), rejection)
    assert.equal(oobBoundaryStageOf(['xoob_external_blind_webhook_only_y']), null)
  })
})
