/**
 * Remediation / verify DAG (Council 15 Phase 2B), compile-time half: the run board takes the leaf port's inline verdict
 * payload. The import-edge half (type-only kernel edges, no upward exec-verify edge, leaf
 * `core/ports/remediation-and-verify.ts`) is `scripts/static-invariants/dag-remediation-and-verify.mts`.
 */
import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import type { InlineVerificationVerdictPost } from '../src/server/core/ports/remediation-and-verify.ts'
import type { RunBoardPoster } from '../src/server/orchestration/run-board-posts.ts'

describe('remediation/verify port', () => {
  test('the board takes the inline verdict payload', () => {
    const payload: InlineVerificationVerdictPost = {
      replaySpecId: 'spec-1',
      title: 'IDOR',
      status: 'confirmed',
      attempt: 1,
    }
    const forwarded: Parameters<RunBoardPoster['postVerificationVerdict']>[1] = payload // compile-time contract
    assert.equal(forwarded.replaySpecId, 'spec-1')
  })
})
