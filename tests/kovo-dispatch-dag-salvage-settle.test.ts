/**
 * pmr-54bd11557955: runDagDispatch's runNode publishes the early-failure hook's `{ exit, detail }` verbatim. A
 * deliverable-fault retry whose recheck names a real FAIL returns exit 1 / deliverable-check-failed; the caller used
 * to drop it and republish the stale INFRA_FAULT_EXIT row, so a failed branch was retried as a no-verdict fault.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { settleNodeResult } from '../scripts/lib/dag-runner.mts'
import {
  DELIVERABLE_CHECK_FAILED_DETAIL,
  DELIVERABLE_CHECK_INFRA_FAULT_DETAIL,
} from '../scripts/lib/host-deliverable-gate.mts'
import { INFRA_FAULT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'

const row = { exit: INFRA_FAULT_EXIT, detail: DELIVERABLE_CHECK_INFRA_FAULT_DETAIL, repaired: 0 }

test('a recheck FAIL publishes the branch verdict (exit 1), never the stale infra fault', () => {
  const out = { exit: 1, detail: DELIVERABLE_CHECK_FAILED_DETAIL, salvaged: false }
  assert.deepEqual(settleNodeResult(row, out), {
    exit: 1,
    detail: DELIVERABLE_CHECK_FAILED_DETAIL,
    repaired: 0,
  })
})

test('an unchanged outcome keeps the row; a salvaged one is ok', () => {
  const same = { exit: row.exit, detail: row.detail, salvaged: false }
  assert.deepEqual(settleNodeResult(row, same), row)
  assert.deepEqual(settleNodeResult(row, { exit: 0, detail: null, salvaged: true }), {
    exit: 0,
    detail: null,
    repaired: 0,
    salvaged: true,
  })
})
