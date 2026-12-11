/**
 * One destructive-action verb set (`core/scope/destructive-action-tokens.ts`) drives lease body scans, lease-side
 * JSON-RPC classification, and admission JSON-RPC classification; identifier tokens split case-sensitively so
 * `wallet.transfer` escalates while `ui.dropdownOptions` stays a plain call. One reserved board-handle list
 * (`boardReservedHandles`) drives specialist-post admission and peer/mention routing.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { boardReservedHandles, boardSystemHandles } from '../src/domain.ts'
import { evaluateLeaseEligibility } from '../src/server/approval-pattern.ts'
import { inspectJsonRpcPayload } from '../src/server/boundary/transport/request-admission-mutation.ts'
import { hasDestructiveActionToken } from '../src/server/core/scope/destructive-action-tokens.ts'
import {
  ExecBoardManager,
  type ExecBoardHost,
} from '../src/server/orchestration/frontier/exec-board.ts'
import { resolveBoardPost } from '../src/server/storage/repos/runs-board.ts'
import type { RunsFacadeHost } from '../src/server/storage/repos/runs-host.ts'
import type { Run } from '../src/server/storage/store-session.ts'

const JSON_CT = { 'content-type': 'application/json' }
const rpc = (method: string) => JSON.stringify({ jsonrpc: '2.0', id: 1, method })

const CASES: ReadonlyArray<readonly [string, boolean]> = [
  ['wallet.transfer', true],
  ['user.delete', true],
  ['account/deleteUser', true],
  ['HTTPDelete', true],
  ['session_revoke', true],
  ['ui.dropdownOptions', false],
  ['getAccountBalance', false],
  ['eth_getBalance', false],
  ['undeleteDraft', false],
]

describe('destructive-action identifier tokens', () => {
  for (const [method, destructive] of CASES) {
    test(`${method} -> ${destructive ? 'destructive' : 'non-destructive'} on every consumer`, () => {
      assert.equal(hasDestructiveActionToken(method), destructive)
      const inspection = inspectJsonRpcPayload(rpc(method), JSON_CT)
      assert.equal(inspection.isJsonRpc, true)
      assert.equal(inspection.hasMutationMethod, true, 'a method name never proves a read')
      assert.equal(inspection.hasDestructiveMethod, destructive)
      const lease = evaluateLeaseEligibility({
        scope: 'route',
        method: 'POST',
        pathAndQuery: '/rpc/v1',
        body: rpc(method),
        headers: JSON_CT,
      })
      assert.equal(lease.eligible, !destructive, `${method}: ${lease.reason ?? ''}`)
    })
  }
})

describe('board reserved handles', () => {
  test('canonical list is system handles plus system and all', () => {
    assert.deepEqual(
      new Set(boardReservedHandles),
      new Set([...boardSystemHandles, 'system', 'all']),
    )
  })

  test('exec-board routing and runs-board specialist admission both honor every reserved handle', () => {
    const board = new ExecBoardManager({} as ExecBoardHost)
    for (const handle of boardReservedHandles) {
      assert.equal(board.isPeerBoardHandle(handle), false, handle)
      assert.throws(
        () =>
          resolveBoardPost(
            {} as RunsFacadeHost,
            {} as Run,
            { authorHandle: handle, authorRole: 'specialist', kind: 'note', body: 'hi' },
            [],
          ),
        /system actor handle/,
        handle,
      )
    }
    assert.equal(board.isPeerBoardHandle('bola'), true)
  })
})
