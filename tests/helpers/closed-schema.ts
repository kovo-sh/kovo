/** A spec that bounds an operation's inputs, for tests of what a verdict closes once they are known. */
import assert from 'node:assert/strict'
import type { RunSurfaceLedger } from '../../src/server/core/coverage/run-surface-ledger.ts'

/** What a spec declares on an operation that takes a credential and no other parameter outside its path. */
export const CREDENTIAL_SLOT = { name: 'Authorization', location: 'header' } as const

/** Declare that schema on each `METHOD /path` the ledger already holds; it names no new operation. */
export function declareClosedSchema(
  ledger: RunSurfaceLedger,
  origin: string,
  ...ops: readonly string[]
): void {
  for (const op of ops) {
    const [method = '', path = ''] = op.split(' ')
    const named = ledger.identityOf({ origin, method, path })
    assert.ok(named.kind === 'identified', op)
    ledger.recordParamSlots(named.identity.key, [CREDENTIAL_SLOT])
    assert.ok((ledger.operation(named.identity.key)?.paramSlots.length ?? 0) > 0, `${op}: recorded`)
  }
}
