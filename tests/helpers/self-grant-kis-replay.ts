/**
 * The one save -> sanitize -> read -> replay path of a `self_role_grant` capsule under test, over the production codec
 * (`saveKernelInputSnapshot`, `readKernelInputSnapshot`) and the unchanged kernel (`evaluateSnapshot`).
 */
import assert from 'node:assert/strict'
import { kisExchanges } from '../../src/server/storage/schema.ts'
import type { SelfGrantSettlementPorts } from '../../src/server/verify/coding-prove/prove-self-grant-settlement.ts'
import {
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { evaluateSnapshot } from '../../src/server/verify/replay/kis-evaluate-snapshot.ts'
import { kisParityOf } from '../../src/server/verify/replay/kis-live-parity.ts'
import { realRunStore } from './real-run-store.ts'

/** `live` persisted in the run store through the one save path and read back; `json`: everything the store holds of it. */
export function persistCapsule(live: KernelInputSnapshotV1) {
  using teardown = new DisposableStack()
  const { store } = realRunStore(fn => teardown.defer(fn), { runs: ['r'] })
  const saved = saveKernelInputSnapshot(store, live, { runId: 'r' })
  const [row, ...more] = store.listKernelInputSnapshots('r')
  assert.ok(saved.saved && row !== undefined && more.length === 0, 'the capsule persists once')
  const read = readKernelInputSnapshot(row.snapshotJson, sha256 =>
    store.readKisExchange('r', sha256),
  )
  assert.ok(read.ok, 'the capsule reads back')
  const bodies = store.db.select({ body: kisExchanges.body }).from(kisExchanges).all()
  const json = [row.snapshotJson, ...bodies.map(e => e.body)].join('\n')
  return { read, json }
}

/** The saved copy of `live` gives its verdict and reject code again, and a second sanitize changes nothing. */
export function assertCapsuleReplays(live: KernelInputSnapshotV1, label: string): string {
  assert.equal(live.oracle, 'self_role_grant', label)
  const { read, json } = persistCapsule(live)
  const replay = evaluateSnapshot(read.snapshot)
  assert.deepEqual(
    [replay?.confirmed, replay?.rejectedBy],
    [live.verdict.confirmed, live.verdict.rejectedBy],
    label,
  )
  assert.deepEqual(kisParityOf(live, read), { kind: 'match' }, label)
  const once = sanitizeKernelInputSnapshot(live)
  assert.deepEqual(sanitizeKernelInputSnapshot(once), once, `${label}: sanitize is idempotent`)
  return json
}

const notThisFamily = (): never => {
  throw new Error('a self grant settles through its own projector tap')
}

/** A settlement's KIS port that replays every capsule it is handed, and keeps it. */
export function replayingKis(): SelfGrantSettlementPorts['kis'] & {
  readonly captured: readonly KernelInputSnapshotV1[]
} {
  const captured: KernelInputSnapshotV1[] = []
  return {
    captured,
    onCounter: () => undefined,
    kernelSnapshots: {
      kind: 'bound',
      onProjectorSettled: snapshot => {
        captured.push(snapshot)
        assertCapsuleReplays(snapshot, `settled ${snapshot.verdict.rejectedBy ?? 'confirmed'}`)
      },
      onTenancyCanaryEvaluated: notThisFamily,
      onCausalProofEvaluated: notThisFamily,
      onScenarioOracleEvaluated: notThisFamily,
      onDirectKernelEvaluated: notThisFamily,
    },
  }
}
