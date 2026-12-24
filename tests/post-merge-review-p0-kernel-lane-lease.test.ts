/**
 * Kernel P0 fix-forward lease (post-merge-review-p0.mts `p0FindingLease`): the R3-05 lane must lease the files a
 * rejecting FP pin actually needs on the live tree. The lane once named the retired monolithic
 * `tests/parity/kernel-parity-pin-fp-signatures.json` (split into `tests/parity/pin-signatures/<id>.json`), so every
 * kernel P0 worker had to add an unleased per-case signature pin and handed off on a `stale_path` override that
 * bypassed the merge train.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import {
  P0_KERNEL_LANE_LEASE,
  p0CorpusPinPattern,
  p0FindingLease,
  p0PinSignaturePattern,
} from '../scripts/lib/post-merge-review-p0.mts'

const REPO = join(import.meta.dirname, '..')
const greening = pathToFileURL(join(REPO, 'scripts/lib/kovo-dispatch-greening.mjs')).href
const { fileInLease } = (await import(greening)) as {
  fileInLease: (file: string, lease: readonly string[]) => boolean
}
const KERNEL_FILE = 'src/server/kernel/invariants/impact-step-binding.ts'
const LEAD = 'kernel-r305-example-p0-0123456789'

test('every literal R3-05 kernel lane lease path exists on the tree (no stale retired registry)', () => {
  for (const path of P0_KERNEL_LANE_LEASE) {
    assert.ok(!/[*?{]/.test(path), `${path}: shared lane entries stay literal`)
    assert.ok(existsSync(join(REPO, path)), `${path}: leased lane file is missing from the tree`)
  }
})

test('a kernel P0 lease admits its own corpus case and same-named FP signature pin, and no other pin', () => {
  const plan = p0FindingLease([{ id: LEAD, file: KERNEL_FILE }], f => f === KERNEL_FILE)
  assert.equal(plan.kind, 'leased')
  if (plan.kind !== 'leased') return
  const token = p0CorpusPinPattern(LEAD).match(/-([0-9a-f]{12})-fp\.json$/)?.[1]
  assert.ok(token, 'corpus pin pattern carries a 12-hex token')
  assert.equal(p0PinSignaturePattern(LEAD), `tests/parity/pin-signatures/*-${token}-fp.json`)
  const id = `r305-example-${token}-fp`
  assert.ok(fileInLease(`tests/parity/corpus/${id}.json`, plan.lease))
  assert.ok(fileInLease(`tests/parity/pin-signatures/${id}.json`, plan.lease))
  assert.ok(!fileInLease('tests/parity/pin-signatures/r305-other-aaaaaaaaaaaa-fp.json', plan.lease))
  assert.ok(!plan.lease.some(g => g.includes('kernel-parity-pin-fp-signatures')))
})

test('a non-kernel P0 lease stays free of parity pin patterns', () => {
  const plan = p0FindingLease([{ id: LEAD, file: 'scripts/lib/example.mts' }], () => false)
  assert.equal(plan.kind, 'leased')
  if (plan.kind !== 'leased') return
  assert.ok(!plan.lease.some(g => g.startsWith('tests/parity/')))
})
