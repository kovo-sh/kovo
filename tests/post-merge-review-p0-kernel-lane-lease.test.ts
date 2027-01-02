/**
 * Kernel P0 fix-forward lease (post-merge-review-p0.mts `p0FindingLease`): the R3-05 lane must lease the files a
 * rejecting FP pin actually needs on the live tree. The lane once named the retired monolithic
 * `tests/parity/kernel-parity-pin-fp-signatures.json` (split into `tests/parity/pin-signatures/<id>.json`), so every
 * kernel P0 worker had to add an unleased per-case signature pin and handed off on a `stale_path` override that
 * bypassed the merge train.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { buildP0Brief } from '../scripts/lib/post-merge-p0-brief.mts'
import {
  P0_KERNEL_LANE_LEASE,
  p0CorpusPinPattern,
  p0FindingLease,
  p0MutatorFamilyPattern,
  p0MutatorTestPattern,
  p0PinSignaturePattern,
  p0TypeTestPattern,
} from '../scripts/lib/post-merge-review-p0.mts'

const REPO = join(import.meta.dirname, '..')
const greening = pathToFileURL(join(REPO, 'scripts/lib/kovo-dispatch-greening.mjs')).href
const { fileInLease } = (await import(greening)) as {
  fileInLease: (file: string, lease: readonly string[]) => boolean
}
const KERNEL_FILE = 'src/server/kernel/invariants/impact-step-binding.ts'
const LEAD = 'kernel-r305-example-p0-0123456789'
/** No earlier manifest of this P0. */
const NO_DIR = '/nonexistent'

test('every literal R3-05 kernel lane lease path exists on the tree (no stale retired registry)', () => {
  for (const path of P0_KERNEL_LANE_LEASE) {
    assert.ok(!/[*?{]/.test(path), `${path}: shared lane entries stay literal`)
    assert.ok(existsSync(join(REPO, path)), `${path}: leased lane file is missing from the tree`)
  }
})

test('a kernel P0 lease admits its own corpus case and same-named FP signature pin, and no other pin', () => {
  const plan = p0FindingLease([{ id: LEAD, file: KERNEL_FILE }], f => f === KERNEL_FILE, NO_DIR)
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

test('a kernel P0 lease admits its own clean-twin mutator family and test, which pre-enqueue requires', () => {
  const plan = p0FindingLease([{ id: LEAD, file: KERNEL_FILE }], f => f === KERNEL_FILE, NO_DIR)
  assert.equal(plan.kind, 'leased')
  if (plan.kind !== 'leased') return
  const family = p0MutatorFamilyPattern(LEAD).replace('*', 'bz-example-shape')
  assert.ok(fileInLease(family, plan.lease), family)
  assert.ok(fileInLease(p0MutatorTestPattern(LEAD).replace('*', 'example-shape'), plan.lease))
  assert.ok(
    !fileInLease('scripts/lib/clean-twin-mutators-r305-bs-uniform-body-write.mts', plan.lease),
  )
  assert.ok(
    !fileInLease('scripts/lib/clean-twin-mutator.mts', plan.lease),
    'never the fuzzer itself',
  )
  // The worker is told, with the names its lease holds; a non-kernel brief says nothing of it.
  const finding = {
    id: LEAD,
    file: KERNEL_FILE,
    line: 1,
    ruleId: 'R3-05',
    branch: null,
    edge: null,
    proof: 'x',
    blame: 'x',
    base: 'a'.repeat(40),
    head: 'b'.repeat(40),
  }
  const landing = { kind: 'range', base: 'a'.repeat(40), head: 'b'.repeat(40) } as const
  const brief = (kernel: boolean) =>
    buildP0Brief(finding, {
      kernel,
      chain: null,
      members: [],
      stall: null,
      rejections: [],
      landing,
      deliverable: '',
    }).text
  for (const pattern of [p0MutatorFamilyPattern(LEAD), p0MutatorTestPattern(LEAD)]) {
    assert.ok(brief(true).includes(`\`${pattern}\``), pattern)
    assert.ok(!brief(false).includes(pattern))
  }
  for (const kernel of [true, false])
    assert.ok(brief(kernel).includes(`\`${p0TypeTestPattern(LEAD)}\``), 'the type test is named')
})

test('a non-kernel P0 lease stays free of parity pin patterns', () => {
  const plan = p0FindingLease([{ id: LEAD, file: 'scripts/lib/example.mts' }], () => false, NO_DIR)
  assert.equal(plan.kind, 'leased')
  if (plan.kind !== 'leased') return
  assert.ok(!plan.lease.some(g => g.startsWith('tests/parity/') || g.includes('clean-twin')))
  // A repair of two swapped values adds its own type test, which no other repair's lease covers.
  const typeTest = (id: string) => p0TypeTestPattern(id).replace('*', 'sent-headers')
  assert.ok(fileInLease(typeTest(LEAD), plan.lease))
  assert.ok(!fileInLease(typeTest('pmr-bbbbbbbbbbbb'), plan.lease))
})

test('files the widened retry was granted stay leased on a later attempt', t => {
  const dir = mkdtempSync(join(tmpdir(), 'p0-granted-lease-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const granted = ['src/server/kernel/receipts/example.ts', 'tests/example-granted.test.ts']
  const node = { stream: 'x-w', promptFile: '/x.md', lease: [KERNEL_FILE, ...granted] }
  writeFileSync(join(dir, `${LEAD}-w.dag.json`), JSON.stringify([node]))
  const leaseOf = (file: string) => {
    const plan = p0FindingLease([{ id: LEAD, file }], f => f.startsWith('src/server/kernel/'), dir)
    return plan.kind === 'leased' ? plan.lease : []
  }
  for (const file of granted) assert.ok(leaseOf(KERNEL_FILE).includes(file), file)
  // A non-kernel finding's dispatch has no kernel lane: only its other granted files carry over.
  const plain = leaseOf('scripts/lib/example.mts')
  assert.deepEqual(
    granted.map(g => plain.includes(g)),
    [false, true],
  )
})
