// @kernel
/**
 * pmr-900961faee73 / pmr-b0fdd3c48020: the RBAC custody-row walks (self-set widening over same-credential reads and
 * own-row exclusion over the owner listing / page-gate readback) run over the registered bounded JSON walk. Anchors
 * nested past the retired silent depth-6 stop are seen, and a `budget_exhausted` walk fails closed (never confirms).
 */
import { inputWithWireText } from './helpers/wire-text-fixtures.ts'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
  leafVisitor,
  walkJsonBounded,
} from '../src/server/kernel/support/bounded-json-walk.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'

const CORPUS_DIR = join(dirname(fileURLToPath(import.meta.url)), 'parity', 'corpus')
const OWN_PROFILE_FILE = 'r305-c32-review-pmr-deep-own-profile-anchor-self-mutation-fp.json'
const LISTING_FILE = 'r305-c32-review-pmr-deep-listing-custody-anchor-self-mutation-fp.json'

function pinInput(file: string, id: string): IntraTenantRbacInput {
  const doc = JSON.parse(readFileSync(resolve(CORPUS_DIR, file), 'utf8')) as {
    c32Pins: Array<{ id: string; input: IntraTenantRbacInput }>
  }
  const pin = doc.c32Pins.find(p => p.id === id)
  assert.ok(pin, `${file}: missing pin ${id}`)
  return structuredClone(pin.input)
}
/** Evaluates a (possibly mutated) pin with each exchange's wire text derived from its final `responseJson`. */
const evalWire = (input: IntraTenantRbacInput) => evaluateIntraTenantRbac(inputWithWireText(input))
/** Fixture-mutable exchange (pins are deep-cloned per test). */
type MutableExchange = {
  -readonly [K in keyof IntraTenantRbacExchange]: IntraTenantRbacExchange[K]
}
const txEntry = (input: IntraTenantRbacInput, id: string): MutableExchange => {
  const hit = (input.transcript ?? []).find(t => t.exchangeId === id)
  assert.ok(hit, `transcript entry ${id}`)
  return hit
}
/** `leaf` wrapped under `depth` single-key objects (the leaf record itself sits at JSON depth `depth`). */
const nestAt = (depth: number, leaf: unknown): unknown =>
  Array.from({ length: depth }, (_, i) => `level${i}`).reduceRight<unknown>(
    (acc, k) => ({ [k]: acc }),
    leaf,
  )
/** Scalar padding that alone exceeds the registered node budget. */
const overBudgetPadding = (): number[] =>
  Array.from({ length: KERNEL_JSON_WALK_MAX_NODES + 1 }, (_, i) => i)
const OWN_RECORD = { id: 'u_member3', displayName: 'member', email: 'member@example.test' }

test('@kernel bounded walk: onObjectEnd fires post-order for every unpruned object, never after a stop', () => {
  const inner = { b: 1 },
    elem = { d: 2 },
    root = { a: inner, c: [elem] }
  const ended: unknown[] = []
  const walk = walkJsonBounded(
    root,
    leafVisitor(() => undefined, { onObjectEnd: o => ended.push(o) }),
  )
  assert.equal(walk.kind, 'complete')
  assert.deepEqual(ended, [inner, elem, root])
  const stoppedEnds: unknown[] = []
  const exhausted = walkJsonBounded(
    { pad: overBudgetPadding() },
    leafVisitor(() => undefined, { onObjectEnd: o => stoppedEnds.push(o) }),
  )
  assert.equal(exhausted.kind, 'budget_exhausted')
  assert.deepEqual(stoppedEnds, [])
})

test('@kernel self-set widening sees own records up to the registered depth and fails closed past it', () => {
  const fpId = 'fp-pmr-deep-own-profile-anchor-self-patch',
    tpId = 'tp-pmr-deep-own-profile-anchor-mutating-owner-user'
  const deepest = KERNEL_JSON_WALK_MAX_DEPTH - 1
  const fp = pinInput(OWN_PROFILE_FILE, fpId)
  txEntry(fp, 'member_own_profile').responseJson = nestAt(deepest, OWN_RECORD)
  const fpRes = evalWire(fp)
  assert.equal(fpRes.confirmed, false, 'own record at the deepest walkable depth must widen self')
  assert.equal(fpRes.rejectedBy, 'intervening_role_mutation')

  const tp = pinInput(OWN_PROFILE_FILE, tpId)
  txEntry(tp, 'member_own_profile').responseJson = nestAt(deepest, OWN_RECORD)
  assert.equal(evalWire(tp).confirmed, true, 'clean twin within budget confirms')

  for (const [label, body] of [
    ['depth', nestAt(KERNEL_JSON_WALK_MAX_DEPTH, OWN_RECORD)],
    ['nodes', { ...OWN_RECORD, id: 'u_other9', email: 'x@example.test', pad: overBudgetPadding() }],
  ] as const) {
    const over = pinInput(OWN_PROFILE_FILE, tpId)
    txEntry(over, 'member_own_profile').responseJson = body
    const res = evalWire(over)
    assert.equal(
      res.confirmed,
      false,
      `${label}-exhausted same-credential read leaves self unproven`,
    )
    assert.equal(res.rejectedBy, 'sibling_not_collection_read_gate')
  }
})

test('@kernel own-row exclusion fails closed when the owner listing walk is exhausted', () => {
  const tpId = 'tp-pmr-deep-listing-anchor-mutating-owner-user'
  assert.equal(evalWire(pinInput(LISTING_FILE, tpId)).confirmed, true)
  const over = pinInput(LISTING_FILE, tpId)
  const list = txEntry(over, 'owner_list_users')
  list.responseJson = { ...(list.responseJson as object), pad: overBudgetPadding() }
  const res = evalWire(over)
  assert.equal(res.confirmed, false, 'an unseen listing remainder may hide the actor own row')
  assert.equal(res.rejectedBy, 'sibling_not_collection_read_gate')
})

test('@kernel page-gate readback self-mutation veto fails closed when the readback walk is exhausted', () => {
  const tpId = 'tp-pmr-page-gate-deep-listing-anchor-org-setting'
  assert.equal(evalWire(pinInput(LISTING_FILE, tpId)).confirmed, true)
  const over = pinInput(LISTING_FILE, tpId)
  // The same padding in both reads: an unrelated member present in only one read is itself no stable readback slot.
  for (const read of [over.beforeReadExchange, over.afterReadExchange] as MutableExchange[])
    read.responseJson = { ...(read.responseJson as object), pad: overBudgetPadding() }
  const res = evalWire(over)
  assert.equal(res.confirmed, false)
  assert.equal(res.rejectedBy, 'page_gate_self_mutation')
  assert.match(res.reason ?? '', /custody walk exhausted/)
})
