/**
 * @kernel
 * R3-05 `c60-b50602e34c`: `tenancy_canary` `write` mode credits an owner readback only while the write holds over every
 * later owner read of the object (`support/write-held.ts`). A clean app that serves the value once from a cache and then
 * drops it used to confirm. Each round runs Stage 1 -> 2 -> 3 (`settleTenancyControls`) by hand.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { admitTenancyClaim } from '../src/server/kernel/oracles/tenancy-canary-admission.ts'
import { verifyProbeAndBaseline } from '../src/server/kernel/oracles/tenancy-canary-probe.ts'
import { settleTenancyControls } from '../src/server/kernel/oracles/tenancy-canary-settlement.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  corpusTenancyInput,
  loadInlineTenancyCorpus,
  type PinnedCorpusCase,
} from './helpers/ep-corpus-tenancy-input.ts'

const base = corpusTenancyInput(
  JSON.parse(
    readFileSync(
      join(import.meta.dirname, 'parity/corpus/v10-tenancy-canary-cross-tenant-write-tp.json'),
      'utf8',
    ),
  ) as PinnedCorpusCase,
)
const before = base.beforeReadExchange!
const after = base.afterReadExchange!
const HELD = 'write did not hold'

/** A copy of `x` at `seq` (`seq` alone orders the unstamped corpus round). */
const at = (
  x: TenancyCanaryExchange,
  seq: number,
  over: Partial<TenancyCanaryExchange> = {},
): TenancyCanaryExchange => ({ ...x, exchangeId: `later_${seq}`, seq, ...over })
const json = (body: unknown): Partial<TenancyCanaryExchange> => ({
  responseBody: JSON.stringify(body),
  responseJson: body,
})
const shown = (seq: number) => at(after, seq)
const reverted = (seq: number) =>
  at(after, seq, json({ id: 'item_a2', tenant_id: 'tenant-a', name: 'original' }))
/** The owner's own edit of the object. */
const edit = (seq: number, over: Partial<TenancyCanaryExchange> = {}) =>
  at(after, seq, {
    method: 'PATCH',
    requestBody: { name: 'original' },
    ...json({ ok: true }),
    ...over,
  })

const settle = (...later: readonly TenancyCanaryExchange[]): string => settleRound(base, later)
function settleRound(base: TenancyCanaryInput, later: readonly TenancyCanaryExchange[]): string {
  const input: TenancyCanaryInput = { ...base, transcript: [...(base.transcript ?? []), ...later] }
  const probe = input.probeExchange
  const probeFact = buildOracleFactGraph([probe]).exchangesById.get(oracleFactId(probe))!
  const admitted = admitTenancyClaim(input, 'write', probeFact)
  if (admitted.kind === 'rejected') return `stage1 ${admitted.verdict.rejectedBy}`
  const probed = verifyProbeAndBaseline(admitted)
  if (probed.kind === 'rejected') return `stage2 ${probed.verdict.rejectedBy}`
  const v = settleTenancyControls(probed)
  if (v.confirmed) return 'confirmed'
  return v.reason.includes(HELD) ? `not held: ${v.rejectedBy}` : `${v.rejectedBy}: ${v.reason}`
}
const NOT_HELD = 'not held: mutation_canary_not_in_bound_object'

test('FP: a write served to one owner read and reverted in a later one is rejected', () => {
  assert.equal(settle(reverted(9)), NOT_HELD)
  assert.equal(settle(shown(9), reverted(10)), NOT_HELD, 'every later read counts')
})
test('FP: a later owner read that is denied or gone never shows the write', () => {
  for (const status of [403, 404, 500])
    assert.equal(settle(at(after, 9, { status, ...json({ error: 'x' }) })), NOT_HELD)
})
test('FP: a refused or queued later write, or one sent after the reverted read, excuses nothing', () => {
  assert.equal(settle(edit(9, { status: 403 }), reverted(10)), NOT_HELD)
  assert.equal(settle(edit(9, { status: 202 }), reverted(10)), NOT_HELD)
  assert.equal(settle(reverted(9), edit(10)), NOT_HELD)
  const elsewhere = edit(9, { path: '/api/items/item_a9' })
  assert.equal(settle(elsewhere, reverted(10)), NOT_HELD, 'a write to another object')
})
test('TP twin: no later read, or a value every later owner read still shows, confirms', () => {
  assert.equal(before.actorPersona, after.actorPersona)
  assert.equal(settle(), 'confirmed')
  assert.equal(settle(shown(9), shown(10)), 'confirmed')
})
test('TP twin: a value that changes only after a recorded later write by another request confirms', () => {
  assert.equal(settle(edit(9), reverted(10)), 'confirmed')
  const removed = edit(9, { method: 'DELETE', status: 204, responseBody: '' })
  const gone = at(after, 10, { status: 404, ...json({ error: 'not_found' }) })
  assert.equal(settle(shown(8), removed, gone), 'confirmed', 'a cleanup')
})
test('TP twin: a later owner read of another object is no read of the target', () => {
  assert.equal(settle(at(reverted(9), 9, { path: '/api/items/item_a9' })), 'confirmed')
})

// Each credit leg (JSON record, server-rendered page, CSV export, form write) re-reads a later owner read its own way.
const writeTps = loadInlineTenancyCorpus().filter(
  c => c.side === 'tp' && (c.tenancyPin as { readonly mode?: string }).mode === 'write',
)
/** `x` read again by the owner after every exchange of the round. */
const again = (x: TenancyCanaryExchange): TenancyCanaryExchange => ({
  ...x,
  exchangeId: 'again',
  seq: 10_000,
  ...(x.sentOrder === undefined ? {} : { sentOrder: 100_000, doneOrder: 100_001 }),
})
test('TP twin: every write case of the corpus still confirms when the owner repeats the credited read', () => {
  assert.ok(
    writeTps.some(c => c.id === 'tp-surv1-ct-lie-owner-anchor-write-tp'),
    'a page round',
  )
  for (const c of writeTps) {
    const input = corpusTenancyInput(c)
    assert.equal(settleRound(input, [again(input.afterReadExchange!)]), 'confirmed', c.id)
  }
})
test('FP: every write case of the corpus rejects once a later owner read shows the prior value', () => {
  for (const c of writeTps) {
    const input = corpusTenancyInput(c)
    assert.equal(settleRound(input, [again(input.beforeReadExchange!)]), NOT_HELD, c.id)
  }
})
test('FP: a later JSON body with a repeated key is two readings, never a page that shows the write', () => {
  const page = writeTps.find(c => c.id === 'tp-surv1-ct-lie-owner-anchor-write-tp')!
  const input = corpusTenancyInput(page)
  const responseBody = `{"name":"old","name":"${input.mutationCanary!}"}`
  const twice = { ...again(input.afterReadExchange!), responseBody }
  assert.equal(settleRound(input, [twice]), NOT_HELD)
})
