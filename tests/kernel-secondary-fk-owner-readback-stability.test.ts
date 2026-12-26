/**
 * @kernel
 * R3-05 `c60-dc536a9fe8`: `secondary_fk_write` credits a readback only while the mutation holds over every later read of
 * the readback target by the same principal (`support/write-held.ts`). Each round runs Stage 1 -> 2 -> 3
 * (`settleSecondaryFkControls`) by hand.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import {
  isCanonicalUnfilteredCollectionRead,
  isCanonicalUnfilteredReadSingle,
} from '../src/server/kernel/oracles/tenancy-canary-primitives.ts'
import { admitSecondaryFkClaim } from '../src/server/kernel/oracles/tenancy-secondary-fk-admission.ts'
import { verifySecondaryFkReadback } from '../src/server/kernel/oracles/tenancy-secondary-fk-readback.ts'
import { settleSecondaryFkControls } from '../src/server/kernel/oracles/tenancy-secondary-fk-settlement.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'

const CHECKS = {
  isCanonicalSingle: isCanonicalUnfilteredReadSingle,
  isCanonicalPair: isCanonicalUnfilteredCollectionRead,
}
const inputOf = (id: string) =>
  corpusTenancyInput(
    JSON.parse(
      readFileSync(join(import.meta.dirname, `parity/corpus/${id}.json`), 'utf8'),
    ) as PinnedCorpusCase,
  )
/** principal_b reads the mutation on its own parent object. */
const OWNER_SIDE = inputOf('r305-dj6-s3-peer-fk-owner-readback-tp')
/** The prober reads its own attached row back. */
const PROBER_SIDE = inputOf('v10-w7-secfk-child-fk-ref-tp')

type Input = typeof OWNER_SIDE
const at = (
  x: TenancyCanaryExchange,
  seq: number,
  over: Partial<TenancyCanaryExchange> = {},
): TenancyCanaryExchange => ({ ...x, exchangeId: `later_${seq}`, seq, ...over })
const reverted = (i: Input, seq: number) =>
  at(i.afterReadExchange!, seq, {
    responseBody: i.beforeReadExchange!.responseBody!,
    responseJson: i.beforeReadExchange!.responseJson,
  })
const shown = (i: Input, seq: number) => at(i.afterReadExchange!, seq)

function settle(base: Input, ...later: readonly TenancyCanaryExchange[]): string {
  const input = { ...base, transcript: [...(base.transcript ?? []), ...later] }
  const probe = input.probeExchange
  const probeFact = buildOracleFactGraph([probe]).exchangesById.get(oracleFactId(probe))!
  const admitted = admitSecondaryFkClaim(input, probeFact, CHECKS)
  if (admitted.kind === 'rejected') return `stage1 ${admitted.verdict.rejectedBy}`
  const verified = verifySecondaryFkReadback(admitted, CHECKS)
  if (verified.kind === 'rejected') return `stage2 ${verified.verdict.rejectedBy}`
  const v = settleSecondaryFkControls(verified)
  if (v.confirmed) return 'confirmed'
  return v.reason.includes('did not hold') ? `not held: ${v.rejectedBy}` : `${v.rejectedBy}`
}
const NOT_HELD = 'not held: secondary_fk_not_persisted_in_object'

test('FP: an owner readback that a later owner read shows reverted is rejected', () => {
  assert.equal(settle(OWNER_SIDE, reverted(OWNER_SIDE, 50)), NOT_HELD)
  const two = [shown(OWNER_SIDE, 50), reverted(OWNER_SIDE, 51)]
  assert.equal(settle(OWNER_SIDE, ...two), NOT_HELD)
})
test('FP: a prober-side attach that a later read of the same list no longer shows is rejected', () => {
  assert.equal(settle(PROBER_SIDE, reverted(PROBER_SIDE, 50)), NOT_HELD)
})
test('TP twin: no later read, or a mutation every later owner read still shows, confirms', () => {
  assert.equal(settle(OWNER_SIDE), 'confirmed')
  assert.equal(settle(PROBER_SIDE), 'confirmed')
  assert.equal(settle(OWNER_SIDE, shown(OWNER_SIDE, 50), shown(OWNER_SIDE, 51)), 'confirmed')
})
test('TP twin: a value that changes only after a recorded later write by another request confirms', () => {
  const edit = at(OWNER_SIDE.afterReadExchange!, 50, {
    method: 'PATCH',
    requestBody: { note: '' },
    responseBody: '{"ok":true}',
    responseJson: { ok: true },
  })
  assert.equal(settle(OWNER_SIDE, edit, reverted(OWNER_SIDE, 51)), 'confirmed')
})
