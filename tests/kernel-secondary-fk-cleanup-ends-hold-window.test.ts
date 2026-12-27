/**
 * @kernel
 * `recall-8125dee99c`: the secondary-FK caller passes the parent's id as `targetId`, so a `DELETE` of the row the probe
 * created named nothing `transcriptWriteHeld` knew, and the list read after a cleanup read as a lost write. Deleting
 * that row now ends the window. A row gone with no `DELETE`, a refused one, one of another row or one sent after the
 * list still rejects. Synthetic apps only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

describe('secondary_fk_write: the prober cleans its attached row up', () => {
  const base = corpusTenancyInput(
    JSON.parse(
      readFileSync(
        join(import.meta.dirname, 'parity/corpus/v10-w7-secfk-child-fk-ref-tp.json'),
        'utf8',
      ),
    ) as PinnedCorpusCase,
  )
  const [before, after] = [base.beforeReadExchange!, base.afterReadExchange!]
  const ROW = 'task_b9_2d71c4'
  const at = (
    x: TenancyCanaryExchange,
    seq: number,
    over: Partial<TenancyCanaryExchange> = {},
  ): TenancyCanaryExchange => ({ ...x, exchangeId: `later_${seq}`, seq, ...over })
  const gone = (seq: number) => at(before, seq)
  const remove = (seq: number, id = ROW, status = 200) => {
    const body = status === 200 ? { ok: true } : { error: 'forbidden' }
    return at(after, seq, {
      method: 'DELETE',
      path: `/api/tasks/${id}`,
      status,
      responseBody: JSON.stringify(body),
      responseJson: body,
    })
  }
  const verdict = (...later: readonly TenancyCanaryExchange[]) =>
    judgeRecordedTenancy({ ...base, transcript: [...(base.transcript ?? []), ...later] })
  const rejects = (...later: readonly TenancyCanaryExchange[]): void => {
    const v = verdict(...later)
    assert.equal(v.confirmed, false)
    
  }

  test('TP twin: a list read after the created row was deleted keeps the finding (now an open policy, Tier 2)', () => {
    assert.equal(verdict().rejectedBy, 'effect_policy_open')
    const v = verdict(remove(50), gone(51))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
  test('FP: the row gone with no DELETE rejects', () => rejects(gone(51)))
  test('FP: a refused DELETE explains nothing', () => rejects(remove(50, ROW, 403), gone(51)))
  test('FP: a DELETE of another row explains nothing', () =>
    rejects(remove(50, 'task_b0_6e1a93'), gone(51)))
  test('FP: a DELETE after the list explains nothing', () => rejects(gone(50), remove(51)))
})
