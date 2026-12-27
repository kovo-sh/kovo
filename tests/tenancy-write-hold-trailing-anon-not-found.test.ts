/**
 * @kernel
 * `recall-f583d96df3`: `transcriptWriteHeld` read a later credential-free `404` (or a GraphQL `200` envelope refusal)
 * of the written object as an owner read that lost the write, so an app that hides objects from anonymous callers
 * refused real write findings. An attested credential-free refusal is no owner read. An owner `404`, a prior value
 * served to anyone, an unattested or credentialed request and a refused write still reject. Synthetic apps only.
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

const base = corpusTenancyInput(
  JSON.parse(
    readFileSync(
      join(import.meta.dirname, 'parity/corpus/v10-tenancy-canary-cross-tenant-write-tp.json'),
      'utf8',
    ),
  ) as PinnedCorpusCase,
)

describe('tenancy_canary write: a trailing read of the written object', () => {
  const after = base.afterReadExchange!
  const anonArm = base.anonExchanges![0]!
  const GONE = { error: 'not_found' }
  const PRIOR = { id: 'item_a2', tenant_id: 'tenant-a', name: 'original' }
  const later = (
    who: TenancyCanaryExchange,
    status: number,
    body: unknown,
  ): TenancyCanaryExchange => ({
    ...who,
    exchangeId: 'later_50',
    seq: 50,
    method: after.method,
    path: after.path,
    requestBody: undefined,
    status,
    responseHeaders: after.responseHeaders,
    responseBody: JSON.stringify(body),
    responseJson: body,
  })
  const verdict = (x?: TenancyCanaryExchange) =>
    judgeRecordedTenancy({ ...base, transcript: [...(base.transcript ?? []), ...(x ? [x] : [])] })
  const rejects = (x: TenancyCanaryExchange): void => {
    const v = verdict(x)
    assert.equal(v.confirmed, false)
    
  }

  test('TP twin: an anonymous 404 after the readback keeps the finding (now an open policy, Tier 2)', () => {
    assert.equal(verdict().rejectedBy, 'effect_policy_open')
    const v = verdict(later(anonArm, 404, GONE))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
  test('FP: the same 404 answered to the owner rejects', () => {
    rejects(later(after, 404, GONE))
  })
  test('FP: the prior value served to the owner rejects', () => {
    rejects(later(after, 200, PRIOR))
  })
  test('FP: the prior value served to an anonymous caller rejects', () => {
    assert.equal(verdict(later(anonArm, 200, PRIOR)).confirmed, false)
  })
  test('FP: a refused probe write never confirms beside an anonymous 404', () => {
    const refused = {
      ...base.probeExchange,
      status: 403,
      responseBody: '{"error":"forbidden"}',
      responseJson: { error: 'forbidden' },
    }
    const transcript = [...(base.transcript ?? []), later(anonArm, 404, GONE)]
    const v = judgeRecordedTenancy({ ...base, probeExchange: refused, transcript })
    assert.equal(v.confirmed, false)
  })
})

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Custody = RawFactExchangeInput['wireAuthCustody']
const [OLD, NEW] = ['old', 'new-value']
const JSON_HDR = { 'content-type': 'application/json' }
const plane = (who: string | null) => ({
  accept: 'application/json',
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
