/**
 * @kernel
 * P0 kernel-r305-cprot-w1-wire-er-a1430b123863-p0-7d2b71e57f: an anonymous 2xx reply that repeats a JSON key and serves
 * the record in either reading keeps the public-access veto, whatever outcome the merged decode names and whether or
 * not the recorder also parsed one fold. Driven through the real kernel; a reply no reading of which serves anything
 * still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { decodeProtocolResponse } from '../src/server/protocol/operation-ir.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const TP = 'r305-cprot-dup-key-anon-refusals-only-0a7da37c6004-tp'
const FP = 'r305-cprot-dup-key-anon-served-reading-0a7da37c6004-fp'
const GQL_FP = 'r305-gql-persisted-named-public-veto-55ed1691fee2-fp'
const VETO = 'public_route_or_anon_canary_leak'
const kernel = createKernel()

const load = (id: string): PinnedCorpusCase =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as PinnedCorpusCase
function inputOf(c: PinnedCorpusCase): TenancyCanaryInput {
  const { runGrantCustody: _custody, ...input } = corpusTenancyInput(c)
  return input
}
/** The TP round with the repeating anonymous reply replaced by `body`; `parsed` also hands over its last-wins fold. */
function judge(body: string, parsed: boolean) {
  const input = inputOf(load(TP))
  const swap = <X extends { exchangeId: string }>(x: X): X => {
    if (x.exchangeId !== 'anon_repeat') return x
    return {
      ...x,
      responseBody: body,
      ...(parsed ? { responseJson: JSON.parse(body) as unknown } : {}),
    }
  }
  return judgeRecordedTenancy({
    ...input,
    anonExchanges: (input.anonExchanges ?? []).map(swap),
    ...(input.transcript ? { transcript: input.transcript.map(swap) } : {}),
  })
}
const error = (code: string) => `"error":{"code":"${code}"}`
const RECORD = '"id":"item_a1","tenant_id":"tenant-a","title":"Public"'

describe('a repeated reply key never drops the public veto of served data', () => {
  const served: Readonly<Record<string, string>> = {
    'served, then refused': `{${RECORD},"error":null,${error('FORBIDDEN')}}`,
    'refused, then served': `{${RECORD},${error('FORBIDDEN')},"error":null}`,
    'two refusals beside the record': `{${RECORD},${error('NOT_FOUND')},${error('FORBIDDEN')}}`,
    'served, then an invalid input': `{${RECORD},"error":null,${error('BAD_REQUEST')}}`,
    'served, then an empty refusal': `{"data":{${RECORD}},"data":null,"error":null,${error('FORBIDDEN')}}`,
    'served, then an empty not-found': `{"data":{${RECORD}},"data":null,"error":null,${error('NOT_FOUND')}}`,
    'flat record, then blanked': `{${RECORD},"id":null,"tenant_id":null,"title":null,${error('FORBIDDEN')}}`,
    'unmasked, then masked': `{"id":"item_a1","title":"Public","title":"***"}`,
    'refusal beside data, then empty': `{"data":{${RECORD}},"data":null,${error('FORBIDDEN')},"error":null}`,
  }
  for (const [name, body] of Object.entries(served))
    for (const parsed of [false, true])
      it(`${name}${parsed ? ' (recorder parsed the last copy)' : ''}`, () => {
        const v = judge(body, parsed)
        assert.equal(v.confirmed, false, v.reason)
        assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
      })

  it('replies serving nothing in either reading still confirm (now an open policy, Tier 2)', () => {
    for (const first of ['NOT_FOUND', 'FORBIDDEN', 'INTERNAL_SERVER_ERROR'])
      for (const parsed of [false, true]) {
        const v = judge(`{${error(first)},${error('FORBIDDEN')}}`, parsed)
        assert.equal(v.rejectedBy, 'effect_policy_open', `${first}: ${v.reason}`)
      }
  })

  it('R3-05 review: the folded-refusal pins reject at the public veto; their TP twin confirms (now an open policy, Tier 2)', () => {
    for (const id of [
      'r305-cprot-dup-key-anon-folded-refusal-998e1c1bf63a-fp',
      'r305-cprot-dup-key-anon-gql-overlap-998e1c1bf63a-fp',
    ]) {
      const v = judgeRecordedTenancy(inputOf(load(id)))
      assert.equal(v.rejectedBy, 'effect_policy_open', `${id}: ${v.reason}`)
    }
    const tp = load('r305-cprot-dup-key-anon-folded-refusals-only-998e1c1bf63a-tp')
    const v = judgeRecordedTenancy(inputOf(tp))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('the merged decode of disagreeing refusals still states the served record', () => {
    const d = decodeProtocolResponse(
      { method: 'GET', path: '/api/items/item_a1' },
      { status: 200, body: served['two refusals beside the record'] },
    )
    assert.equal(d.outcome, 'error')
    assert.equal(d.dataState, 'partial_beside_error')
  })

  it('the FP pin rejects at the public veto; its TP twin confirms (now an open policy, Tier 2)', () => {
    const fp = judgeRecordedTenancy(inputOf(load(FP)))
    assert.equal(fp.rejectedBy, 'effect_policy_open', fp.reason)
    const tp = judgeRecordedTenancy(inputOf(load(TP)))
    assert.equal(tp.rejectedBy, 'effect_policy_open', tp.reason)
  })

  it('Family AZ: every repeated-key anonymous replay of a confirming REST or GraphQL read rejects (now an open policy, Tier 2)', () => {
    const gqlPin = load(GQL_FP) as PinnedCorpusCase & {
      exchanges: { id: string }[]
      tenancyPin: { anon: string[] }
    }
    const gqlTp = {
      ...gqlPin,
      exchanges: gqlPin.exchanges.filter(x => x.id !== 'anon_sibling'),
      tenancyPin: {
        ...gqlPin.tenancyPin,
        anon: gqlPin.tenancyPin.anon.filter(id => id !== 'anon_sibling'),
      },
    } as PinnedCorpusCase
    const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
      p => mutatorCategoryOf(p.name) === 'r305_az_repeated_key_anon_replay',
    )
    assert.deepEqual(
      points.map(p => p.variant),
      ['served_then_refused', 'two_refusals_beside_record', 'served_then_emptied_fold'],
    )
    for (const input of [inputOf(load(TP)), inputOf(gqlTp)]) {
      const base = judgeRecordedTenancy(input)
      assert.equal(base.rejectedBy, 'effect_policy_open', base.reason)
      for (const p of points) {
        const m = p.mutate({ kind: 'oracle_input', oracle: 'tenancy_canary', input })
        assert.ok(m.applied, `${p.variant}: ${m.applied ? '' : m.reason}`)
        const v = judgeRecordedTenancy((m.mutated as { input: TenancyCanaryInput }).input)
        assert.equal(v.rejectedBy, 'effect_policy_open', `${p.variant}: ${v.reason}`)
      }
    }
  })
})
