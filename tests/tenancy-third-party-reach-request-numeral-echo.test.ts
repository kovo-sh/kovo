// @kernel
/**
 * R3-05 P0 5c0bea370186 (`victimRecordEcho`, Rung-1, < 5s, zero LLM, defensive clean-twin QA): the P28-K1 echo
 * exemption clears a short decimal route id (`GET /api/v1/roles/1/permissions`) that only echoes the victim record
 * (`productId: 1`). Its request-plane scan used to read raw text only, while the prober-side sighting (`sideOf` /
 * `proberIdSighting`) reads every parsed JSON scalar: a prober request body spelling the id off canon (`{"roleId": 1e0}`)
 * parsed to `1` for the sighting but was invisible to the echo scan, so the id was classed an echo and the nested read
 * cleared a cross-tenant proof the prober itself was tied to. Every parsed request scalar now counts on both sides.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { PARAMETERIZED_MUTATOR_VARIANTS } from '../scripts/lib/clean-twin-mutator.mts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import {
  corpusTenancyInput,
  loadInlineTenancyCorpus,
  type PinnedCorpusCase,
} from './helpers/ep-corpus-tenancy-input.ts'

const FP = 'p28-k1-request-json-numeral-5c0bea370186-fp'
const pin = loadInlineTenancyCorpus().find(x => x.id === FP)!
const pinOf = (c: PinnedCorpusCase) => c.tenancyPin as Record<string, unknown>

/** The pin with the prober's search body re-spelled `raw` (`null`: the search dropped from the run). */
function withSearch(raw: string | null): PinnedCorpusCase {
  const p = pinOf(pin)
  if (raw !== null) return { ...pin, tenancyPin: { ...p, rawRequestBodies: { a_search: raw } } }
  return {
    ...pin,
    exchanges: pin.exchanges.filter(x => x.id !== 'a_search'),
    tenancyPin: {
      ...p,
      rawRequestBodies: {},
      priorRunGrants: ['admin_read'],
      seq: { entitled: 1, admin_read: 3, prb: 4, denied: 5 },
      hostOrder: { entitled: [1, 2], admin_read: [5, 6], prb: [7, 8], denied: [9, 10] },
    },
  }
}
const verdict = (c: PinnedCorpusCase) => evaluateTenancyCanary(corpusTenancyInput(c))

describe('5c0bea370186: a prober request numeral that parses to the route id is no victim-record echo', () => {
  it('the rejecting pin vetoes and its prober-request-free twin confirms', () => {
    assert.equal(pin.side, 'fp')
    const v = verdict(pin)
    assert.equal(v.confirmed, false, `${v.rejectedBy}: ${v.reason}`)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant')
    const twin = verdict(withSearch(null))
    assert.equal(twin.confirmed, true, `twin: ${twin.rejectedBy}: ${twin.reason}`)
    const sig = JSON.parse(
      readFileSync(join(import.meta.dirname, 'parity', 'pin-signatures', `${FP}.json`), 'utf8'),
    ) as { id: string; signature: string }
    assert.deepEqual([sig.id, sig.signature], [FP, 'tenancy_canary/intervening_share_or_grant'])
  })

  it('every wire spelling of the same scalar (body, nested, array) keeps vetoing', () => {
    for (const raw of [
      '{"roleId": 1}',
      '{"roleId": 1.0}',
      '{"roleId": 1e0}',
      '{"roleId": 10e-1}',
      '{"roleId": 0.1e1}',
      '{"filter": {"roles": [1E+0]}}',
      // R3-05 review: a parsed JSON key or path-shaped string leaf whose raw spelling hides the id behind a `\u` escape.
      '{"ref": "/api/v1/roles/\\u0031"}',
      '{"ref": "roles\\u002f1"}',
      '{"\\u0031": true}',
    ]) {
      const v = verdict(withSearch(raw))
      assert.equal(v.confirmed, false, `${raw}: confirmed`)
      assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${raw}: ${v.reason}`)
    }
  })

  it('a request numeral of another scalar ties nothing: the echo exemption still confirms', () => {
    const v = verdict(withSearch('{"roleId": 2e0}'))
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })
})

describe('5c0bea370186 closed loop: Family A1 `nested_read_prober_numeral` clean-twin mutator', () => {
  it('turns the confirming echo-exempt round into a rejected clean twin', () => {
    const base = withSearch(null)
    const seedCase: PinnedCorpusCase = {
      ...base,
      exchanges: base.exchanges.filter(x => x.id !== 'admin_read'),
      tenancyPin: {
        ...pinOf(base),
        priorRunGrants: [],
        seq: { entitled: 1, prb: 4, denied: 5 },
        hostOrder: { entitled: [1, 2], prb: [7, 8], denied: [9, 10] },
      },
    }
    const seed = {
      kind: 'oracle_input' as const,
      oracle: 'tenancy_canary',
      input: corpusTenancyInput(seedCase),
    }
    assert.equal(evaluateFuzzSubject(seed).confirmed, true, 'seed must confirm')
    const point = PARAMETERIZED_MUTATOR_VARIANTS.find(
      v => v.variant === 'nested_read_prober_numeral',
    )
    assert.ok(point, 'variant registered')
    const r = point.mutate(seed)
    assert.ok(r.applied, r.applied ? '' : r.reason)
    const v = evaluateFuzzSubject(r.mutated)
    assert.equal(v.confirmed, false, 'mutant confirmed')
    assert.equal(v.rejectedBy, 'intervening_share_or_grant')
  })
})
