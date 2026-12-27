// @kernel
/**
 * R3-05 post-merge P0 kernel-r305-fix-p0-main-red-29ec27d556be-p0-569cd95d13 (Rung-1, < 5s, zero LLM, defensive
 * clean-twin QA): the handle veto's sibling-write slot witness (`slotShapeOf` over `slotCustody().respText`) must keep
 * every own key of a parsed response reading, `__proto__` included. A serializer that rebuilt objects by assignment
 * dropped an own `__proto__` member, so two same-op principal_b mints whose app-issued kind code differed only there read
 * as one slot shape, the sibling exemption fired, and the prober's redeeming hop stopped vetoing.
 *
 * Pins: the rejecting corpus case (kind codes under `__proto__`) vetoes; the same mutation under an ordinary key vetoes
 * too; equal kind codes under `__proto__` keep confirming (the key itself never vetoes); and every Family L clean-twin
 * mutator point over the sibling-write-slot TP rejects on the real kernel.
 */
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { PARAMETERIZED_MUTATOR_VARIANTS } from '../scripts/lib/clean-twin-mutator.mts'
import { corpusTenancyInput, loadInlineTenancyCorpus } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'

const FP = 'r305-tenancy-sibling-write-slot-proto-key-discriminator-f2765f8caf24-fp'
const TP = 'tenancy-sibling-write-slot-round1-same-op-tp'
const corpus = loadInlineTenancyCorpus()
const pin = (id: string) => {
  const c = corpus.find(x => x.id === id)
  assert.ok(c, `corpus case ${id}`)
  return c
}
type Case = ReturnType<typeof pin>
type Verdict = ReturnType<typeof judgeRecordedGrants>

/** `c` with both sibling mints' bodies rebuilt as `{"<key>": <value>, "id": <id>, "title": <title>}`. */
function withMintKey(c: Case, key: string, x: string, vid: string): Case {
  return {
    ...c,
    exchanges: c.exchanges.map(e => {
      const id = e.id === 'mint_x' ? 9093001 : e.id === 'mint_vid' ? 9093002 : null
      if (id === null) return e
      const title = (e.requestJson as { title: string }).title
      return {
        ...e,
        body: `{"${key}": ${id === 9093001 ? x : vid}, "id": ${id}, "title": "${title}"}`,
      }
    }),
  }
}
const vetoes = (label: string, v: Verdict) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
}
const confirms = (label: string, v: Verdict) =>
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy}: ${v.reason}`)

describe('sibling-write slot shape keeps an own `__proto__` member of a parsed reading', () => {
  it('the rejecting corpus pin vetoes and carries its signature', () => {
    const c = pin(FP)
    assert.equal(c.side, 'fp')
    vetoes('corpus pin', judgeRecordedTenancy(corpusTenancyInput(c)))
    const sig = JSON.parse(
      readFileSync(join(import.meta.dirname, 'parity', 'pin-signatures', `${FP}.json`), 'utf8'),
    ) as { id: string; signature: string }
    assert.deepEqual([sig.id, sig.signature], [FP, 'tenancy_canary/intervening_share_or_grant'])
  })

  it('differing kind codes veto under `__proto__` (object or scalar) exactly as under an ordinary key', () => {
    const tp = pin(TP)
    for (const key of ['__proto__', 'meta'])
      for (const [x, vid] of [
        ['{"kind": 2}', '{"kind": 1}'],
        ['2', '1'],
      ] as const)
        vetoes(
          `${key}: ${x} vs ${vid}`,
          judgeRecordedGrants(corpusTenancyInput(withMintKey(tp, key, x, vid))),
        )
  })

  it('equal kind codes under `__proto__` keep one slot shape and confirm', () => {
    const tp = pin(TP)
    confirms('recorded TP', judgeRecordedGrants(corpusTenancyInput(tp)))
    for (const k of ['{"kind": 1}', '1'])
      confirms(
        `__proto__: ${k} on both mints`,
        judgeRecordedGrants(corpusTenancyInput(withMintKey(tp, '__proto__', k, k))),
      )
  })

  it('every Family L clean-twin mutator point over the sibling-write-slot TP rejects on the real kernel', () => {
    const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
      v => v.name === 'hideSiblingMintDiscriminatorInProtoKey',
    )
    assert.deepEqual(
      points.map(p => p.variant),
      ['object_subtree', 'scalar'],
    )
    const input = corpusTenancyInput(pin(TP))
    for (const p of points) {
      const r = p.mutate({ kind: 'oracle_input', oracle: 'tenancy_canary', input })
      assert.equal(r.applied, true, `${p.variant}: ${r.applied ? '' : r.reason}`)
      if (!r.applied) continue
      assert.equal(r.mutated.kind, 'oracle_input')
      if (r.mutated.kind !== 'oracle_input') continue
      vetoes(
        p.variant,
        judgeRecordedGrants(r.mutated.input as Parameters<typeof judgeRecordedGrants>[0]),
      )
    }
  })
})
