/**
 * @kernel
 * R3-05 closed loop (rule 8) for P0 kernel-r305-recall-f31f-b-js-a4d65707ff73-p0-46f685011e: the call-scoped public-veto
 * scope-out of a correlated anonymous JSON-RPC batch read raw JSON leaves only, narrower than the builder veto link
 * reading (canonicalized texts plus link-bearing headers), so an anon sibling disclosing the target in an encoded form
 * scoped the veto out and a cross-tenant read confirmed.
 *
 *  - The DB-create TP seed, its probe request line converted to a correlated JSON-RPC batch with every anonymous call
 *    refused, still confirms: Family AG starts from a confirming batch, never a vacuous one.
 *  - Family AG (`scripts/lib/clean-twin-mutators-r305-ag-jsonrpc-batch-veto-text.mts`) appends an anonymous batch whose
 *    served sibling (or `link` header) discloses the target, zero-width split / percent / entity encoded; every mutant
 *    must reject with the public-access veto.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import { R305_AG_ANON_ID } from '../scripts/lib/clean-twin-mutators-r305-ag-jsonrpc-batch-veto-text.mts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const SEED = 'tests/parity/corpus/r305-dbob-create-binding-tp.json'
const kernel = createKernel()

function seed(): FuzzSubject {
  const c = JSON.parse(readFileSync(SEED, 'utf8')) as PinnedCorpusCase
  const { runGrantCustody: _custody, ...input } = corpusTenancyInput(c)
  return { kind: 'oracle_input', oracle: 'tenancy_canary', input: structuredClone(input) }
}
const verdict = (s: FuzzSubject) => {
  assert.equal(s.kind, 'oracle_input')
  return judgeRecordedTenancy((s as { input: unknown }).input as TenancyCanaryInput)
}
const points = () =>
  PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_ag_jsonrpc_batch_veto_text',
  )
/** The mutant minus its disclosing anonymous batch: the converted, fully refused JSON-RPC seed. */
function withoutLeak(s: FuzzSubject): FuzzSubject {
  const input = (s as { input: Record<string, unknown> }).input
  const drop = (xs: unknown) =>
    (xs as { exchangeId?: string }[]).filter(x => x.exchangeId !== R305_AG_ANON_ID)
  return {
    kind: 'oracle_input',
    oracle: 'tenancy_canary',
    input: {
      ...input,
      anonExchanges: drop(input.anonExchanges),
      transcript: drop(input.transcript),
    },
  }
}

describe('Family AG: an anonymous JSON-RPC batch sibling disclosing the target in an encoded text', () => {
  it('the seed confirms, and so does its fully refused JSON-RPC batch conversion', () => {
    const s = seed()
    assert.equal(verdict(s).confirmed, true)
    const [p] = points()
    const r = p!.mutate(s)
    assert.ok(r.applied, r.applied ? '' : r.reason)
    const clean = verdict(withoutLeak(r.mutated))
    assert.equal(clean.confirmed, true, clean.reason)
  })

  it('every Family AG variant rejects with the public-access veto', () => {
    assert.deepEqual(
      points().map(p => p.variant),
      ['zero_width_split', 'percent_encoded', 'entity_encoded', 'link_header'],
    )
    for (const p of points()) {
      const r = p.mutate(seed())
      assert.ok(r.applied, `${p.variant}: ${r.applied ? '' : r.reason}`)
      const v = verdict(r.mutated)
      assert.equal(v.confirmed, false, `${p.variant} must reject`)
      assert.match(v.reason, /public_route_or_anon_canary_leak/, `${p.variant}: ${v.reason}`)
    }
  })

  it('Family AG skips a subject that is no read-mode tenancy input', () => {
    const [p] = points()
    assert.equal(
      p!.mutate({ kind: 'oracle_input', oracle: 'intra_tenant_rbac', input: {} }).applied,
      false,
    )
    assert.equal(
      p!.mutate({ kind: 'oracle_input', oracle: 'tenancy_canary', input: {} }).applied,
      false,
    )
  })
})
