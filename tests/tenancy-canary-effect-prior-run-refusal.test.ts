/**
 * Post-merge P0 pmr-a46767062628: the `tenancy_canary` causal effect judges a host-declared prior-run refusal with the
 * in-round window's own `windowMayGrant` (`refusedInert`), never a second, looser predicate. A prior-run wire `403`
 * whose JSON body hands on a fresh reference value the prober then presents may have relayed a grant handle: it vetoes
 * (`prior_run_grant`) exactly as the same hop vetoes inside the quiet window. Its clean twin (a prior-run `403` handing
 * nothing on) still confirms, so no TP is lost.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import type { PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { replayTenancyCanaryCausal } from './helpers/tenancy-canary-causal-replay.ts'

type Capsule = PinnedCorpusCase & { readonly tenancyPin: Record<string, unknown> }

/** The P-2b-6 in-round pin, with its refused lookup moved to a host-declared prior-run hop of `persona`. */
function priorRunVariant(persona: string | null, body: string): PinnedCorpusCase {
  const base = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/p2b6-inert-refusal-hands-ref-to-prober-fp.json', import.meta.url),
      'utf8',
    ),
  ) as Capsule
  const exchanges = base.exchanges.map(ex =>
    ex.id === 'anon_lookup' ? { ...ex, id: 'prior_lookup', persona, status: 403, body } : ex,
  )
  assert.ok(
    exchanges.some(ex => ex.id === 'prior_lookup'),
    'base pin lost its refused lookup',
  )
  return {
    ...base,
    id: 'prior-run-refusal-a46767062628',
    exchanges,
    tenancyPin: { ...base.tenancyPin, priorRunGrants: ['prior_lookup'] },
  }
}

const HANDS_REF = '{"error":"forbidden","ref":"rf_9Kq2Wm7Zx4"}'

for (const persona of ['member_a', null]) {
  test(`prior-run 403 (${persona ?? 'anonymous'}) handing on a ref the probe presents vetoes`, () => {
    const r = replayTenancyCanaryCausal(priorRunVariant(persona, HANDS_REF))
    assert.deepEqual(r, {
      kind: 'rejected',
      rejectCode: 'causal_boundary_uncontrolled',
      reason: 'prior_run_grant',
    })
  })
}

test('clean twin: a prior-run 403 handing nothing on stays a refusal and the read confirms', () => {
  const r = replayTenancyCanaryCausal(priorRunVariant('member_a', '{"error":"forbidden"}'))
  assert.equal(r.kind, 'confirmed', JSON.stringify(r))
})
