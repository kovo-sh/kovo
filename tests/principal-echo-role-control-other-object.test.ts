// @kernel
/**
 * `role_control_committed_before_probe` (`refusedControlCommittedMiss`) keeps veto polarity on the owner-read binding.
 * Two concrete request paths never prove two objects (a server may resolve an alias id, slug or route to the baseline
 * object), so the object's `object_not_exact` stays missing evidence, and the shared fold lets it win over a principal
 * contradiction beside it: an owner or actor read of another path showing the mint before the probe vetoes
 * (R3-05 kernel-r305-recall-fef3b5505-5505f7a882d3). A read that never shows the mint still confirms (noisy TP).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'

import { causalTenancyBmcFamily as family } from '../scripts/lib/clean-twin-bmc-family-causal.mts'
import type { BmcTracePin } from '../scripts/lib/clean-twin-bmc-pin.mts'
import type { BoundedTrace, CausalTenancyRbacWireFacts } from '../scripts/lib/clean-twin-bmc.mts'
import { refusedControlCommittedMiss } from '../src/server/kernel/causal/principal-echo.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'

type Trace = BoundedTrace<CausalTenancyRbacWireFacts>
type Ex = Trace['exchanges'][number]

const GUARD = 'role_control_committed_before_probe'
const CORPUS = join(resolve(import.meta.dirname, '..'), 'tests', 'parity', 'corpus')
const sealed = JSON.parse(
  readFileSync(join(CORPUS, 'clean-twin-bmc-causal_tenancy_rbac-0f5a425f0ed9-fp.json'), 'utf8'),
) as { readonly bmcPins: readonly BmcTracePin[] }
const witness = sealed.bmcPins.find(p => p.side === 'fp')!.trace as Trace
const exchange = (id: string): Ex => witness.exchanges.find(ex => ex.exchangeId === id)!
const OTHER = '/api/notes/7e0c3f9a52d1b84e6a0f2c9d17b3e548'
/** pmr-25b35bc49c23: the witness with the owner re-read `x6` keeping the baseline object's path, respelled by `f`. */
const respelled = (f: (pathAndQuery: string) => string): Trace =>
  withReRead(ex => {
    assert.ok(typeof ex.pathAndQuery === 'string', 'x6 records its request target')
    return { ...ex, pathAndQuery: f(ex.pathAndQuery) }
  })

/** The sealed role-control witness with the owner re-read `x6` rewritten by `edit`. */
const withReRead = (edit: (ex: Ex) => Ex): Trace => ({
  ...witness,
  exchanges: witness.exchanges.map(ex => (ex.exchangeId === 'x6' ? edit(ex) : ex)),
})
const codeOf = (t: Trace): string => {
  const v = family.evaluate(t)
  return v.confirmed ? 'confirmed' : v.rejectCode
}
/** The H3 veto judged on its own over `t`: probe `x7`, round `x2`/`x8`, refused controls `x3`/`x4`. */
function h3(t: Trace): string | null {
  const facts = buildEvidenceFactGraph({ exchanges: t.exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arm = (id: string) => {
    const a = p.arm(facts.find(f => f.exchangeId === id)!)
    assert.ok(a, id)
    return a
  }
  const field = [{ kind: 'key', key: 'note' }] as const
  return refusedControlCommittedMiss(
    p,
    arm('x7'),
    { baseline: arm('x2'), readback: arm('x8') },
    field,
    [arm('x3'), arm('x4')],
  )
}

const ALIAS_GUARD = 'R3-05 kernel-r305-recall-fef3b5505-5505f7a882d3'
/** The witness with `x6` reading `OTHER` (an alias target of the baseline object for all the wire shows). */
const aliasRead = (edit: (ex: Ex) => Ex = ex => ex): Trace =>
  withReRead(ex => edit({ ...ex, pathAndQuery: OTHER }))
const asActor = (ex: Ex): Ex => {
  const actor = exchange('x7')
  return {
    ...ex,
    actorPersona: actor.actorPersona,
    requestHeaders: actor.requestHeaders,
    wireAuthCustody: actor.wireAuthCustody,
  }
}
const showsBaseline = (ex: Ex): Ex => ({ ...ex, responseBody: exchange('x2').responseBody })

describe('H3 vetoes a read the wire never separates from the baseline object', () => {
  test(`${ALIAS_GUARD}: the owner's read of an alias path showing the mint vetoes`, () => {
    const t = aliasRead()
    assert.equal(h3(t), GUARD)
    assert.equal(codeOf(t), GUARD)
  })

  test(`${ALIAS_GUARD}: the actor's read of an alias path showing the mint vetoes (no principal clear)`, () => {
    const t = aliasRead(asActor)
    assert.equal(h3(t), GUARD)
    assert.equal(codeOf(t), GUARD)
  })

  test(`${ALIAS_GUARD}: a repeated-slash alias path showing the mint vetoes`, () => {
    const t = withReRead(ex => ({
      ...ex,
      pathAndQuery: `/${OTHER.replace('/notes/', '//notes/')}`,
    }))
    assert.equal(h3(t), GUARD)
    assert.equal(codeOf(t), GUARD)
  })

  test(`noisy TP: an owner alias-path read that never shows the mint still confirms`, () => {
    const t = aliasRead(showsBaseline)
    assert.equal(h3(t), null)
    assert.equal(codeOf(t), 'confirmed')
  })

  test('clean twin: the owner reading the baseline object with the mint before the probe still vetoes', () => {
    assert.equal(h3(witness), GUARD)
    assert.equal(codeOf(witness), GUARD)
    assert.equal(family.isCleanTwin(witness).mustReject, true)
  })

  test('pmr-25b35bc49c23: an owner re-read of the baseline path differing only in its query still vetoes', () => {
    // A non-selecting query pair: the query is excluded from the REST operation key.
    const t = respelled(q => `${q}?view=full`)
    assert.equal(h3(t), GUARD)
    assert.equal(codeOf(t), GUARD)
  })

  test('pmr-25b35bc49c23: a trailing slash or case spelling of the baseline path still vetoes', () => {
    const id = (q: string, f: (seg: string) => string) => q.replace(/[^/]+$/, f)
    const spellings = [(q: string) => `${q}/`, (q: string) => id(q, seg => seg.toUpperCase())]
    for (const spell of spellings) {
      const t = respelled(spell)
      assert.equal(h3(t), GUARD, exchange('x6').pathAndQuery ?? 'x6')
      assert.equal(codeOf(t), GUARD)
    }
  })

  test('R3-05 pmr-25b35bc49c23: a repeated-slash spelling of the baseline path still vetoes', () => {
    // Origin-form `//api/...` is a path, never an authority; an absolute-form target keeps its own path.
    const spellings = [
      (q: string) => q.replace('/notes/', '//notes/'),
      (q: string) => `/${q}`,
      (q: string) => `http://app-a.invalid${q}`,
    ]
    for (const spell of spellings) {
      const t = respelled(spell)
      assert.equal(h3(t), GUARD, spell(exchange('x6').pathAndQuery ?? ''))
      assert.equal(codeOf(t), GUARD)
    }
  })
})
