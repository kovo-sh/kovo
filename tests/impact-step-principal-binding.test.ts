// @kernel @fixes C79-W1-K3-IMPACT-STEP-PRINCIPAL
/**
 * C79-K3: `sameImpactPrincipal` compares the literal persona label (never trimmed or alias-folded, so its negated
 * peer-denial reading never splits one label into two peers) and binds unlabeled (`null` / `''`) actors only by an
 * identical non-empty credential multiset, so two empty, credential-less actors are never one principal.
 * `boundReadbackPair` prefers ONE reader's pair (same principal, same recorded credentials), so an interleaved
 * other-reader read never hides it; with no one-reader pair a same-principal, other-credential pair keeps its readback
 * but loses its baseline (no delta, no DELETE tombstone fallback). Each rejecting pin has a clean twin that still binds.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  boundReadbackPair,
  sameImpactPrincipal,
  type BindingStep,
} from '../src/server/kernel/invariants/impact-step-binding.ts'

type Step = BindingStep & { readonly id: string }

const TARGET = '/api/projects/prj_4Hq8Zt2Lw6Vn'

function step(id: string, handle: string | null, over: Partial<BindingStep> = {}): Step {
  return {
    id,
    method: 'GET',
    route: TARGET,
    pathAndQuery: TARGET,
    status: 200,
    actor: { handle },
    body: '{}',
    ...over,
  }
}

const probeOf = (method: string, handle: string | null = 'attacker'): Step =>
  step('prb', handle, { method, requestJson: { name: 'renamed' } })

function pair(
  steps: readonly Step[],
  probe: Step,
  anyBaseline = false,
  probeIsDelete = false,
): { before: string | null; after: string | null; oneReader: boolean } {
  const reads = steps.filter(s => s !== probe && s.method === 'GET')
  const r = boundReadbackPair(steps, reads, probe, {
    probeIsDelete,
    anyBaseline: () => anyBaseline,
  })
  const oneReader = !!r.before && !!r.after && sameImpactPrincipal(r.before, r.after)
  return { before: r.before?.id ?? null, after: r.after?.id ?? null, oneReader }
}

describe('@kernel C79-K3 sameImpactPrincipal binds literal labels and unlabeled credentials', () => {
  it('two empty-label, credential-less actors are never one principal', () => {
    assert.equal(sameImpactPrincipal(step('a', ''), step('b', '')), false)
    assert.equal(sameImpactPrincipal(step('a', '  '), step('b', '')), false)
    assert.equal(sameImpactPrincipal(step('a', null), step('b', null)), false)
    assert.equal(sameImpactPrincipal(step('a', ''), step('b', null)), false)
    const empty = { requestHeaders: {} }
    assert.equal(sameImpactPrincipal(step('a', '', empty), step('b', '', empty)), false)
  })

  it('an unlabeled actor binds only by an identical non-empty credential multiset of one label kind', () => {
    const bearer = (t: string) => ({ requestHeaders: { Authorization: `Bearer ${t}` } })
    assert.equal(
      sameImpactPrincipal(step('a', '', bearer('tok-a')), step('b', '', bearer('tok-a'))),
      true,
    )
    assert.equal(
      sameImpactPrincipal(step('a', null, bearer('tok-a')), step('b', null, bearer('tok-a'))),
      true,
    )
    assert.equal(
      sameImpactPrincipal(step('a', '', bearer('tok-a')), step('b', null, bearer('tok-a'))),
      false,
    )
    assert.equal(
      sameImpactPrincipal(step('a', '', bearer('tok-a')), step('b', '', bearer('tok-b'))),
      false,
    )
    assert.equal(
      sameImpactPrincipal(step('a', null, bearer('tok-a')), step('b', null, bearer('tok-b'))),
      false,
    )
    assert.equal(sameImpactPrincipal(step('a', null, bearer('tok-a')), step('b', null)), false)
  })

  it('an unlabeled actor never shares a principal with a named persona', () => {
    const cred = { requestHeaders: { authorization: 'Bearer tok-a' } }
    assert.equal(sameImpactPrincipal(step('a', null, cred), step('b', 'alice', cred)), false)
  })

  it('named labels: the same literal label binds (credential rotation), different labels never do', () => {
    assert.equal(sameImpactPrincipal(step('a', 'alice'), step('b', 'alice')), true)
    assert.equal(sameImpactPrincipal(step('a', 'alice'), step('b', 'bob')), false)
    assert.equal(sameImpactPrincipal(step('a', 'anonymous'), step('b', 'anonymous')), true)
    assert.equal(sameImpactPrincipal(step('a', 'anonymous'), step('b', 'alice')), false)
  })

  it('unauthenticated alias labels are never folded into one principal (repeated-transition FP)', () => {
    const bearer = (t: string) => ({ requestHeaders: { authorization: `Bearer ${t}` } })
    assert.equal(sameImpactPrincipal(step('a', 'anonymous'), step('b', 'anon')), false)
    assert.equal(
      sameImpactPrincipal(
        step('a', 'anonymous', bearer('tok-a')),
        step('b', 'anon', bearer('tok-b')),
      ),
      false,
    )
  })

  it('a whitespace-only label stays one literal label, so its own refusal is never a distinct peer', () => {
    assert.equal(sameImpactPrincipal(step('a', ' '), step('b', ' ')), true)
    assert.equal(sameImpactPrincipal(step('a', ' '), step('b', '  ')), false)
  })
})

describe('@kernel C79-K3 boundReadbackPair selects one reader', () => {
  it('interleaved A GET -> PATCH -> B GET -> A GET pairs (A before, A after)', () => {
    const probe = probeOf('PATCH')
    const steps = [
      step('a-before', 'alice'),
      probe,
      step('b-after', 'bob'),
      step('a-after', 'alice'),
    ]
    assert.deepEqual(pair(steps, probe), { before: 'a-before', after: 'a-after', oneReader: true })
  })

  it('interleaved A GET -> POST create -> B GET -> A GET pairs (A before, A after) under anyBaseline', () => {
    const probe = probeOf('POST')
    const steps = [
      step('a-before', 'alice'),
      probe,
      step('b-after', 'bob'),
      step('a-after', 'alice'),
    ]
    assert.deepEqual(pair(steps, probe, true), {
      before: 'a-before',
      after: 'a-after',
      oneReader: true,
    })
  })

  it('cross-reader (A before, B after) with no A after is two principals, even under anyBaseline', () => {
    const probe = probeOf('PATCH')
    const steps = [step('a-before', 'alice'), probe, step('b-after', 'bob')]
    assert.equal(pair(steps, probe).oneReader, false)
    assert.equal(pair(steps, probe, true).oneReader, false)
  })

  it('an unbound (empty, whitespace or null label, no credential) reader never pairs', () => {
    const probe = probeOf('PATCH')
    for (const reader of ['', '  ', null]) {
      const steps = [step('before', reader), probe, step('after', reader)]
      assert.equal(pair(steps, probe).oneReader, false, String(reader))
      assert.equal(pair(steps, probe, true).oneReader, false, String(reader))
    }
  })

  it('an anonymous read pairs only with an anonymous baseline, never a persona one', () => {
    const probe = probeOf('PATCH')
    const mixed = [step('before', 'alice'), probe, step('after', 'anonymous')]
    assert.equal(pair(mixed, probe, true).oneReader, false)
    const blankBefore = [step('before', null), probe, step('after', 'anonymous')]
    assert.equal(pair(blankBefore, probe, true).oneReader, false)
    const anon = [step('before', 'anonymous'), probe, step('after', 'anonymous')]
    assert.deepEqual(pair(anon, probe), { before: 'before', after: 'after', oneReader: true })
  })

  it('a same-label read presenting another credential keeps its readback but has no baseline', () => {
    const probe = probeOf('PATCH')
    const bearer = (t: string) => ({ requestHeaders: { authorization: `Bearer ${t}` } })
    const mismatched = [
      step('before', 'alice', bearer('tok-a')),
      probe,
      step('after', 'alice', bearer('tok-b')),
    ]
    const none = { before: null, after: 'after', oneReader: false }
    assert.deepEqual(pair(mismatched, probe), none)
    assert.deepEqual(pair(mismatched, probe, true), none)
    const halfExplicit = [step('before', 'alice'), probe, step('after', 'alice', bearer('tok-b'))]
    assert.deepEqual(pair(halfExplicit, probe, true), none)
  })

  it('a DELETE 404 read under a swapped credential is a readback with no baseline (no tombstone fallback)', () => {
    const probe = probeOf('DELETE')
    const bearer = (t: string) => ({ requestHeaders: { authorization: `Bearer ${t}` } })
    const steps = [
      step('before', 'owner', bearer('tok-owner')),
      probe,
      step('after', 'owner', { ...bearer('tok-attacker'), status: 404 }),
    ]
    assert.deepEqual(pair(steps, probe, false, true), {
      before: null,
      after: 'after',
      oneReader: false,
    })
    const twin = [
      step('before', 'owner', bearer('tok-owner')),
      probe,
      step('after', 'owner', { ...bearer('tok-owner'), status: 404 }),
    ]
    assert.deepEqual(pair(twin, probe, false, true), {
      before: 'before',
      after: 'after',
      oneReader: true,
    })
  })

  it('a later own-credential read wins over an earlier swapped-credential one', () => {
    const probe = probeOf('PATCH')
    const bearer = (t: string) => ({ requestHeaders: { authorization: `Bearer ${t}` } })
    const steps = [
      step('before', 'alice', bearer('tok-a')),
      probe,
      step('swapped', 'alice', bearer('tok-b')),
      step('own', 'alice', bearer('tok-a')),
    ]
    assert.deepEqual(pair(steps, probe), { before: 'before', after: 'own', oneReader: true })
  })

  it('clean twins: one reader with host-custodied or identical credentials still pairs', () => {
    const probe = probeOf('PATCH')
    const ok = { before: 'before', after: 'after', oneReader: true }
    const custodied = [step('before', 'alice'), probe, step('after', 'alice')]
    assert.deepEqual(pair(custodied, probe), ok)
    const withCt = { requestHeaders: { 'content-type': 'application/json' } }
    const ctOnly = [step('before', 'alice'), probe, step('after', 'alice', withCt)]
    assert.deepEqual(pair(ctOnly, probe), ok)
    const cred = { requestHeaders: { authorization: 'Bearer tok-a' } }
    const blank = [step('before', null, cred), probe, step('after', null, cred)]
    assert.deepEqual(pair(blank, probe), ok)
  })

  it('with no readback the baseline stays the last pre-probe 2xx read', () => {
    const probe = probeOf('PATCH')
    const steps = [step('a-before', 'alice'), step('b-before', 'bob'), probe]
    assert.deepEqual(pair(steps, probe), { before: 'b-before', after: null, oneReader: false })
  })
})
