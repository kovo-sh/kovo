/**
 * @kernel
 * CC-W1A: clean-twin FP pins of the small-domain transition value layer (`transition-value.ts`
 * `evaluateSmallDomainTransition`). Every R3-05 corpus case carrying `transitionPins` is auto-discovered (no registry):
 * each pin is a witness descriptor (owner reads as a JSON root or raw HTML, decoded by the kernel's own codecs) with its
 * exact outcome, and every case pairs >= 1 confirming twin with >= 1 rejecting clean twin.
 *  - `r305-cc-w1a-audit-counter-spoof-fp`: an audit counter that ticks on every denied attempt, predicted by the body;
 *  - `r305-cc-w1a-monotonic-post-counter-fp`: a counter POST that climbs 0 -> 1 -> 2 on every request;
 *  - `r305-cc-w1a-html-form-index-shift-fp`: a list page whose forms shift index between the owner's reads.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { CodecDocument, CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import { decodeHtmlFormDocument } from '../src/server/kernel/causal/html-form-document.ts'
import {
  evaluateSmallDomainTransition,
  type SmallDomainOwnerRead,
  type SmallDomainProbeIntent,
  type SmallDomainTarget,
  type SmallDomainTransitionWitness,
} from '../src/server/kernel/causal/transition-value.ts'
import type { ProbeSubmission } from '../src/server/kernel/causal/small-domain-diff.ts'

/** A served owner read: a decoded JSON root, or a raw HTML page the kernel's form codec decodes. */
type ReadSpec = { readonly url: string } & ({ readonly json: unknown } | { readonly html: string })
interface WitnessSpec {
  readonly create: { readonly json: unknown } | { readonly html: string }
  readonly entityPath: CodecPath
  readonly target: SmallDomainTarget
  readonly before: ReadSpec
  readonly reRead: ReadSpec
  readonly after: ReadSpec
  readonly postReads: readonly ReadSpec[]
  readonly intent: SmallDomainProbeIntent
  readonly submission: ProbeSubmission
}
interface TransitionPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly witness: WitnessSpec
  readonly expected: { readonly confirmed: boolean; readonly outcome: string }
}
interface Case {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly transitionPins?: readonly TransitionPin[]
}

const doc = (d: { readonly json: unknown } | { readonly html: string }): CodecDocument =>
  'html' in d ? decodeHtmlFormDocument(d.html) : { kind: 'json', root: d.json }
const served = (r: ReadSpec): SmallDomainOwnerRead => ({
  kind: 'served',
  url: r.url,
  document: doc(r),
})

function witness(s: WitnessSpec): SmallDomainTransitionWitness {
  return {
    createResponse: doc(s.create),
    entityPath: s.entityPath,
    target: s.target,
    ownerBefore: served(s.before),
    stability: { kind: 're_read', read: served(s.reRead) },
    ownerAfter: served(s.after),
    postReads: s.postReads.map(served),
    intent: s.intent,
    submission: s.submission,
  }
}

const outcome = (s: WitnessSpec): string => {
  const r = evaluateSmallDomainTransition(witness(s))
  return r.ok ? 'confirmed' : r.reject
}

const CORPUS = new URL('./parity/corpus/', import.meta.url)
const cases = readdirSync(CORPUS)
  .filter(f => f.endsWith('.json'))
  .sort()
  .map(f => JSON.parse(readFileSync(new URL(f, CORPUS), 'utf8')) as Case)
  .filter(c => c.transitionPins !== undefined)

describe('CC-W1A: small-domain transition clean-twin FP pins (@kernel)', () => {
  test('the three CC-W1A clean-twin cases are discovered', () => {
    const ids = cases.map(c => c.id)
    for (const id of [
      'r305-cc-w1a-audit-counter-spoof-fp',
      'r305-cc-w1a-monotonic-post-counter-fp',
      'r305-cc-w1a-html-form-index-shift-fp',
    ])
      assert.ok(ids.includes(id), id)
  })
  for (const c of cases)
    describe(c.id, () => {
      test('is a rejecting FP case with a confirming twin beside its clean twins', () => {
        assert.equal(c.side, 'fp')
        assert.equal(c.expected.confirmed, false)
        const pins = c.transitionPins ?? []
        assert.ok(pins.some(p => p.side === 'tp') && pins.some(p => p.side === 'fp'))
        for (const p of pins) {
          assert.equal(p.expected.confirmed, p.side === 'tp', p.id)
          assert.equal(p.expected.outcome === 'confirmed', p.side === 'tp', p.id)
        }
      })
      for (const p of c.transitionPins ?? [])
        test(`${p.side} ${p.id}`, () => assert.equal(outcome(p.witness), p.expected.outcome))
    })
})
