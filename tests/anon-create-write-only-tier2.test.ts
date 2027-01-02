/**
 * Rung 1 ($0, 127.0.0.1 only): an anonymous create nobody is seen to read back is no Tier 1 finding and is not lost either:
 * it reaches the advisory review (Tier 2), which reads the source. One that visitors can read reaches nobody. Real broker,
 * proof host, kernel and KIS taps, then the production lead selector and review intake.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'

import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { projectDefenseCaseFile } from '../src/server/verify/policy-corroboration/case-file.ts'
import { reviewedRound } from './helpers/service-event-round.ts'
import {
  startJsonFixture,
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const BASE = '/api/v1/survey'
const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'ada', tenant: 'org-a', role: 'member', token: 'tok-ada-wo-31c8' },
]
const PROOF = `
  const create = (who, text) => who.fetch('${BASE}/answers', { method: 'POST', json: { text } })
  await kovo.control(() => create(kovo.user('ada'), 'signed in'))
  await kovo.probe(() => create(kovo.users.anon, 'signed out'))
  const contact = who => who.fetch('${BASE}/contacts', { method: 'POST', json: { name: 'x' } })
  await contact(kovo.users.anon)
  await contact(kovo.user('ada'))`

/** `write_only`: no route reads an answer back; `public_page`: anyone with the id reads it. */
async function surveyApp(t: TestContext, reads: 'write_only' | 'public_page') {
  const answers = new Map<string, unknown>()
  const origin = await startJsonFixture(
    t,
    PERSONAS,
    ({ actor, method, url, json }): FixtureReply => {
      const [kind, id] = url.pathname.slice(BASE.length + 1).split('/')
      if (method !== 'POST') {
        const row =
          reads === 'public_page' && kind === 'answers' ? answers.get(id ?? '') : undefined
        return row === undefined ? [404, { code: 'not_found' }] : [200, row]
      }
      if (kind === 'contacts' && actor === null) return [401, { code: 'unauthenticated' }]
      const row = { id: randomUUID(), text: json.text }
      if (kind === 'answers') answers.set(row.id, row)
      return [200, row]
    },
  )
  return { origin, personas: [...PERSONAS] }
}

describe('an anonymous create nobody is seen to read back', () => {
  for (const oracle of ['missing_authentication', UNIVERSAL_PROVE_ORACLE]) {
    it(`${oracle}: a write-only create reaches the advisory review once`, async t => {
      const round = await reviewedRound(t, await surveyApp(t, 'write_only'), PROOF, oracle)
      const [lead, ...others] = round.leads
      assert.equal(others.length, 0)
      assert.equal(lead?.oracle, 'missing_authentication', JSON.stringify(round.drops))
      assert.equal(lead.admitClass, 'structural_block')
      assert.deepEqual(
        round.reviews.map(r => r.kind),
        ['review'],
      )
      const [review] = round.reviews
      assert.ok(review?.kind === 'review')
      assert.ok(projectDefenseCaseFile(review.case.doc).includes(`${BASE}/answers`))
    })
    it(`${oracle}: a create with a public page reaches nobody`, async t => {
      const round = await reviewedRound(t, await surveyApp(t, 'public_page'), PROOF, oracle)
      assert.deepEqual([round.leads, round.reviews], [[], []])
    })
  }
})
