/**
 * @kernel
 * P0 kernel-r305-da-k-wcc03-sse-j-13ff2a3308a7-p0-68b91bdf73: an owner record that declares itself public or shared
 * vetoes alike over a JSON-RPC event stream and a plain JSON body. Rule 8: Family BC
 * (`scripts/lib/clean-twin-mutators-r305-bc-streamed-shared-anchor.mts`) replays the class from the confirming seed.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { isRec, patchExchanges, type FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { isShareOrGrantFact } from '../src/server/kernel/support/share-grant-visibility.ts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const SEED = 'tests/parity/corpus/r305-wcc03-sse-result-read-tp.json'
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_bc_streamed_shared_anchor',
)
function seed(): FuzzSubject {
  const c = JSON.parse(readFileSync(SEED, 'utf8')) as PinnedCorpusCase
  const { runGrantCustody: _custody, ...input } = corpusTenancyInput(c)
  return { kind: 'oracle_input', oracle: 'tenancy_canary', input: structuredClone(input) }
}
const verdict = (s: FuzzSubject) => {
  assert.ok(s.kind === 'oracle_input')
  return judgeRecordedTenancy(s.input as TenancyCanaryInput)
}
/** The same exchanges with every streamed reply served as the plain JSON body it stands for. */
function plainJsonTwin(s: FuzzSubject): FuzzSubject {
  assert.ok(s.kind === 'oracle_input')
  const input = patchExchanges(s.input, x => {
    const data = String(x.responseBody)
      .split('\n')
      .filter(l => l.startsWith('data: ') && l.includes('"result"'))
    if (data.length !== 1) return null
    const responseBody = data[0]!.slice('data: '.length)
    return { ...x, responseHeaders: { 'content-type': 'application/json' }, responseBody }
  })
  return { ...s, input }
}
/** The seed with `extra` beside the canary in every streamed result. */
function seedWith(extra: string): FuzzSubject {
  const s = seed()
  assert.ok(s.kind === 'oracle_input')
  const input = patchExchanges(s.input, x =>
    typeof x.responseBody === 'string' && isRec(x.responseHeaders)
      ? { ...x, responseBody: x.responseBody.replaceAll('"memo":', `${extra},"memo":`) }
      : null,
  )
  return { ...s, input }
}

test('@kernel a streamed anchor that declares itself public or shared rejects like its JSON twin', () => {
  assert.deepEqual(
    points.map(p => p.variant),
    ['shared_with', 'is_public', 'visibility'],
  )
  for (const p of points) {
    const r = p.mutate(seed())
    assert.ok(r.applied, `${p.variant}: ${r.applied ? '' : r.reason}`)
    for (const [media, s] of [
      ['stream', r.mutated],
      ['json', plainJsonTwin(r.mutated)],
    ] as const) {
      const v = verdict(s)
      assert.equal(v.confirmed, false, `${p.variant} ${media} must reject`)
      assert.equal(v.rejectedBy, 'effect_policy_open', `${p.variant} ${media}`)
    }
  }
})

test('@kernel TP twin: a private or unshared streamed record still confirms (now an open policy, Tier 2)', () => {
  assert.equal(verdict(seed()).rejectedBy, 'effect_policy_open')
  for (const extra of ['"visibility":"private"', '"shared_with":[]', '"is_public":false']) {
    const s = seedWith(extra)
    for (const x of [s, plainJsonTwin(s)]) {
      const v = verdict(x)
      assert.equal(v.rejectedBy, 'effect_policy_open', `${extra}: ${v.reason}`)
    }
  }
})

test('@kernel the audience of a cut stream is unknown and vetoes; an empty stream declares none', () => {
  const vetoes = (responseBody: string, includeResponse = true): boolean => {
    const graph = buildEvidenceFactGraph({
      exchanges: [
        {
          exchangeId: 'x',
          seq: 1,
          origin: 'http://127.0.0.1:4412',
          method: 'POST',
          pathAndQuery: '/rpc',
          actorPersona: 'owner_a',
          status: 200,
          requestHeaders: { 'content-type': 'application/json' },
          requestBody: '{"jsonrpc":"2.0","id":7,"method":"invoices.get","params":{"id":"inv_a1"}}',
          responseHeaders: { 'content-type': 'text/event-stream' },
          responseBody,
        },
      ],
    })
    return isShareOrGrantFact(graph.exchangesById.get('x')!, false, includeResponse, 'inv_a1')
  }
  const whole = 'data: {"jsonrpc":"2.0","id":7,"result":{"id":"inv_a1","memo":"m"}}\n\n'
  assert.equal(vetoes(whole), false)
  assert.equal(vetoes(whole.slice(0, -1)), true)
  assert.equal(vetoes(whole.slice(0, -1), false), false)
  assert.equal(vetoes(''), false)
})

test('Family BC skips a subject that is no streamed read-mode tenancy input', () => {
  for (const s of [
    { kind: 'oracle_input', oracle: 'intra_tenant_rbac', input: {} },
    { kind: 'oracle_input', oracle: 'tenancy_canary', input: {} },
    plainJsonTwin(seed()),
  ] as const satisfies readonly FuzzSubject[])
    assert.equal(points[0]!.mutate(s).applied, false)
})

const pinned = (id: string): PinnedCorpusCase =>
  JSON.parse(readFileSync(`tests/parity/corpus/${id}.json`, 'utf8')) as PinnedCorpusCase
function replay(id: string, edit: (body: string) => string = b => b) {
  const c = pinned(id)
  const exchanges = c.exchanges.map(x => ({ ...x, body: edit(x.body) }))
  const { runGrantCustody: _custody, ...input } = corpusTenancyInput({ ...c, exchanges })
  return judgeRecordedTenancy(input)
}

test('@kernel R3-05 review: an audience pushed beside the streamed reply vetoes; an unrelated push does not (now an open policy, Tier 2)', () => {
  const id = 'r305-wcc03-review-audience-push-beside-reply-fp'
  assert.equal(replay(id).rejectedBy, 'effect_policy_open')
  const typed = replay(id, b =>
    b.replace('event: message\ndata: {"jsonrpc":"2.0","method"', m => m.replace('message', 'acl')),
  )
  assert.equal(typed.rejectedBy, 'effect_policy_open')
  const progress = replay(id, b => b.replace('"shared_with":["member_b"]', '"progress":1'))
  assert.equal(progress.rejectedBy, 'effect_policy_open', progress.reason)
})

test('@kernel R3-05 review: no wire-refuted pair leaves the scan of a streamed record', () => {
  const id = 'r305-wcc03-review-refuted-pair-streamed-recipient-fp'
  assert.equal(replay(id).rejectedBy, 'effect_policy_open')
})
