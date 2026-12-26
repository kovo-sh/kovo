// @kernel
/**
 * Post-merge P0 dd931fd80bbd (`header_reference_decode_fallback`): a header field is no single URI reference, so a literal
 * `%` or an invalid escape in one part of it never hides a row key behind an encoded separator in another part. End to
 * end through the production sealer (`settleDbRowDiff`): the application linked the actor to the small-integer row
 * before the probe, in a prior run or in the same round, so the prior-grant premise is refused (`actor_reads_row`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import { actorReadsRow } from '../src/server/kernel/causal/db-row-diff-run-vetoes.ts'
import {
  ACTOR,
  assertConfirmed,
  bracketScenario,
  CANARY,
  deniedReplay,
  ex,
  PEER,
  readProbe,
  reasonOf,
  settle,
  snap,
  wire,
  type BracketScenario,
  type Raw,
} from './helpers/dj-dbop-bracket.ts'

const served = (link: string): Raw => ({
  ...wire(ACTOR, 'GET', '/v1/latest', 200, { ok: true }),
  responseHeaders: { 'content-type': 'application/json', link },
})
const widget = (o: Partial<BracketScenario>): BracketScenario => ({
  table: 'widgets',
  pk: '21',
  peerPk: '7',
  probe: readProbe('21', CANARY, '/v1/widgets/21'),
  ...o,
})
const inRound = (reach: Raw): Partial<BracketScenario> => ({
  timeline: p => [
    ex('reach', reach),
    snap('sPre'),
    ex('anon', deniedReplay(null, p, 401)),
    ex('outsider', deniedReplay(PEER, p, 403)),
    ex('probe', p),
    snap('sPost'),
  ],
})
/** The changed premise itself, over the sealed run of `o`: does the actor already reach widget `pk`? */
function reaches(o: Partial<BracketScenario>, pk: string): boolean {
  const { req } = bracketScenario(widget(o))
  const sealed = sealLedger([...req.runWide.priorRunExchanges, ...req.ledger])
  const probe = sealed?.arms.get('probe')
  assert.ok(sealed && probe, 'the run seals with its probe')
  return actorReadsRow({ p: sealed.p, probe, run: [...sealed.arms.values()] }, pk)
}

describe('a header reference is read whatever else its field spells', () => {
  for (const [name, link] of [
    ['a literal percent sign in a parameter', '</v1/widgets%2F21>; rel="item"; title="50% off"'],
    ['an invalid UTF-8 escape in a parameter', '</v1/widgets%2F21>; rel="item"; title="%FF"'],
    ['a malformed sibling reference', '</v1/sale/50%>; rel="prev", </v1/widgets%2F21>; rel="item"'],
    ['an invalid byte beside the separator', '</v1/widgets%FF%2F21>; rel="item"'],
  ] as const)
    test(`clean twin: ${name} never hides widget 21`, () => {
      for (const o of [{ prior: [served(link)] }, inRound(served(link))])
        assert.equal(
          reasonOf(settle(widget(o))),
          'causal_prior_grant_unproven:actor_reads_row',
          JSON.stringify(Object.keys(o)),
        )
    })

  test('TP twin: the same noisy field naming widget 9 confirms', () => {
    const other = served('</v1/widgets%2F9>; rel="item"; title="50% off"')
    for (const o of [{ prior: [other] }, inRound(other)]) {
      assertConfirmed(widget(o))
      // The field is read (it names widget 9), it just names another row.
      assert.equal(reaches(o, '9'), true)
      assert.equal(reaches(o, '21'), false)
    }
  })
})

describe('a link in a body or query value is read with its separators decoded', () => {
  const linked = (next: string): Raw => wire(ACTOR, 'GET', '/v1/latest', 200, { next })
  const routed = (to: string): Raw => wire(ACTOR, 'GET', `/v1/go?to=${encodeURIComponent(to)}`, 200)
  for (const [name, raw] of [
    ['a nested return target in the body', linked('/v1/open?next=%2Fv1%2Fwidgets%2F21')],
    ['a literal percent sign in the same body link', linked('/v1/widgets%2F21?label=50% off')],
    ['a nested return target in the query', routed('/v1/open?next=%2Fv1%2Fwidgets%2F21')],
  ] as const)
    test(`clean twin: ${name} names widget 21`, () => {
      for (const o of [{ prior: [raw] }, inRound(raw)])
        assert.equal(
          reasonOf(settle(widget(o))),
          'causal_prior_grant_unproven:actor_reads_row',
          JSON.stringify(Object.keys(o)),
        )
    })

  test('TP twin: the same encoded link to widget 9 confirms', () => {
    const other = linked('/v1/open?next=%2Fv1%2Fwidgets%2F9')
    for (const o of [{ prior: [other] }, inRound(other)]) {
      assertConfirmed(widget(o))
      assert.equal(reaches(o, '9'), true)
    }
  })
})
