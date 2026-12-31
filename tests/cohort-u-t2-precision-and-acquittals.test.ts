/**
 * Rung 1 (hermetic, `$0`): a same-entity conviction that states its `primaryEntity` is held to it, and an exclusion with no
 * witnessed effect says what the wire showed.
 *
 *   1. `namesEntity` reads identifiers, `entityGapOf` the executable text of the restriction spans alone.
 *   2. Runs closed for real over the provider transport: a restriction on another entity is sent back once, then dropped
 *      (CLEAN); one on the convicted entity is judged, at once or after the one correction (TP).
 *   3. No other label is asked for an entity.
 *   4. `exclusionDetailOf` for `unwitnessed_source_only`.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  entityGapOf,
  namesEntity,
} from '../src/server/verify/policy-corroboration/primary-entity.ts'
import {
  pinRepoIntake,
  verifyCitedSpans,
  type SpanVerification,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { SPAN_CLAIM_TOOL_NAME } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { decodeSubmitVerdict } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { secondAnswerOf } from '../src/server/verify/policy-corroboration/sibling-policy-reopen.ts'
import { exclusionDetailOf } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  RESTRICTION_BASES,
  restrictsSameEntity,
  type RestrictionBasis,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { cite, close, CONVICTS, liveBinder, modelServer } from './helpers/post-loop-close.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import { offerOf } from './helpers/review-offer.ts'

describe('1. the entity a restriction names', () => {
  test('TP: however an identifier spells it', () => {
    for (const [text, entity] of [
      ['Item.where(team: user.team)', 'Item'],
      ['db.items.filter(visible)', 'Item'],
      ["router.get('/items/:id', guard)", 'Item'],
      ['can(user, itemId)', 'items'],
      ['class HTTPItemPolicy', 'Item'],
      ['select * from order_items', 'OrderItem'],
      ['orderItemsFor(user)', 'order_item'],
      ["resources('/order-items')", 'Order Item'],
      ['from orderitems', 'OrderItem'],
      ['categories.scope(user)', 'Category'],
      ['policy(Batch)', 'batches'],
      ['Record.visible', 'Shop::Record'],
      ['record.visible', 'App\\Models\\Record'],
    ] as const)
      assert.ok(namesEntity(text, entity), `${text} names ${entity}`)
  })
  test('CLEAN: a part of another word, another entity or no name at all is not it', () => {
    for (const [text, entity] of [
      ['itemize(all)', 'Item'],
      ['Account.where(team: user.team)', 'Item'],
      ['Order.visible', 'OrderItem'],
      ['Shop.visible', 'Shop::Record'],
      ['return deny()', 'Item'],
      ['', 'Item'],
      ['Item', ' :: '],
    ] as const)
      assert.ok(!namesEntity(text, entity), `${text} does not name ${entity}`)
  })

  const span = (executableText: string) =>
    ({ kind: 'verified', executableText }) as unknown as SpanVerification
  const gapOf = (restriction: string, basis: RestrictionBasis, name: string | null) =>
    entityGapOf(
      {
        restrictionBasis: basis,
        primaryEntity: name === null ? { kind: 'unstated' } : { kind: 'stated', name },
        citations: [
          { ...cite(1, ''), role: 'unguarded_path' },
          { ...cite(2, ''), role: 'restriction' },
        ],
      },
      [span('Item.find(id)'), span(restriction)],
    )

  test('only a restriction span counts, and only under a same-entity basis', () => {
    const same = RESTRICTION_BASES.filter(restrictsSameEntity)
    assert.deepEqual(same, ['same_entity_read_restricted', 'same_entity_same_operation_restricted'])
    for (const basis of RESTRICTION_BASES) {
      const other = gapOf('Account.where(team: t)', basis, 'Item')
      assert.deepEqual(other, same.includes(basis) ? { entity: 'Item' } : null, basis)
      assert.equal(gapOf('Item.where(team: t)', basis, 'Item'), null)
      assert.equal(gapOf('Account.where(team: t)', basis, null), null, 'nothing stated to check')
    }
  })
})

const VIEW = 'export const view = (req, res) => res.json(find(req.params.id)) // any Item'
const OTHER_ENTITY =
  'export const form = (req, res) => res.json(accounts.filter(a => a.team === req.user.team)) // for an Item'
const SAME_ENTITY =
  'export const list = (req, res) => res.json(items.filter(i => i.team === req.user.team))'
const ATTRIBUTE = '#[Guarded]'

/** The run's repository with one source file: the handler, a scope of another entity and one of the same entity. */
function commitSource(repo: string): void {
  writeFileSync(
    join(repo, 'src/keys.js'),
    [VIEW, OTHER_ENTITY, SAME_ENTITY, ATTRIBUTE, 'run()', ''].join('\n'),
  )
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  execFileSync('git', ['-C', repo, ...identity, 'commit', '-qam', 'source'], { stdio: 'ignore' })
}

const call = (name: string, args: Record<string, unknown>) => ({
  ...{ text: '', calls: [{ name, arguments: args }] },
})
const convicts = (restrictionLine: number, over: Record<string, unknown> = {}) => {
  assert.ok(CONVICTS.kind === 'submitted')
  return call('submit_verdict', {
    ...(CONVICTS.args as object),
    violationCase: 'View finds any record, while a sibling limits records to the team.',
    citations: [cite(1, 'unguarded_path'), cite(restrictionLine, 'restriction')],
    ...over,
  })
}
const CONSISTENT = call(SPAN_CLAIM_TOOL_NAME, { verdict: 'consistent', contradictions: [] })
const CONTRADICTED = call(SPAN_CLAIM_TOOL_NAME, {
  verdict: 'contradicted',
  contradictions: [
    {
      claim: 'View finds any record.',
      opposingQuote: 'find(req.params.id)',
      line: 'src/keys.js:1',
    },
  ],
})
const ITEM = { primaryEntity: 'Item' }
const HELD = 'rejected (entity_unnamed)'

type Reply = Parameters<typeof modelServer>[1][number]

async function reviewed(t: TestContext, replies: readonly Reply[]) {
  const s = await closeScan(t)
  const root = projectReposDir(s.storage.directory, s.storage.run(s.runId).projectId)
  commitSource(join(root, 'acme', 'app'))
  s.seal(stripped())
  const { bodies, profile } = await modelServer(t, [...replies])
  await close(s, liveBinder(profile), { session: s.open() })
  const events = s.storage.eventsAfter(s.runId, 0)
  return {
    events,
    bodies,
    end: {
      outcomes: events.find(e => e.kind === TIER2_JUDGED_EVENT.settled)?.detail['outcomes'],
      persisted: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
      requests: bodies.length,
    },
  }
}

describe('2. a conviction is held to the entity it states', () => {
  const JUDGED = { outcomes: { judged: 1 }, persisted: 1 }
  const DROPPED = { outcomes: { 'abstain.entity_unnamed': 1 }, persisted: 0 }

  test('TP: a scope on another read of the same entity is judged with no question', async t => {
    const { bodies, end } = await reviewed(t, [convicts(3, ITEM), CONSISTENT])
    assert.deepEqual(end, { ...JUDGED, requests: 2 })
    assert.ok(!bodies.join('').includes(HELD))
  })

  test('TP: the one correction cites the scope of that entity, and is judged', async t => {
    const { bodies, end } = await reviewed(t, [convicts(2, ITEM), convicts(3, ITEM), CONSISTENT])
    assert.deepEqual(end, { ...JUDGED, requests: 3 })
    assert.ok(bodies[1]!.includes(HELD))
  })

  test('TP: a conviction that states no entity is not checked for one', async t => {
    const { end } = await reviewed(t, [convicts(3), CONSISTENT])
    assert.deepEqual(end, { ...JUDGED, requests: 2 })
  })

  test('CLEAN: the scope of another entity is sent back once, then dropped; a comment names nothing', async t => {
    const again = convicts(2, { ...ITEM, violationCase: 'View finds any item at all.' })
    const { bodies, end, events } = await reviewed(t, [convicts(2, ITEM), again, CONSISTENT])
    assert.deepEqual(end, { ...DROPPED, requests: 2 })
    assert.ok(bodies[1]!.includes(HELD))
    const abstained = events.find(e => e.detail['reason'] === 'entity_unnamed')
    assert.deepEqual(abstained?.detail['primaryEntity'], { kind: 'stated', name: 'Item' })
  })

  test('CLEAN: leaving the entity out of the correction takes nothing back', async t => {
    const { end } = await reviewed(t, [convicts(2, ITEM), convicts(2), CONSISTENT])
    assert.deepEqual(end, { ...DROPPED, requests: 2 })
  })

  test('TP: a corrected citation is judged on its own when the correction leaves the entity out', async t => {
    const { bodies, end } = await reviewed(t, [convicts(2, ITEM), convicts(3), CONSISTENT])
    assert.deepEqual(end, { ...JUDGED, requests: 3 })
    assert.ok(bodies[1]!.includes(HELD))
  })

  for (const [name, line, settles, requests] of [
    ['TP: a later conviction without the entity settles on its own citations', 3, JUDGED, 5],
    ['CLEAN: a later conviction without the entity is still held to it', 2, DROPPED, 4],
  ] as const)
    test(name, async t => {
      const last = convicts(line, { violationCase: 'View applies no team filter to the record.' })
      const { bodies, end } = await reviewed(t, [
        ...[convicts(2, ITEM), convicts(3, ITEM), CONTRADICTED, last, CONSISTENT],
      ])
      assert.deepEqual(end, { ...settles, requests })
      assert.ok(bodies[1]!.includes(HELD))
    })

  test('a second review that ends there leaves a first conviction standing', () => {
    const second = {
      ...{ kind: 'assessed', reply: {}, inspected: [] },
      verdict: { tier: 'abstain', reason: 'entity_unnamed' },
    } as unknown as Parameters<typeof secondAnswerOf>[0]
    assert.equal(secondAnswerOf(second).kind, 'undecided')
  })

  test('the executable text of a span carries no comment and no host mark', async t => {
    const s = await closeScan(t)
    const root = projectReposDir(s.storage.directory, s.storage.run(s.runId).projectId)
    const repo = join(root, 'acme', 'app')
    commitSource(repo)
    const pin = await pinRepoIntake(repo, join(s.storage.directory, 'pins'), livePhase2Signal())
    assert.ok(pin.kind === 'pinned', JSON.stringify(pin))
    const [commented, attribute] = verifyCitedSpans(LEXICAL_SPAN_LIVENESS, pin.repo, [
      { path: 'src/keys.js', startLine: 2, endLine: 2 },
      { path: 'src/keys.js', startLine: 4, endLine: 5 },
    ])
    assert.ok(commented?.kind === 'verified' && attribute?.kind === 'verified')
    assert.ok(
      commented.span.text.includes('Item') && !namesEntity(commented.executableText, 'Item'),
    )
    assert.ok(namesEntity(attribute.executableText, 'Guarded'))
    // The host tags that line `[attribute or comment]`: the tag is no word of the source.
    assert.ok(!namesEntity(attribute.executableText, 'Comment'))
  })
})

describe('3. no other label is asked for an entity', () => {
  const OPEN = 'INTENTIONALLY_OPEN_OR_UNSPECIFIED'
  const UNDECIDED = 'INSUFFICIENT_EVIDENCE'
  const VIOLATED = 'EXPLICIT_RESTRICTION_VIOLATED'
  const offer = offerOf([OPEN, VIOLATED, UNDECIDED])
  const argsOf = (label: string, over: object = {}): object => {
    assert.ok(CONVICTS.kind === 'submitted')
    return { ...(CONVICTS.args as object), label, ...over }
  }

  test('left out it decodes on every label; what another label puts there never rejects the call', () => {
    for (const label of [OPEN, UNDECIDED, VIOLATED])
      for (const over of label === VIOLATED ? [{}] : [{}, { primaryEntity: '' }, ITEM]) {
        const parse = decodeSubmitVerdict(argsOf(label, over), offer)
        assert.ok(parse.kind === 'parsed', `${label}: ${JSON.stringify(parse)}`)
        assert.deepEqual(parse.reply.primaryEntity, { kind: 'unstated' })
      }
  })

  test('a conviction states a name or nothing', () => {
    const named = decodeSubmitVerdict(argsOf(VIOLATED, { primaryEntity: ' Item ' }), offer)
    assert.ok(named.kind === 'parsed')
    assert.deepEqual(named.reply.primaryEntity, { kind: 'stated', name: 'Item' })
    for (const primaryEntity of ['', ' :: ', 7, null, ['Item']])
      assert.deepEqual(decodeSubmitVerdict(argsOf(VIOLATED, { primaryEntity }), offer), {
        ...{ kind: 'malformed', reason: 'primary_entity_not_a_name' },
        detail: JSON.stringify(primaryEntity),
      })
  })

  for (const [label, outcome] of [
    [OPEN, 'abstain.label_intentionally_open'],
    [UNDECIDED, 'abstain.label_insufficient_evidence'],
  ] as const)
    test(`a live ${label} without one settles on its own label`, async t => {
      const { bodies, end } = await reviewed(t, [call('submit_verdict', { ...argsOf(label) })])
      assert.deepEqual(end.outcomes, { [outcome]: 1 })
      assert.ok(!bodies.join('').includes(HELD))
    })
})

describe('4. an unwitnessed exclusion says what the wire showed', () => {
  const entry = { kind: 'excluded', sourceLeadRef: 'lead-1', absorbed: [] } as const
  const detailOf = (
    wire: Extract<
      Parameters<typeof exclusionDetailOf>[0],
      { reason: 'unwitnessed_source_only' }
    >['wire'],
  ) => exclusionDetailOf({ ...entry, reason: 'unwitnessed_source_only', wire })

  test('a served answer that proves nothing, and a refused probe with its own reason', () => {
    assert.equal(
      detailOf({
        ...{ kind: 'source_only', bearing: 'wire_only' },
        witness: { kind: 'served_only', probeExchangeId: 'p', status: 200 },
      }),
      'unwitnessed_source_only: 200, and nothing recorded shows the claimed effect',
    )
    assert.equal(
      detailOf({ kind: 'refused', reason: 'probe_not_served', detail: 'status 500' }),
      'probe_not_served: status 500',
    )
  })

  test('CLEAN: a reason that says it all still has no detail', () => {
    for (const reason of [
      'highest_ranked_actor_only',
      'already_acquitted',
      'already_judged',
    ] as const)
      assert.equal(exclusionDetailOf({ ...entry, reason }), null)
  })
})
