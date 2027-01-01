/**
 * Rung 1 (hermetic, `$0`): the data class of a Tier 2 conviction's effect. The reviewer's `sensitive` lifts the advisory CVSS
 * score only when the separate check quotes a line and the host finds that quote in the executable text of a cited span.
 * Anything less is `metadata`, and never costs the conviction.
 *
 *   1. Runs closed for real over the provider transport, down to the stored grade and the lead export.
 *   2. What the check is asked and may answer, for a `sensitive` claim and for every other one.
 *   3. The host's own check of the quote, over spans resolved in a real repository.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { judgedGradeFieldsOf } from '../src/server/app/export/leads-export.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import {
  attestedDataClassOf,
  SENSITIVE_CLAIM_QUESTION,
  SENSITIVE_QUOTE_KEY,
} from '../src/server/verify/policy-corroboration/effect-data-class.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  pinRepoIntake,
  verifyCitedSpans,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  decodeSpanClaimReport,
  SPAN_CLAIM_TOOL_NAME,
  SPAN_CLAIM_TOOLS,
  spanClaimPromptOf,
  spanClaimToolsOf,
  type ConvictionClaims,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import {
  cite,
  close,
  CONVICTS,
  liveBinder,
  modelServer,
  served,
} from './helpers/post-loop-close.ts'
import { BARE_PROBE } from './helpers/review-offer.ts'

/** SYNTHETIC: a handler that serves a credential, the scope its sibling applies, and a field named in a comment alone. */
const SOURCE = [
  'export const view = (req, res) => res.json({ id: row.id, signingSecret: row.signingSecret })',
  'export const list = (req, res) => res.json(rows.filter(r => r.team === req.user.team))',
  'export const label = (req, res) => res.json({ id: row.id }) // never the accessToken',
]
const SECRET_FIELD = 'signingSecret: row.signingSecret'

function commitSource(repo: string): void {
  writeFileSync(join(repo, 'src/keys.js'), [...SOURCE, ''].join('\n'))
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  execFileSync('git', ['-C', repo, ...identity, 'commit', '-qam', 'source'], { stdio: 'ignore' })
}

const call = (name: string, args: Record<string, unknown>) => ({
  ...{ text: '', calls: [{ name, arguments: args }] },
})
const verdict = (over: Record<string, unknown> = {}) => {
  assert.ok(CONVICTS.kind === 'submitted')
  return call('submit_verdict', { ...(CONVICTS.args as object), ...over })
}
const consistent = (over: Record<string, unknown> = {}) =>
  call(SPAN_CLAIM_TOOL_NAME, { verdict: 'consistent', ...over })
const SENSITIVE = { effectDataClass: 'sensitive' }
const QUOTED = { [SENSITIVE_QUOTE_KEY]: SECRET_FIELD }

type Reply = Parameters<typeof modelServer>[1][number]

async function reviewed(t: TestContext, ...replies: readonly Reply[]) {
  const s = await closeScan(t)
  commitSource(
    join(
      projectReposDir(s.storage.directory, s.storage.run(s.runId).projectId),
      ...['acme', 'app'],
    ),
  )
  s.seal(stripped())
  const { bodies, profile } = await modelServer(t, replies)
  await close(s, liveBinder(profile), { session: s.open() })
  // The run timeline reads every record back through its strict schema.
  await served(s)
  const events = s.storage.eventsAfter(s.runId, 0)
  const rows = s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId)
  return {
    bodies,
    outcomes: events.find(e => e.kind === TIER2_JUDGED_EVENT.settled)?.detail['outcomes'],
    judged: events.find(e => e.kind === TIER2_JUDGED_EVENT.leadJudged)?.detail,
    grades: rows.map(judgedGradeFieldsOf),
  }
}

describe('1. a review closed for real', () => {
  test('TP: a quoted executable credential line is sensitive, and lifts the stored score', async t => {
    const plain = await reviewed(t, verdict(), consistent())
    const lifted = await reviewed(t, verdict(SENSITIVE), consistent(QUOTED))
    for (const { outcomes } of [plain, lifted]) assert.deepEqual(outcomes, { judged: 1 })
    const [low] = plain.grades
    const [high] = lifted.grades
    assert.equal(low!.effectDataClass, 'metadata')
    assert.equal(high!.effectDataClass, 'sensitive')
    assert.equal(lifted.judged!['effectDataClass'], 'sensitive')
    assert.ok(high!.cvssScore! > low!.cvssScore!, `${high!.cvssScore} > ${low!.cvssScore}`)
    assert.match(high!.cvssVector!, /\/[CI]:H/)
    assert.doesNotMatch(low!.cvssVector!, /\/[CI]:H/)
  })

  for (const [name, submitted, report] of [
    ['the claim is left out', {}, {}],
    ['the claim is left out, whatever the check quotes', {}, QUOTED],
    ['the check quotes nothing', SENSITIVE, {}],
    ['the quote is in no cited line', SENSITIVE, { [SENSITIVE_QUOTE_KEY]: 'row.passwordHash' }],
    [
      'the quote is in a comment alone',
      { ...SENSITIVE, citations: [cite(3, 'unguarded_path'), cite(2, 'restriction')] },
      { [SENSITIVE_QUOTE_KEY]: 'accessToken' },
    ],
    ['the quote is no text', SENSITIVE, { [SENSITIVE_QUOTE_KEY]: 7 }],
  ] as const)
    test(`CLEAN: ${name}: the conviction stands, as metadata`, async t => {
      const { outcomes, grades, bodies } = await reviewed(t, verdict(submitted), consistent(report))
      assert.deepEqual(outcomes, { judged: 1 })
      assert.equal(grades[0]!.effectDataClass, 'metadata')
      assert.doesNotMatch(grades[0]!.cvssVector!, /\/[CI]:H/)
      assert.equal(bodies.length, 2, 'nothing is asked again over it')
    })

  for (const [label, outcome] of [
    ['INTENTIONALLY_OPEN_OR_UNSPECIFIED', 'abstain.label_intentionally_open'],
    ['INSUFFICIENT_EVIDENCE', 'abstain.label_insufficient_evidence'],
  ] as const)
    test(`CLEAN: ${label} that claims it is no conviction and has no score`, async t => {
      const { outcomes, grades } = await reviewed(t, verdict({ ...SENSITIVE, label }))
      assert.deepEqual([outcomes, grades], [{ [outcome]: 1 }, []])
    })

  test('CLEAN: a refuted conviction stays dropped, whatever it quotes', async t => {
    const refuted = call(SPAN_CLAIM_TOOL_NAME, {
      verdict: 'contradicted',
      contradictions: [{ claim: 'c', opposingQuote: SECRET_FIELD, line: 'src/keys.js:1' }],
      ...QUOTED,
    })
    const { outcomes, grades } = await reviewed(t, verdict(SENSITIVE), refuted)
    assert.deepEqual([outcomes, grades], [{ 'abstain.span_claim_mismatch': 1 }, []])
  })
})

describe('2. what the check is asked', () => {
  const inputOf = (effectDataClass: ConvictionClaims['effectDataClass']): ConvictionClaims => ({
    review: { kind: 'sealed_effect', probe: BARE_PROBE },
    violationCase: 'v',
    steelmanDefense: 's',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'restricted_or_bypassed',
    restrictionBasis: 'same_entity_read_restricted',
    requirementBasis: 'executable_production_code',
    effectDataClass,
    readImpact: 'settled_by_wire',
    citedSpans: [],
  })
  const askedOf = (input: ConvictionClaims) => spanClaimPromptOf(input, 'standard').user

  test('only a sensitive claim adds the question and lets a consistent report add its quote', () => {
    assert.ok(askedOf(inputOf('sensitive')).includes(SENSITIVE_CLAIM_QUESTION))
    assert.ok(!askedOf(inputOf('metadata')).includes('effectDataClass'))
    assert.equal(spanClaimToolsOf('metadata'), SPAN_CLAIM_TOOLS)
    const variants = spanClaimToolsOf('sensitive')[0].parameters.anyOf
    assert.deepEqual(
      variants.map(v => Object.keys(v.properties)),
      [
        ['verdict', SENSITIVE_QUOTE_KEY],
        ['verdict', 'contradictions'],
        ['verdict', 'unestablished'],
      ],
    )
    assert.deepEqual(variants[0]!.required, ['verdict'], 'the quote is never owed')
  })

  test('a quote never changes how a report is read', () => {
    const decoded = (report: object) => decodeSpanClaimReport(JSON.stringify(report), () => ['q'])
    assert.deepEqual(decoded({ verdict: 'consistent', ...QUOTED }), {
      ...{ kind: 'consistent', sensitiveQuote: SECRET_FIELD },
    })
    const open = [{ claim: 'c', evidence: 'e' }]
    for (const report of [{ verdict: 'not_established', unestablished: open }, { verdict: 'odd' }])
      assert.deepEqual(decoded({ ...report, ...QUOTED }), decoded(report))
  })
})

test('3. the quote counts only in the executable text of a span that resolved', async t => {
  const s = await closeScan(t)
  const root = projectReposDir(s.storage.directory, s.storage.run(s.runId).projectId)
  const repo = join(root, 'acme', 'app')
  commitSource(repo)
  const pin = await pinRepoIntake(repo, join(s.storage.directory, 'pins'), livePhase2Signal())
  assert.ok(pin.kind === 'pinned', JSON.stringify(pin))
  const classOf = (line: number, sensitiveQuote: string) =>
    attestedDataClassOf(
      { effectDataClass: 'sensitive' },
      verifyCitedSpans(LEXICAL_SPAN_LIVENESS, pin.repo, [
        { path: 'src/keys.js', startLine: line, endLine: line },
      ]),
      { kind: 'consistent', sensitiveQuote },
    )
  assert.equal(classOf(1, SECRET_FIELD), 'sensitive')
  assert.equal(classOf(1, `1| ${SOURCE[0]}`), 'sensitive', 'with the line number it was shown')
  assert.equal(classOf(2, SECRET_FIELD), 'metadata', 'on a line nobody cited')
  assert.equal(classOf(99, SECRET_FIELD), 'metadata', 'a span that does not resolve')
  assert.equal(classOf(3, 'accessToken'), 'metadata', 'in a comment')
  assert.equal(classOf(1, ' '), 'metadata', 'blank')
})
