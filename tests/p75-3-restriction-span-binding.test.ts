/**
 * Rung 1 (<5s, `$0`, loopback only): the restriction a conviction rests on has to be established in a cited `restriction`
 * span, and a steelman that concedes an active runtime grant contradicts the violation.
 * Whether the live model applies those rules is a live property, not measured here: the loopback model's reports are
 * scripted, and the tests pin what the check is told, which spans it reads, and what the host does with its answer.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { dryRun } from '../scripts/eval-tier2-stratified-live.mts'
import { loadScreenCases } from '../scripts/lib/tier2-stratified-census.mts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import {
  SPAN_CLAIM_TOOL_NAME,
  spanClaimSystemPromptOf,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { cite, close, CONVICTS, liveBinder, modelServer } from './helpers/post-loop-close.ts'

const flat = (text: string): string => text.replace(/\s+/g, ' ')
const promptOf = (scope: 'access_control' | 'not_access_control'): string =>
  flat(spanClaimSystemPromptOf({ kind: 'sealed_effect' }, scope))

const BINDING = [
  'Every restriction violationCase relies on to call the executed branch restricted or inconsistent MUST be established ' +
    'in executable lines of at least one cited restriction span.',
  'A filter or guard on a different entity, or for an inapplicable operation kind (such as a read-only filter cited ' +
    'against a create), never establishes it.',
  'Report contradicted when the cited restriction spans refute that restriction, or guard only a different entity or an ' +
    'inapplicable operation kind; report not_established when they do neither and none establishes it.',
  'That excuses incidental context alone (uncited routing, middleware or helpers), never a restriction violationCase ' +
    'itself relies on.',
]
const RECALL = [
  'A same-entity sibling read, query or policy does (for reads, updates or deletes of existing records), and so does a ' +
    'same-entity same-or-wider write or create rule that the executed handler lacks, unless a rule above contradicts it.',
  'The cited restriction span never has to run on the executed handler itself.',
  'A claim that a sibling has a restriction the executed handler lacks is not contradicted by the executed handler lacking it',
  'never treat a claim about code outside the cited lines as contradicted merely because those lines do not show it.',
]
const GRANT = [
  'active runtime grant (such as caller ownership, self-scoping, visibility/ACL or share grant) applies to the executed ' +
    'branch or this exchange',
  'or that the cited restriction does not apply to this operation or is satisfied by that grant',
  'a hypothetical defense it raises and the CITED SPANS refute is NOT a contradiction.',
]
const REPORT =
  'A claim about code outside the cited lines is not one, unless a rule above requires the cited spans to establish it,'

describe('1. what the check is told', () => {
  test('the access-control check binds the relied-on restriction and reads a conceded grant', () => {
    const prompt = promptOf('access_control')
    for (const rule of [...BINDING, ...RECALL, ...GRANT, REPORT])
      assert.ok(prompt.includes(rule), rule)
  })

  test('the defect check reads none of it, only the shared report rule', () => {
    const prompt = promptOf('not_access_control')
    for (const rule of [...BINDING, ...RECALL.slice(0, 3), ...GRANT.slice(0, 2)])
      assert.ok(!prompt.includes(rule), rule)
    for (const term of ['runtime grant', 'ownership', 'share grant', 'relies on'])
      assert.ok(!prompt.includes(term), term)
    assert.ok(prompt.includes(REPORT))
  })

  test('the reviewer case file carries no cited-restriction paragraph', () => {
    for (const name of ['case-file.ts', 'review-standard.ts', 'case-doc.ts', 'case-text.ts']) {
      const file = `../src/server/verify/policy-corroboration/${name}`
      const source = readFileSync(new URL(file, import.meta.url), 'utf8')
      assert.ok(!source.includes('CITED RESTRICTIONS'), name)
    }
  })

  test('the enum-free eval arm keeps the binding rules: they follow its cut and never name the enum', () => {
    const prompt = spanClaimSystemPromptOf({ kind: 'sealed_effect' }, 'access_control')
    const parts = prompt.split(' when requirementBasis is')
    assert.equal(parts.length, 2)
    assert.equal(parts[0]!.split(' when restrictionBasis is same_entity_read_restricted').length, 2)
    const kept = flat(parts[1]!)
    for (const rule of [...BINDING, ...GRANT]) assert.ok(kept.includes(rule), rule)
    assert.ok(!kept.includes('restrictionBasis'))
    // The dry run builds the real enum-free span messages; its own cut throws when an anchor drifts.
    assert.ok(dryRun(loadScreenCases(null)).conversations > 0)
  })
})

const call = (name: string, args: object) => ({
  ...{ text: '', calls: [{ name, arguments: args as Record<string, unknown> }] },
})
const convicts = (violationCase: string, patch: object = {}) => {
  assert.ok(CONVICTS.kind === 'submitted')
  return call('submit_verdict', { ...(CONVICTS.args as object), violationCase, ...patch })
}
const reports = (report: object) => call(SPAN_CLAIM_TOOL_NAME, report)
const CONSISTENT = reports({ contradictions: [], verdict: 'consistent' })
const contradicted = (claim: string, evidence: string) =>
  reports({
    ...{ verdict: 'contradicted' },
    contradictions: [{ claim, opposingQuote: evidence, line: 'src/keys.js:2' }],
  })
const unestablished = (claim: string, evidence: string) =>
  reports({
    ...{ contradictions: [], unestablished: [{ claim, evidence }], verdict: 'not_established' },
  })
const CREATE_BASIS = { restrictionBasis: 'same_entity_same_operation_restricted' }

/** One run over committed `source`, closed for real over the provider transport; the model answers with `replies` in order. */
async function reviewed(
  t: TestContext,
  source: readonly string[],
  replies: Parameters<typeof modelServer>[1],
) {
  const s = await closeScan(t)
  const root = projectReposDir(s.storage.directory, s.storage.run(s.runId).projectId)
  const repo = join(root, 'acme', 'app')
  writeFileSync(join(repo, 'src/keys.js'), `${source.join('\n')}\n`)
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  execFileSync('git', ['-C', repo, ...identity, 'commit', '-qam', 'source'], { stdio: 'ignore' })
  s.seal(stripped())
  const { bodies, profile } = await modelServer(t, replies)
  const session = s.open()
  await close(s, liveBinder(profile), { session })
  const settled = s.storage.eventsAfter(s.runId, 0).find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  return {
    bodies,
    end: {
      outcomes: settled?.detail['outcomes'],
      persisted: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
      requests: bodies.length,
      sentBack: session.graph.trace.get('policy.review.span_claim.sent_back') ?? 0,
    },
  }
}
const abstains = (reason: string) => ({
  ...{ outcomes: { [`abstain.${reason}`]: 1 }, persisted: 0, requests: 4, sentBack: 1 },
})
const judged = (requests: number, sentBack: number) => ({
  ...{ outcomes: { judged: 1 }, persisted: 1, requests, sentBack },
})
/** The check request `body` states `rules` and shows `lines` of the committed source. */
function reads(body: string, rules: readonly string[], lines: readonly string[]): void {
  const text = flat(body.replaceAll('\\n', ' '))
  for (const rule of rules) assert.ok(text.includes(rule), rule)
  for (const line of lines) assert.ok(body.includes(line), line)
}

const CREATE = 'export const create = (req, res) => res.json(insertKey(req.user.id, req.body))'
const LIST_OWN =
  'export const list = (req, res) => res.json(keys.filter(k => k.team === req.user.team))'
const LIST_INVOICES =
  'export const invoices = (req, res) => res.json(bills.filter(b => b.team === req.user.team))'
const VIEW = 'export const view = (req, res) => res.json(keys.find(k => k.id === req.params.id))'
const UPDATE = 'export const update = (req, res) => res.json(save(req.params.id, req.body))'
const ROUTES = 'export const routes = { view, list }'

describe('2. a relied-on restriction no cited span establishes convicts nothing', () => {
  const CLAIM = 'creating keys is limited to the team'
  const CASES = [
    [
      'a filter on a different entity',
      LIST_INVOICES,
      contradicted(CLAIM, '2| filters bills, another entity'),
      'span_claim_mismatch',
    ],
    [
      'a read-only filter cited against a create',
      LIST_OWN,
      contradicted(CLAIM, '2| filters reads of keys, not creates'),
      'span_claim_mismatch',
    ],
    [
      'a line that restricts nothing',
      'export const routes = { create }',
      unestablished(CLAIM, '2| registers the handler only'),
      'span_claim_not_established',
    ],
  ] as const
  for (const [name, cited, report, reason] of CASES)
    test(`CLEAN: ${name} goes back once, then abstains`, async t => {
      const { bodies, end } = await reviewed(
        t,
        [CREATE, cited],
        [
          ...[convicts('Create skips the team scope that key creation has.', CREATE_BASIS), report],
          ...[convicts('Create lacks the team scope of key creation.', CREATE_BASIS), report],
          ...[convicts('Creation ignores the team.', CREATE_BASIS), CONSISTENT],
        ],
      )
      assert.deepEqual(end, abstains(reason))
      for (const check of [bodies[1]!, bodies[3]!]) reads(check, BINDING, [CREATE, cited])
    })

  test('CLEAN: a steelman that concedes ownership and a share grant is contradicted', async t => {
    const steelmanDefense =
      'The caller owns the row it just created, and the recipient sees it through an active share grant.'
    const patch = { ...CREATE_BASIS, steelmanDefense }
    const report = contradicted('the create breaks the team scope', steelmanDefense)
    const { bodies, end } = await reviewed(
      t,
      [CREATE, LIST_OWN],
      [
        ...[convicts('Create skips the team scope.', patch), report],
        ...[convicts('Create lacks the team scope.', patch), report],
        ...[convicts('Creation ignores the team.', patch), CONSISTENT],
      ],
    )
    assert.deepEqual(end, abstains('span_claim_mismatch'))
    for (const check of [bodies[1]!, bodies[3]!]) reads(check, GRANT, [steelmanDefense])
  })
})

describe('3. a same-entity sibling restriction still convicts', () => {
  test('TP: an unscoped view beside its scoped sibling, with uncited routing mentioned in passing', async t => {
    const violationCase =
      'The router mounts view behind the session middleware; view finds any key, while list limits keys to the team.'
    const { bodies, end } = await reviewed(
      t,
      [VIEW, LIST_OWN],
      [convicts(violationCase), CONSISTENT],
    )
    assert.deepEqual(end, judged(2, 0))
    reads(bodies[1]!, RECALL, [VIEW, LIST_OWN, violationCase])
  })

  for (const [name, handler] of [
    ['update', UPDATE],
    ['delete', 'export const remove = (req, res) => res.json(drop(req.params.id))'],
  ] as const)
    test(`TP: an unscoped ${name} of an existing record beside a read scope of the same entity`, async t => {
      const { bodies, end } = await reviewed(
        t,
        [handler, LIST_OWN],
        [convicts(`The ${name} takes any key id, while list limits keys to the team.`), CONSISTENT],
      )
      assert.deepEqual(end, judged(2, 0))
      const basis = 'restrictionBasis: same_entity_read_restricted'
      reads(bodies[1]!, RECALL, [handler, LIST_OWN, basis])
    })

  test('TP: a conviction sent back for the span it left out convicts once it cites it', async t => {
    const claim = 'list limits keys to the team'
    const evidence = '3| registers the handlers only'
    const violationCase = 'View finds any key, while list limits keys to the team.'
    const { bodies, end } = await reviewed(
      t,
      [VIEW, LIST_OWN, ROUTES],
      [
        convicts(violationCase, { citations: [cite(1, 'unguarded_path'), cite(3, 'restriction')] }),
        unestablished(claim, evidence),
        ...[convicts(violationCase), CONSISTENT],
      ],
    )
    assert.deepEqual(end, judged(4, 1))
    const [, first, corrected, second] = bodies as [string, string, string, string]
    assert.ok(first.includes(ROUTES) && !first.includes(LIST_OWN))
    assert.ok(corrected.includes('rejected (span_claim_not_established)'))
    assert.ok(corrected.includes(`${claim} -> ${evidence}`))
    assert.ok(second.includes(LIST_OWN) && !second.includes(ROUTES))
  })
})
