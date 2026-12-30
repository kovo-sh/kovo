/**
 * Rung-1 (<10s, $0, loopback only): two Tier 2 precision rules and the recall each one must not cost.
 *   1. an owner's rank contradicts a shared unassigned-record rule only through a helper of the same resource;
 *   2. a cited base class, mixin or decorator has to be inherited or invoked where the claim says, and a role-gated filter
 *      option beside an unfiltered one restricts nothing. Only the check after submission says so: the same rule in the
 *      reviewer prompt lowered recall on sibling restrictions, so part 2 pins that the prompt does not carry it.
 * Part 3 closes real runs; only the model is scripted. Whether the live model obeys is a live property, not measured here.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import {
  SPAN_CLAIM_TOOL_NAME,
  SPAN_CLAIM_SYSTEM_PROMPT,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { cite, close, CONVICTS, liveBinder, modelServer } from './helpers/post-loop-close.ts'

const flat = (text: string): string => text.replace(/\s+/g, ' ')
const review = flat(defenseAttorneySystemPromptOf())
const check = flat(SPAN_CLAIM_SYSTEM_PROMPT)
const has = (prompt: string, rules: readonly string[]): void => {
  for (const rule of rules) assert.ok(prompt.includes(rule), rule)
}

describe('1. owner rank and the unassigned-record rule', () => {
  test('CLEAN: only a helper of the same resource contradicts the shared rule', () =>
    has(review, [
      'showing a higher-ranked creator contradicts the shared rule ONLY when a sibling access helper for that SAME ' +
        "resource or entity explicitly withholds higher-ranked owners' records from this actor class.",
      "NEVER infer a restriction from a different entity's helper",
      'when no helper for the same resource withholds records by owner rank, the shared rule still acquits, whatever rank ' +
        'ownerIdentity shows.',
    ]))

  test('TP: a same-resource helper that withholds those records still convicts', () =>
    has(review, [
      'A sibling helper, query or owner rule for this resource that explicitly excludes this actor class, or records of ' +
        'an owner class',
      'If one does and this record has such an owner, the unassigned branch is no blanket grant for it.',
    ]))
})

describe('2. a cited restriction has to run where the claim says', () => {
  test('TP: the reviewer prompt carries no cited-restriction paragraph, which cost it valid sibling restrictions', () => {
    for (const rule of [
      'CITED RESTRICTIONS',
      'binds the executed handler only when',
      'Never cite an uninherited base class',
      "never cite a sibling class's restriction",
      'A role-gated list or filter option is no access restriction',
    ])
      assert.ok(!review.includes(rule), rule)
    has(review, ['DATA SCOPE. A restriction inside one database schema'])
  })

  test('CLEAN: the check reports both as contradictions', () =>
    has(check, [
      'shows that it does not inherit, carry or invoke it',
      'an option labelled "All" whose branch adds no condition is unfiltered, whoever may select it',
      'or it calls a role-gated list or filter option an access restriction, and the cited lines offer that same role an ' +
        'unfiltered "All" or default option over a query that is itself unscoped.',
    ]))

  test('TP: a sibling restriction the executed handler lacks is no contradiction', () =>
    has(check, [
      'A claim that a sibling has a restriction the executed handler lacks is not contradicted by the executed handler',
    ]))
})

type Contradiction = Readonly<{ claim: string; opposingQuote: string; line: string }>

/** One run closed for real over `source`; the loopback model convicts with `claim` and the check answers `contradictions`. */
async function judged(
  t: TestContext,
  source: readonly string[],
  claim: string,
  contradictions: readonly Contradiction[],
) {
  const s = await closeScan(t)
  const repo = join(
    projectReposDir(s.storage.directory, s.storage.run(s.runId).projectId),
    ...['acme', 'app'],
  )
  writeFileSync(join(repo, 'src/keys.js'), `${source.join('\n')}\n`)
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  execFileSync('git', ['-C', repo, ...identity, 'commit', '-qam', 'source'], { stdio: 'ignore' })
  s.seal(stripped())
  assert.ok(CONVICTS.kind === 'submitted')
  const args = CONVICTS.args as Record<string, unknown>
  const citations = [cite(1, 'unguarded_path'), cite(2, 'restriction')]
  const convicts = (violationCase: string) => ({
    text: '',
    calls: [{ name: 'submit_verdict', arguments: { ...args, violationCase, citations } }],
  })
  const verdict = contradictions.length === 0 ? 'consistent' : 'contradicted'
  const report = {
    text: '',
    calls: [{ name: SPAN_CLAIM_TOOL_NAME, arguments: { contradictions, verdict } }],
  }
  const { bodies, profile } = await modelServer(t, [
    ...[convicts(claim), report, convicts(`${claim}, as cited`), report],
  ])
  await close(s, liveBinder(profile), { session: s.open() })
  const settled = s.storage.eventsAfter(s.runId, 0).find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  for (const line of source)
    assert.ok(bodies[1]!.includes(JSON.stringify(line).slice(1, -1)), 'the check reads the lines')
  return {
    outcomes: settled?.detail['outcomes'],
    persisted: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
  }
}

describe('3. a refuted citation never settles, and its true twin does', () => {
  const MISMATCH = { 'abstain.span_claim_mismatch': 1 }
  const SCOPED = 'class OwnerScope { rows(u) { return keys.filter(k => k.owner === u.id) } }'
  const cases = [
    {
      name: 'CLEAN: a base class the executed handler does not inherit',
      source: ['class Rotate extends Plain { post(u) { return rotate(u) } }', SCOPED],
      claim: 'Rotate inherits the OwnerScope filter and bypasses it',
      contradictions: [
        {
          claim: 'Rotate inherits OwnerScope',
          ...{ opposingQuote: 'class Rotate extends Plain', line: 'src/keys.js:1' },
        },
      ],
      expected: { outcomes: MISMATCH, persisted: 0 },
    },
    {
      name: 'CLEAN: a role-gated option beside an "All" every role may select',
      source: [
        'export const list = (u, view) => (view === "All" ? keys : gated(u, view))',
        'const gated = (u, view) => (u.role === "owner" ? keys.filter(k => k.view === view) : [])',
      ],
      claim: 'the gated option withholds these keys from members',
      contradictions: [
        {
          claim: 'withholds these keys from members',
          ...{ opposingQuote: 'view === "All" ? keys', line: 'src/keys.js:1' },
        },
      ],
      expected: { outcomes: MISMATCH, persisted: 0 },
    },
    {
      name: 'TP: a sibling that inherits the scope the executed handler lacks',
      source: [
        'class Rotate extends Plain { post(u) { return rotate(u) } }',
        `${SCOPED} class List extends OwnerScope {}`,
      ],
      claim: 'List inherits the OwnerScope filter and Rotate does not',
      contradictions: [],
      expected: { outcomes: { judged: 1 }, persisted: 1 },
    },
  ]
  for (const { name, source, claim, contradictions, expected } of cases)
    test(name, async t =>
      assert.deepEqual(await judged(t, source, claim, contradictions), expected),
    )
})
