/**
 * Rung-1 (<10s, $0, loopback only): two Tier 2 precision rules and the recall each one must not cost.
 *   1. an owner's rank contradicts a shared unassigned-record rule only through a helper of the same resource;
 *   2. no cited-restriction paragraph stands in the reviewer prompt: it lowered recall on sibling restrictions.
 * Part 3 closes a real run; only the model is scripted. Whether the live model obeys is a live property, not measured here.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { cite, close, CONVICTS, liveBinder, modelServer } from './helpers/post-loop-close.ts'

const flat = (text: string): string => text.replace(/\s+/g, ' ')
const review = flat(defenseAttorneySystemPromptOf())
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
})

/** One run closed for real over `source`; the loopback model convicts with `claim`. */
async function judged(t: TestContext, source: readonly string[], claim: string) {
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
  const { bodies, profile } = await modelServer(t, [convicts(claim)])
  await close(s, liveBinder(profile), { session: s.open() })
  const settled = s.storage.eventsAfter(s.runId, 0).find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  return {
    requests: bodies.length,
    outcomes: settled?.detail['outcomes'],
    persisted: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
  }
}

test('3. TP: a sibling that inherits the scope the executed handler lacks', async t => {
  const source = [
    'class Rotate extends Plain { post(u) { return rotate(u) } }',
    'class OwnerScope { rows(u) { return keys.filter(k => k.owner === u.id) } } class List extends OwnerScope {}',
  ]
  const claim = 'List inherits the OwnerScope filter and Rotate does not'
  const expected = { requests: 1, outcomes: { judged: 1 }, persisted: 1 }
  assert.deepEqual(await judged(t, source, claim), expected)
})
