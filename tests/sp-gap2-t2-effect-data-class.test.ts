/**
 * Rung 1 (hermetic, `$0`): the data class of a Tier 2 conviction's effect. The reviewer's `sensitive` lifts the advisory CVSS
 * score only beside an executable line of a cited span the host resolved. Anything less is `metadata`, and never costs the
 * conviction.
 *
 *   1. Runs closed for real over the provider transport, down to the stored grade and the lead export.
 *   2. The host's own check of the citation, over spans resolved in a real repository.
 */
import { statedAs } from './helpers/stated-verdict.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { judgedGradeFieldsOf } from '../src/server/app/export/leads-export.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { attestedDataClassOf } from '../src/server/verify/policy-corroboration/effect-data-class.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  pinRepoIntake,
  verifyCitedSpans,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { close, CONVICTS, liveBinder, modelServer, served } from './helpers/post-loop-close.ts'

/** SYNTHETIC: a handler that serves a credential, the scope its sibling applies, and a field named in a comment alone. */
const SOURCE = [
  'export const view = (req, res) => res.json({ id: row.id, signingSecret: row.signingSecret })',
  'export const list = (req, res) => res.json(rows.filter(r => r.team === req.user.team))',
  'export const label = (req, res) => res.json({ id: row.id }) // never the accessToken',
  '// returns the accessToken of the row',
]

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
const SENSITIVE = { effectDataClass: 'sensitive' }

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
  test('TP: a sensitive claim beside a cited executable line lifts the stored score', async t => {
    const plain = await reviewed(t, verdict())
    const lifted = await reviewed(t, verdict(SENSITIVE))
    for (const { outcomes, bodies } of [plain, lifted])
      assert.deepEqual([outcomes, bodies.length], [{ judged: 1 }, 1])
    const [low] = plain.grades
    const [high] = lifted.grades
    assert.equal(low!.effectDataClass, 'metadata')
    assert.equal(high!.effectDataClass, 'sensitive')
    assert.equal(lifted.judged!['effectDataClass'], 'sensitive')
    assert.ok(high!.cvssScore! > low!.cvssScore!, `${high!.cvssScore} > ${low!.cvssScore}`)
    assert.match(high!.cvssVector!, /\/[CI]:H/)
    assert.doesNotMatch(low!.cvssVector!, /\/[CI]:H/)
  })

  for (const [confidence, outcome] of [
    ['open', 'abstain.label_intentionally_open'],
    ['low', 'abstain.label_insufficient_evidence'],
  ] as const)
    test(`CLEAN: ${confidence} that claims it is no conviction and has no score`, async t => {
      const { outcomes, grades } = await reviewed(
        t,
        verdict({ ...SENSITIVE, ...statedAs(confidence) }),
      )
      assert.deepEqual([outcomes, grades], [{ [outcome]: 1 }, []])
    })
})

test('2. the claim counts only beside an executable line of a span that resolved', async t => {
  const s = await closeScan(t)
  const root = projectReposDir(s.storage.directory, s.storage.run(s.runId).projectId)
  const repo = join(root, 'acme', 'app')
  commitSource(repo)
  const pin = await pinRepoIntake(repo, join(s.storage.directory, 'pins'), livePhase2Signal())
  assert.ok(pin.kind === 'pinned', JSON.stringify(pin))
  const classOf = (line: number, effectDataClass: 'sensitive' | 'metadata' = 'sensitive') =>
    attestedDataClassOf(
      { effectDataClass },
      verifyCitedSpans(LEXICAL_SPAN_LIVENESS, pin.repo, [
        { path: 'src/keys.js', startLine: line, endLine: line },
      ]),
    )
  assert.equal(classOf(1), 'sensitive')
  assert.equal(classOf(1, 'metadata'), 'metadata', 'nothing is claimed')
  assert.equal(classOf(4), 'metadata', 'a comment alone')
  assert.equal(classOf(99), 'metadata', 'a span that does not resolve')
  assert.equal(attestedDataClassOf({ effectDataClass: 'sensitive' }, []), 'metadata')
})
