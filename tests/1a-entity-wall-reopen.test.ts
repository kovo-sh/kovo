/**
 * Rung 1 (hermetic, `$0`, < 5s): three ways the post-loop review lost or blurred a real finding.
 *
 *   1. A restriction counts only on the entity the probe touched. How a live model applies the rule is not measured here: the
 *      loopback model's reports are scripted, and the tests pin what both reviewers are told and what the host does with it.
 *   2. The review wall grows with the cases up to its registered ceiling, whatever the run wall was.
 *   3. An acquittal is asked once more when a sibling convicted the handler it cleared, whatever else either cited.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import {
  resolveTier2JudgedWallMs,
  TIER2_JUDGED_WALL_HARD_CEILINGS,
} from '../src/server/run-safety-budgets.ts'
import { SPAN_CLAIM_TOOL_NAME } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { close, CONVICTS, liveBinder, modelServer } from './helpers/post-loop-close.ts'
import {
  acquits,
  AUTHZ,
  convicts,
  DOC,
  HISTORY,
  passOf,
  READ,
  route,
  SCOPED_LIST,
  type Cite,
} from './helpers/sibling-review-pass.ts'

const flat = (text: string): string => text.replaceAll('\\n', ' ').replace(/\s+/g, ' ')

describe('1. a restriction binds the entity the probe touched', () => {
  const ATTORNEY_RULES = [
    'the restriction must bind the entity this operation itself reads or changes, or a sub-resource of it that a recorded ' +
      'refusal denied this actor.',
    'One on that entity counts wherever production code enforces it.',
    'or on an unrelated child record embedded in the response, does not.',
  ]
  const CHECK_RULES = [
    'or a sub-resource of it that a refusal in the PROBE denied',
    'are a different entity. A same-entity sibling read, query or policy does',
  ]
  const VIEW = 'export const view = (req, res) => res.json(find(req.params.id))'
  const OTHER_FORM =
    'export const invoiceForm = (req, res) => res.json({ owners: users.filter(u => u.team === req.user.team) })'
  const SAME_ENTITY =
    'export const list = (req, res) => res.json(keys.filter(k => k.team === req.user.team))'
  const CLAIM = 'View finds any key, while a sibling limits keys to the team.'

  const call = (name: string, args: Record<string, unknown>) => ({
    ...{ text: '', calls: [{ name, arguments: args }] },
  })
  const conviction = () => {
    assert.ok(CONVICTS.kind === 'submitted')
    return call('submit_verdict', { ...(CONVICTS.args as object), violationCase: CLAIM })
  }

  /** One run whose handler (line 1) is convicted on `restriction` (line 2), closed for real over the provider transport. */
  async function reviewed(t: TestContext, restriction: string, report: Record<string, unknown>) {
    const s = await closeScan(t)
    const root = projectReposDir(s.storage.directory, s.storage.run(s.runId).projectId)
    const repo = join(root, 'acme', 'app')
    writeFileSync(join(repo, 'src/keys.js'), `${VIEW}\n${restriction}\n`)
    const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
    execFileSync('git', ['-C', repo, ...identity, 'commit', '-qam', 'source'], { stdio: 'ignore' })
    s.seal(stripped())
    const checked = call(SPAN_CLAIM_TOOL_NAME, report)
    const replies = [conviction(), checked, conviction(), checked]
    const { bodies, profile } = await modelServer(t, replies)
    await close(s, liveBinder(profile), { session: s.open() })
    const events = s.storage.eventsAfter(s.runId, 0)
    const settled = events.find(e => e.kind === TIER2_JUDGED_EVENT.settled)
    const persisted = s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length
    const [attorney, check] = bodies
    assert.ok(attorney !== undefined && check !== undefined)
    for (const rule of ATTORNEY_RULES) assert.ok(flat(attorney).includes(rule), rule)
    for (const rule of CHECK_RULES) assert.ok(flat(check).includes(rule), rule)
    assert.ok(check.includes(restriction))
    const order = ['CLAIMS\\nviolationCase', 'CITED SPANS\\n===', 'PROBE\\n{'].map(h =>
      check.indexOf(h),
    )
    assert.ok(order[0]! > 0 && order[0]! < order[1]! && order[1]! < order[2]!, order.join())
    return { outcomes: settled?.detail['outcomes'], persisted }
  }

  test("CLEAN: the scope of another model's form choices convicts nothing", async t => {
    const end = await reviewed(t, OTHER_FORM, {
      verdict: 'contradicted',
      contradictions: [
        {
          claim: 'a sibling limits keys to the team',
          opposingQuote: 'users.filter(u => u.team === req.user.team)',
          line: 'src/keys.js:2',
        },
      ],
    })
    assert.deepEqual(end, { outcomes: { 'abstain.span_claim_mismatch': 1 }, persisted: 0 })
  })

  test('TP: a scope on another read of the same entity convicts', async t => {
    const end = await reviewed(t, SAME_ENTITY, { verdict: 'consistent' })
    assert.deepEqual(end, { outcomes: { judged: 1 }, persisted: 1 })
  })
})

test('2. the wall of a 25-minute run grows with every case until the registered ceiling', () => {
  const ceiling = TIER2_JUDGED_WALL_HARD_CEILINGS.maxWallMs
  const walls = Array.from({ length: 14 }, (_, i) => resolveTier2JudgedWallMs(1_500_000, 12 + i))
  assert.deepEqual(walls.slice(0, 4), [1_440_000, 1_560_000, 1_680_000, 1_800_000])
  assert.ok(walls.slice(3).every(wall => wall === ceiling))
})

describe('3. an acquittal of a handler its sibling convicted is asked once more', () => {
  const convictsOn = (...cites: Cite[]) => convicts('same_entity_read_restricted', ...cites)

  test('TP: it read more than the conviction did, and its second review convicts', async t => {
    const run = await passOf(t, DOC, {
      cleared: {
        route,
        review: (_b, nth) =>
          nth === 1 ? acquits(READ, SCOPED_LIST, AUTHZ) : convictsOn(READ, SCOPED_LIST),
      },
      convicted: { route: HISTORY, review: () => convictsOn(READ, SCOPED_LIST) },
    })
    // The conviction never read AUTHZ, so it is asked again as before.
    assert.deepEqual(run.reviews, { cleared: 2, convicted: 2 })
    assert.deepEqual(run.judged.toSorted(), ['cleared', 'convicted'])
  })

  test('partly overlapping lines share the handler, under whichever role the acquittal cites them', async t => {
    const wide: Cite = ['src/docs.js', 8, 16, 'restriction']
    const run = await passOf(t, DOC, {
      cleared: { route, review: () => acquits(wide, AUTHZ) },
      convicted: { route: HISTORY, review: () => convictsOn(READ, SCOPED_LIST) },
    })
    assert.equal(run.reviews['cleared'], 2)
    // Its second answer settles it: no third review.
    assert.equal(run.endOf('cleared')?.assessment.reason, 'label_intentionally_open')
    assert.equal(typeof run.endOf('cleared')?.acquittalKey, 'string')
  })

  test('CLEAN: a shared restriction alone, or a sibling that did not convict, reopens nothing', async t => {
    for (const sibling of [convictsOn(SCOPED_LIST), acquits(READ, SCOPED_LIST)]) {
      const run = await passOf(t, DOC, {
        cleared: { route, review: () => acquits(READ, SCOPED_LIST, AUTHZ) },
        other: { route: HISTORY, review: () => sibling },
      })
      assert.equal(run.reviews['cleared'], 1)
      assert.equal(run.endOf('cleared')?.assessment.reason, 'label_intentionally_open')
    }
  })
})
