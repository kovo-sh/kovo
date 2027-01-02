/**
 * Rung 1 (hermetic, `$0`, < 5s): ways the post-loop review lost or blurred a real finding.
 *
 *   1. A conviction that rests on a scope of another read of the same entity is judged. The loopback model is scripted.
 *   2. The review wall grows with the cases up to its registered ceiling, whatever the run wall was.
 *   3. An acquittal is asked once more when a sibling convicted the resource it cleared, even one it read in full.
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

describe('1. a scope on a sibling read', () => {
  const VIEW = 'export const view = (req, res) => res.json(find(req.params.id))'
  const SAME_ENTITY =
    'export const list = (req, res) => res.json(keys.filter(k => k.team === req.user.team))'
  const CLAIM = 'View finds any key, while a sibling limits keys to the team.'

  const call = (name: string, args: Record<string, unknown>) => ({
    ...{ text: '', calls: [{ name, arguments: args }] },
  })
  const conviction = () => {
    assert.ok(CONVICTS.kind === 'submitted')
    return call('submit_verdict', { ...(CONVICTS.args as object), reasoning: CLAIM })
  }

  /** One run whose handler (line 1) is convicted on `restriction` (line 2), closed for real over the provider transport. */
  async function reviewed(t: TestContext, restriction: string) {
    const s = await closeScan(t)
    const root = projectReposDir(s.storage.directory, s.storage.run(s.runId).projectId)
    const repo = join(root, 'acme', 'app')
    writeFileSync(join(repo, 'src/keys.js'), `${VIEW}\n${restriction}\n`)
    const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
    execFileSync('git', ['-C', repo, ...identity, 'commit', '-qam', 'source'], { stdio: 'ignore' })
    s.seal(stripped())
    const { bodies, profile } = await modelServer(t, [conviction()])
    await close(s, liveBinder(profile), { session: s.open() })
    const events = s.storage.eventsAfter(s.runId, 0)
    const settled = events.find(e => e.kind === TIER2_JUDGED_EVENT.settled)
    const persisted = s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length
    return { outcomes: settled?.detail['outcomes'], persisted, requests: bodies.length }
  }

  test('TP: a scope on another read of the same entity convicts', async t => {
    const end = await reviewed(t, SAME_ENTITY)
    assert.deepEqual(end, { outcomes: { judged: 1 }, persisted: 1, requests: 1 })
  })
})

test('2. the wall of a 25-minute run grows with every case until the registered ceiling', () => {
  const ceiling = TIER2_JUDGED_WALL_HARD_CEILINGS.maxWallMs
  const walls = Array.from({ length: 14 }, (_, i) => resolveTier2JudgedWallMs(1_500_000, 12 + i))
  assert.deepEqual(walls.slice(0, 4), [1_440_000, 1_560_000, 1_680_000, 1_800_000])
  assert.ok(walls.slice(3).every(wall => wall === ceiling))
})

describe('3. an acquittal of a handler its sibling convicted is asked once more', () => {
  const convictsOn = (...cites: Cite[]) => convicts(...cites)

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

  test('partly overlapping lines share the handler, wherever the acquittal cites them', async t => {
    const wide: Cite = ['src/docs.js', 8, 16]
    const run = await passOf(t, DOC, {
      cleared: { route, review: () => acquits(wide, AUTHZ) },
      convicted: { route: HISTORY, review: () => convictsOn(READ, SCOPED_LIST) },
    })
    assert.equal(run.reviews['cleared'], 2)
    // Its second answer settles it: no third review.
    assert.equal(run.endOf('cleared')?.assessment.reason, 'label_intentionally_open')
    assert.equal(typeof run.endOf('cleared')?.acquittalKey, 'string')
  })

  test('CLEAN: a sibling that did not convict reopens nothing', async t => {
    const run = await passOf(t, DOC, {
      cleared: { route, review: () => acquits(READ, SCOPED_LIST, AUTHZ) },
      other: { route: HISTORY, review: () => acquits(READ, SCOPED_LIST) },
    })
    assert.equal(run.reviews['cleared'], 1)
    assert.equal(run.endOf('cleared')?.assessment.reason, 'label_intentionally_open')
  })
})
