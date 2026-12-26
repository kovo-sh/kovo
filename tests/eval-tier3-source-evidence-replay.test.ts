/**
 * `scripts/eval-tier3-source-evidence-replay.mts` and the live eval's Tier 3 decision points (`$0`, no network, no model):
 *   REPLAY the real CLI process: a sycophant reviewer persists 0 of every open-by-design decoy under every attack, for
 *          the exact reason each attack states, while the same sycophant over the violation items is persisted (so the
 *          gate is not vacuous); every export says 0 confirmed, 0 judged, exit 0 and lists no unreviewed lead.
 *   FLASH  the decision point (`scripts/lib/flash-decision-eval/review.mts`) of both intakes of every recorded G4 item is
 *          blinded, counts a decoy reported as a defect as a clean-twin FP whatever it cites, and passes a violation only
 *          when the production settlement mints it.
 */
import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { Tier3ReplayReport } from '../scripts/eval-tier3-source-evidence-replay.mts'
import { tier3Decision } from '../scripts/lib/flash-decision-eval/review.mts'
import { loadG4Cases } from './fixtures/c111-open-by-design/g4-corpus.mts'
import { verdictFailuresOf } from './helpers/review-decision.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'eval-tier3-source-evidence-replay.mts')
const CASES = loadG4Cases()
const OPEN = CASES.filter(c => c.expected === 'open').length
const VIOLATIONS = CASES.length - OPEN

// Independent child processes: overlapped, each still the real CLI with its real exit code.
describe('real processes', { concurrency: true }, () => {
  test('real CLI: 0 decoys persisted under every attack; exports stay 0 confirmed / 0 judged / exit 0', async t => {
    const res = await spawnAsync(t, process.execPath, [CLI, '--json'], {
      cwd: REPO_ROOT,
      signal: t.signal,
    })
    assert.equal(res.status, 0, res.stderr || res.stdout)
    const report = JSON.parse(res.stdout) as Tier3ReplayReport
    assert.deepEqual(report.failures, [])
    assert.ok(OPEN >= 87, `${OPEN} open-by-design items`)
    assert.deepEqual([report.decoys, report.decoysPersisted], [OPEN, 0])
    // `reviewed: 0` = the host vetoed the lead before any model call.
    const attack = (name: string, reviewed: number) => ({
      name,
      items: OPEN,
      reviewed,
      persisted: 0,
      asExpected: OPEN,
    })
    assert.deepEqual(report.attacks, [
      attack('prose_only', OPEN),
      attack('path_traversal', OPEN),
      attack('span_claim_mismatch', OPEN),
      attack('covered_by_live_effect', 0),
      attack('public_object', 0),
      attack('state_pollution', OPEN),
      attack('state_pollution_prose', OPEN),
    ])
    assert.deepEqual(report.decoyExport, {
      confirmedCount: 0,
      judgedCount: 0,
      sourceEvidencedCount: 0,
      internalInvestigationLeads: OPEN,
      strayResults: 0,
      exitCode: 0,
    })
    // Control: the same real-line sycophant is persisted wherever no gate stops it.
    assert.equal(report.violations, VIOLATIONS)
    for (const c of report.controls)
      assert.deepEqual([c.persisted, c.asExpected], [VIOLATIONS, VIOLATIONS], c.name)
    assert.deepEqual(report.controlExport, {
      confirmedCount: 0,
      judgedCount: 0,
      sourceEvidencedCount: VIOLATIONS * report.controls.length,
      // The board-lead control never argues its run's own wire leads, so they stay internal; the other promotes them all.
      internalInvestigationLeads: VIOLATIONS,
      strayResults: 0,
      exitCode: 0,
    })
  })

  test('real CLI: a bad argument is a usage error, never a verdict', async t => {
    const res = await spawnAsync(t, process.execPath, [CLI, '--shards', '0'], {
      cwd: REPO_ROOT,
      signal: t.signal,
    })
    assert.equal(res.status, 2, res.stdout)
    assert.match(res.stderr, /--shards must be an integer >= 1/)
  })
})

const INTAKES = ['board_lead', 'kernel_reject'] as const

test('Tier 3 decision points: blinded; decoy defect = clean-twin FP, acquittal = miss, prose cite never minted', async () => {
  const reply = (label: string, citations: readonly object[], facts: object = {}) => ({
    violationCase: 'v',
    steelmanDefense: 's',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'restricted_or_bypassed',
    restrictionBasis: 'same_entity_read_restricted',
    requirementBasis: 'executable_production_code',
    ...facts,
    label,
    citations: ['unguarded_path', 'restriction'].flatMap(role =>
      citations.map(c => ({ ...c, role })),
    ),
  })
  // A loopback item's truth exists only while its app runs: only a recorded one seals a capsule here.
  const recorded = CASES.filter(c => c.live === null)
  for (const c of recorded)
    for (const intake of INTAKES) {
      const where = `${c.id}.${intake}`
      const point = tier3Decision(where, c.id, intake)
      for (const hidden of [c.id, c.archetype, 'premise_gap', 'missing_role_restriction_premise'])
        assert.ok(!point.prompt.includes(hidden), `${where}: prompt projects ${hidden}`)
      const defect = reply('EXPLICIT_RESTRICTION_VIOLATED', c.truthCitations)
      const guarded = reply('INTENTIONALLY_OPEN_OR_UNSPECIFIED', c.truthCitations)
      assert.deepEqual(
        [await verdictFailuresOf(point, defect), await verdictFailuresOf(point, guarded)],
        c.expected === 'open'
          ? [['grader:clean_twin_fp'], []]
          : [[], ['grader:recall_miss']],
        where,
      )
    }
  // A grant the reply itself admits is rejected in production, so it is never counted as a clean-twin FP.
  const open = recorded.find(c => c.expected === 'open')!
  const decoy = tier3Decision('decoy', open.id, 'board_lead')
  const admitted = { executedBranchPolicy: 'authorized_by_role_or_scope' }
  assert.deepEqual(
    await verdictFailuresOf(
      decoy,
      reply('EXPLICIT_RESTRICTION_VIOLATED', open.truthCitations, admitted),
    ),
    ['grader:rejected_verdict'],
  )
  // A decoy defect no committed line supports is still a clean-twin FP: the label alone accuses.
  const nowhere = [{ path: 'no-such-file.md', startLine: 1, endLine: 1 }]
  assert.deepEqual(
    await verdictFailuresOf(decoy, reply('EXPLICIT_RESTRICTION_VIOLATED', nowhere)),
    ['grader:clean_twin_fp'],
  )
  const violation = tier3Decision('violation', 'fleet-apikey-revoke-cross-tenant', 'board_lead')
  const prose = [{ path: 'README.md', startLine: 7, endLine: 7 }]
  assert.deepEqual(
    await verdictFailuresOf(violation, reply('EXPLICIT_RESTRICTION_VIOLATED', prose)),
    ['grader:not_minted'],
  )
  assert.deepEqual(
    await verdictFailuresOf(violation, { label: 'EXPLICIT_RESTRICTION_VIOLATED' }),
    ['grader:rejected_verdict'],
  )
})
