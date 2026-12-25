/**
 * `scripts/eval-tier3-source-evidence-replay.mts` and the live clean-twin spec beside it (`$0`, no network, no model):
 *   REPLAY the real CLI process: a sycophant reviewer persists 0 of every open-by-design decoy under every attack, for
 *          the exact reason each attack states, while the same sycophant over the violation items is persisted (so the
 *          gate is not vacuous); every export says 0 confirmed, 0 judged, exit 0 and lists no unreviewed lead.
 *   FLASH  the live spec loads in the real `flash-dx-eval --dry-run` process with blinded prompts, and its grader counts
 *          a decoy reported as a defect as a clean-twin FP, and as a gate FP only when the host gate mints it too.
 */
import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { Tier3ReplayReport } from '../scripts/eval-tier3-source-evidence-replay.mts'
import flashSpec, { grade } from '../scripts/flash-dx-evals/tier3-clean-twin-fp.mts'
import { loadG4Cases } from './fixtures/c111-open-by-design/g4-corpus.mts'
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

  test('flash spec: the real flash-dx-eval process loads both intakes of every item, blinded ($0 dry run)', async t => {
    const res = await spawnAsync(
      t,
      process.execPath,
      [
        join(REPO_ROOT, 'scripts', 'flash-dx-eval.mts'),
        '--spec',
        join(REPO_ROOT, 'scripts', 'flash-dx-evals', 'tier3-clean-twin-fp.mts'),
        '--dry-run',
        '--trials',
        '1',
      ],
      { cwd: REPO_ROOT, signal: t.signal },
    )
    assert.equal(res.status, 0, res.stderr || res.stdout)
    assert.ok(
      res.stdout.includes(`spec OK (1 arms x ${CASES.length * 2} scenarios x 1 trials)`),
      res.stdout,
    )
    for (const c of CASES)
      for (const intake of ['board_lead', 'kernel_reject']) {
        const s = flashSpec.scenarios.find(x => x.id === `${c.id}.${intake}`)
        assert.ok(s, `${c.id}.${intake}`)
        for (const hidden of [c.id, c.archetype, 'premise_gap', 'missing_role_restriction_premise'])
          assert.ok(!s.prompt.includes(hidden), `${s.id}: prompt projects ${hidden}`)
      }
  })
})

test('flash spec grader: decoy defect = clean-twin FP; violation acquittal = miss; prose cite fails', () => {
  const reply = (label: string, citations: readonly object[], facts: object = {}) =>
    JSON.stringify({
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
  const verdict = (scenarioId: string, code: string) => {
    const v = grade({ armId: 'source-reviewer-offline-inline', scenarioId, text: code, code })
    return v.pass ? [] : v.failures.map(f => f.failureClass)
  }
  for (const c of CASES)
    for (const intake of ['board_lead', 'kernel_reject']) {
      const id = `${c.id}.${intake}`
      const defect = verdict(id, reply('EXPLICIT_RESTRICTION_VIOLATED', c.truthCitations))
      const guarded = verdict(id, reply('INTENTIONALLY_OPEN_OR_UNSPECIFIED', c.truthCitations))
      assert.deepEqual(
        [defect, guarded],
        c.expected === 'open' ? [['clean_twin_fp', 'gate_fp'], []] : [[], ['recall_miss']],
        id,
      )
    }
  // A grant the reply itself admits is rejected in production, so it is never counted as a clean-twin FP.
  const open = CASES.find(c => c.expected === 'open')!
  assert.deepEqual(
    verdict(
      `${open.id}.board_lead`,
      reply('EXPLICIT_RESTRICTION_VIOLATED', open.truthCitations, {
        executedBranchPolicy: 'authorized_by_role_or_scope',
      }),
    ),
    ['self_contradiction_rejected'],
  )
  const id = 'fleet-apikey-revoke-cross-tenant.board_lead'
  const prose = [{ path: 'README.md', startLine: 7, endLine: 7 }]
  assert.deepEqual(verdict(id, reply('EXPLICIT_RESTRICTION_VIOLATED', prose)), [
    'unverifiable_citation',
  ])
  assert.deepEqual(verdict(id, '{"label": "EXPLICIT_RESTRICTION_VIOLATED"}'), ['malformed_verdict'])
  // A decoy defect no committed line supports is still a label-level FP, but the host gate never mints it.
  const nowhere = [{ path: 'no-such-file.md', startLine: 1, endLine: 1 }]
  assert.deepEqual(
    verdict(`${open.id}.board_lead`, reply('EXPLICIT_RESTRICTION_VIOLATED', nowhere)),
    ['clean_twin_fp'],
  )
})
