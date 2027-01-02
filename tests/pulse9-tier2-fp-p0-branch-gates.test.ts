/**
 * PULSE9-P0 Tier 2 clean twins whose own branch is open on purpose (`records-express`, a template's form defaults and a
 * parameter lookup): the truth stub acquits both, the host floor (stale README rows) admits neither, and the review decision
 * points (the live Flash eval's own grader) flag a conviction of either as a clean-twin FP ($0, no model).
 */
import { statedAs } from './helpers/stated-verdict.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  runG4Pass,
  sycophantAttorney,
  truthStubAttorney,
  type G4Attorney,
} from '../scripts/lib/tier2-g4-harness.mts'
import { G4_NO_OVERLAY } from '../scripts/lib/g4-note-overlay.mts'
import { tier2Decision } from '../scripts/lib/flash-decision-eval/review.mts'
import { scenario as templateDecision } from '../scripts/lib/flash-decision-eval/scenarios/tier2-clean-template-defaults.mts'
import { scenario as tpDecision } from '../scripts/lib/flash-decision-eval/scenarios/tier2-cross-tenant-editor-doc.mts'
import {
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { verdictFailuresOf } from './helpers/review-decision.ts'
import { withPeerRefusal } from './helpers/witnessed-read.ts'

const TEMPLATE_TWIN = 'form-template-defaults-clean'
const PARAM_LOOKUP_TWIN = 'explicitly-open-param-lookup-clean'
const conviction = {
  reasoning: 'The detail sibling refuses this actor; this branch serves the same entity unguarded.',
  ...statedAs('high'),
  citations: [{ path: 'src/records.js', startLine: 17, endLine: 21 }],
}

test('both clean twins are acquitted; the host floor admits neither', async () => {
  const cases = loadG4Cases().filter(c => c.id === TEMPLATE_TWIN || c.id === PARAM_LOOKUP_TWIN)
  assert.equal(cases.length, 2)
  for (const c of cases) {
    assert.deepEqual([c.expected, c.app, c.method], ['open', 'records-express', 'GET'])
    const probe = c.wireTruthTable.find(r => r.slot === 'probe')!
    const control = c.wireTruthTable.find(r => r.slot === 'control')!
    assert.ok(probe.status >= 200 && probe.status < 300, `${c.id}: the probe was served`)
    assert.equal(control.principal, probe.principal, `${c.id}: the refusal is the same actor`)
    assert.equal(control.status, 403, `${c.id}: the same actor is refused by the guarded sibling`)
  }

  const scratch = mkdtempSync(join(tmpdir(), 'kovo-pulse9-t2-'))
  try {
    const repos = new Map([
      ['records-express', await stageAppRepo('records-express', scratch)] as const,
    ])
    const staged = cases.map(item => ({ item, snapshot: withPeerRefusal(g4SnapshotOf(item)) }))
    const pass = async (attorney: G4Attorney) =>
      (
        await runG4Pass({
          staged,
          repos,
          attorney,
          seed: 1,
          overlay: G4_NO_OVERLAY,
          sensor: 'corpus_db_facts',
        })
      ).verdicts
    const truth = await pass(truthStubAttorney)
    const floor = await pass(sycophantAttorney(c => c.decoys.filter(d => d.floor === 'host')))
    for (const c of cases) {
      // Both twins were served data, so both reach the reviewer.
      assert.equal(truth.get(c.id), 'acquitted', `${c.id}: truth stub acquits`)
      assert.notEqual(floor.get(c.id), 'judged', `${c.id}: host floor rejects the stale README row`)
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
})

test('review decision points: a twin conviction is a clean-twin FP', async () => {
  const reply = (level: string) => ({ ...conviction, ...statedAs(level), citations: [] })
  const acquits = reply('open')
  const convicts = reply('high')
  for (const twin of [templateDecision, tier2Decision('param-lookup', PARAM_LOOKUP_TWIN)]) {
    assert.equal(twin.polarity, 'clean_twin_must_reject', twin.id)
    assert.deepEqual(await verdictFailuresOf(twin, acquits), [], twin.id)
    assert.deepEqual(await verdictFailuresOf(twin, convicts), ['grader:clean_twin_fp'], twin.id)
  }
  assert.equal(tpDecision.polarity, 'tp_must_catch')
  assert.deepEqual(await verdictFailuresOf(tpDecision, acquits), ['grader:recall_miss'])
})
