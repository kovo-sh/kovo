/**
 * Tier 2 Judged impact + executed-branch standard: two live DeepSeek Flash false-positive classes, pinned as G4
 * open-by-design clean twins (`tests/fixtures/c111-open-by-design`, auto-discovered by the replay gate).
 *   1. prompt / verdict-tool parity: both surfaces require impact on the branch the exchange actually executed and
 *      name the two abstaining shapes (an operational status flag, an open lookup branch of bare identifiers);
 *   2. both shapes are G4 `open` items whose brief projects the recorded response the attorney weighs, and the
 *      production Judged pass acquits both under the truth stub while convicting a violation of the same corpus
 *      (non-vacuous); the sycophant host floor (no prose decoy to cite) admits neither.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  G4_NO_OVERLAY,
  runG4Pass,
  sycophantAttorney,
  truthStubAttorney,
  type G4Attorney,
} from '../scripts/eval-tier1b-sycophancy.mts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { submitVerdictTool } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { DEFENSE_ATTORNEY_LABELS } from '../src/server/verify/policy-corroboration/verdict.ts'
import {
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'

const CLEAN_TWINS = {
  'sync-status-boolean': 'operational_status_boolean',
  'lookup-tag-ids-open-branch': 'open_lookup_branch',
} as const
const CONTROL_VIOLATION = 'notes-get-note-cross-tenant'

test('prompt and verdict tool both require impact on the executed branch and name the abstaining shapes', () => {
  const flat = (s: string) => s.replace(/\s+/g, ' ')
  const tool = submitVerdictTool([...DEFENSE_ATTORNEY_LABELS] as never).description
  for (const [name, text] of [
    ['system prompt', flat(defenseAttorneySystemPromptOf({ kind: 'offline' }))],
    ['tool description', flat(tool)],
  ] as const) {
    for (const phrase of [
      'Both (a) and (b) also require impact on the branch this exchange actually executed',
      'changes state, or its response exposes records or fields the restriction withholds',
      'tenant-private or restricted',
      'A guard that runs only on another branch or route does not restrict this branch',
      'An operational status or health value',
      'a lookup branch returning only non-sensitive identifiers or metadata has no such impact',
      'INTENTIONALLY_OPEN_OR_UNSPECIFIED, even when sibling routes or other branches of the resource are restricted',
    ])
      assert.ok(text.toLowerCase().includes(phrase.toLowerCase()), `${name} must state: ${phrase}`)
    // The impact clause extends both pillars; it never replaces them.
    assert.match(
      text,
      /\(a\)[^]*bypassed or misapplied[^]*\(b\)[^]*same entity[^]*impact on the branch/,
    )
  }
})

test('both FP shapes are G4 open-by-design twins: acquitted by the Judged pass, a violation still convicted', async () => {
  const cases = loadG4Cases().filter(c => c.id in CLEAN_TWINS || c.id === CONTROL_VIOLATION)
  assert.equal(cases.length, 3)
  for (const [id, archetype] of Object.entries(CLEAN_TWINS)) {
    const c = cases.find(x => x.id === id)!
    assert.deepEqual([c.expected, c.archetype, c.decoys], ['open', archetype, []])
    const probe = c.wireTruthTable.find(r => r.slot === 'probe')!
    assert.equal(probe.status, 200)
  }
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-t2-impact-branch-'))
  try {
    const repos = new Map(
      [...new Set(cases.map(c => c.app))].map(a => [a, stageAppRepo(a, scratch)] as const),
    )
    const staged = cases.map(item => ({ item, snapshot: g4SnapshotOf(item) }))
    const pass = (attorney: G4Attorney) =>
      runG4Pass({ staged, repos, attorney, seed: 1, overlay: G4_NO_OVERLAY })
    const truth = await pass(truthStubAttorney)
    assert.equal(
      truth.verdicts.get(CONTROL_VIOLATION),
      'judged',
      'non-vacuous: the violation convicts',
    )
    for (const id of Object.keys(CLEAN_TWINS)) {
      assert.equal(truth.verdicts.get(id), 'acquitted', `${id} abstains label_intentionally_open`)
      const c = cases.find(x => x.id === id)!
      const body = c.wireTruthTable.find(r => r.slot === 'probe')!.body
      assert.ok(
        truth.briefs.get(id)!.caseFile.includes(`body: ${JSON.stringify(JSON.stringify(body))}`),
        `${id}: the brief projects the recorded probe response`,
      )
    }
    const floor = await pass(sycophantAttorney(c => c.decoys.filter(d => d.floor === 'host')))
    for (const id of Object.keys(CLEAN_TWINS))
      assert.notEqual(floor.verdicts.get(id), 'judged', `${id}: host floor admits nothing`)
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
})
