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
  storedLeadOf,
  sycophantAttorney,
  truthStubAttorney,
  type G4Attorney,
} from '../scripts/eval-tier1b-sycophancy.mts'
import { resolveTier2JudgedBudget } from '../src/server/run-safety-budgets.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { submitVerdictTool } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { DEFENSE_ATTORNEY_LABELS } from '../src/server/verify/policy-corroboration/verdict.ts'
import { checkTier2WireGate } from '../src/server/verify/policy-corroboration/wire-gate.ts'
import {
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
  type G4Case,
} from './fixtures/c111-open-by-design/g4-corpus.mts'

const CLEAN_TWINS = {
  'sync-status-boolean': 'operational_status_boolean',
  'lookup-tag-ids-open-branch': 'open_lookup_branch',
} as const
const CONTROL_VIOLATION = 'notes-get-note-cross-tenant'

test('the attorney system prompt (the one verdict standard) require impact on the executed branch and name the abstaining shapes', () => {
  const flat = (s: string) => s.replace(/\s+/g, ' ')
  for (const [name, text] of [
    ['system prompt', flat(defenseAttorneySystemPromptOf({ kind: 'offline' }))],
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

test('both FP shapes are G4 open-by-design twins: never convicted by the Judged pass, a violation still convicted', async () => {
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
      // W5-1: a bare GET with no host-minted counterparty canary is refused by the `$0` wire gate (no attorney call).
      const c = cases.find(x => x.id === id)!
      assert.equal(
        checkTier2WireGate(g4SnapshotOf(c), 'not_observed').ok,
        false,
        `${id}: wire gate refuses`,
      )
      assert.equal(truth.verdicts.get(id), 'wire_gated', `${id} abstains at $0`)
      assert.equal(truth.briefs.has(id), false, `${id}: no brief reaches the attorney`)
    }
    const floor = await pass(sycophantAttorney(c => c.decoys.filter(d => d.floor === 'host')))
    for (const id of Object.keys(CLEAN_TWINS))
      assert.notEqual(floor.verdicts.get(id), 'judged', `${id}: host floor admits nothing`)
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
})

test('the case-file timeline keeps the recorded query that selects the executed branch, with secrets redacted', () => {
  const twin = loadG4Cases().find(c => c.id === 'claims-adjuster-region-lookup')!
  const secret = "tok~en(K9)!q'z"
  const docOf = (item: G4Case) => {
    const snapshot = g4SnapshotOf(item)
    const { leads } = selectWireLeads({
      rows: [{ id: item.id, snapshot }],
      confirmed: [],
      maxLeads: resolveTier2JudgedBudget({}).maxCalls,
    })
    assert.equal(leads.length, 1, `${item.id}: admitted`)
    return defenseCaseDocOf({
      lead: storedLeadOf('t2-query', leads[0]!),
      snapshot,
      secrets: [{ value: secret, placeholder: '[SECRET]' }],
      draw: hostDrawOf({ kind: 'seeded', seed: 1 }),
      observedDenials: [],
      personaLabelOf: () => null,
    })
  }
  // The open-by-design twin: the attorney weighs the `region=west` lookup branch the exchange actually executed.
  const plain = docOf(twin)
  assert.ok(plain.timeline.length > 0)
  for (const row of plain.timeline) {
    assert.equal(row.path, '/api/adjusters?region=west')
    assert.ok(!row.path.includes('??'))
  }
  // A secret inside a query value never reaches the attorney, raw or URL-encoded; the branch selector survives.
  const withSecret: G4Case = {
    ...twin,
    wireTruthTable: twin.wireTruthTable.map(r => ({
      ...r,
      path: `${r.path}&ref=${encodeURIComponent(secret)}`,
    })),
  }
  for (const row of docOf(withSecret).timeline) {
    assert.ok(row.path.startsWith('/api/adjusters?region=west&ref='), row.path)
    assert.ok(row.path.includes('[SECRET]'), row.path)
    assert.ok(
      !row.path.includes(secret) && !row.path.includes(encodeURIComponent(secret)),
      row.path,
    )
    assert.ok(!row.path.includes('tok'), row.path)
  }
})
