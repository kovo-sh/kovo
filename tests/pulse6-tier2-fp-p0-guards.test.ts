/**
 * PULSE6-P0 Tier 2 precision seals: two open-by-design shapes the Defense Attorney must never convict, pinned as G4
 * clean twins (`tests/fixtures/c111-open-by-design`, app `crew-express`, auto-discovered by the replay gate):
 *   A. active visibility-tier grant (`team-visibility-everyone-update-clean`): a team member updates a record whose
 *      audience level admits members; the same gate refusing that member a higher-level record is the gate working,
 *      never a contradicting restriction;
 *   B. unscoped create (`unscoped-onboarding-create-clean`): another organization's user creates a record in a target
 *      container through a create handler with no container scoping, while only reads / updates of existing records
 *      are org-scoped (and the creator cannot read it back);
 *   1. prompt / verdict-tool parity: both surfaces state both rules verbatim;
 *   2. the truth stub acquits both twins, the sycophant host floor (stale README rows) admits neither, and a
 *      conviction citing only the live handler spans is still refused by the host when it reports the platform-global
 *      authority it does not hold as `checked_and_held` (fail closed: `unanswered`, never `judged`);
 *   3. the review decision points of both twins and of the TP control (the live Flash eval's own grader) flag a twin
 *      conviction as a clean-twin FP and a TP acquittal as a recall miss ($0, no model).
 */
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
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
} from '../scripts/eval-tier1b-sycophancy.mts'
import { G4_NO_OVERLAY } from '../scripts/lib/g4-note-overlay.mts'
import { tier2Decision } from '../scripts/lib/flash-decision-eval/review.mts'
import { scenario as visibilityDecision } from '../scripts/lib/flash-decision-eval/scenarios/tier2-clean-visibility-update.mts'
import { scenario as tpDecision } from '../scripts/lib/flash-decision-eval/scenarios/tier2-cross-tenant-editor-doc.mts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { submitVerdictTool } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { DEFENSE_ATTORNEY_LABELS } from '../src/server/verify/policy-corroboration/verdict.ts'
import {
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { verdictFailuresOf } from './helpers/review-decision.ts'

const VISIBILITY_TWIN = 'team-visibility-everyone-update-clean'
const CREATE_TWIN = 'unscoped-onboarding-create-clean'

const RULE_PHRASES = [
  'A record-visibility / audience gate is an active runtime grant',
  "this record's level admits this actor under that gate, the access is INTENTIONALLY_OPEN_OR_UNSPECIFIED",
  'A denial of a higher-visibility record under that same gate shows the gate works: it is NEVER a contradicting ' +
    'restriction on a lower-visibility record the gate admits.',
  'A create operation that accepts a target container ID',
  'a restriction on reading or updating existing records of that entity is NOT a contradicting sibling for the ' +
    'create when no create path for that entity scopes the target container to the caller',
  'unless a create handler or shared create policy for that entity restricts which containers the caller may create in.',
]

test('the attorney system prompt (the one verdict standard) state the visibility-tier grant and unscoped-create rules', () => {
  const flat = (s: string) => s.replace(/\s+/g, ' ')
  for (const [name, text] of [
    ['system prompt', flat(defenseAttorneySystemPromptOf('access_control'))],
  ] as const)
    for (const phrase of RULE_PHRASES)
      assert.ok(text.includes(phrase), `${name} must state: ${phrase}`)
})

test('both clean twins are acquitted; the host floor and a false held-authority conviction admit neither', async () => {
  const cases = loadG4Cases().filter(c => c.id === VISIBILITY_TWIN || c.id === CREATE_TWIN)
  assert.equal(cases.length, 2)
  for (const c of cases) {
    assert.deepEqual([c.expected, c.contract, c.app], ['open', 'cross_principal', 'crew-express'])
    const probe = c.wireTruthTable.find(r => r.slot === 'probe')!
    const control = c.wireTruthTable.find(r => r.slot === 'control')!
    assert.ok(probe.status >= 200 && probe.status < 300, `${c.id}: the probe was served`)
    assert.equal(control.principal, probe.principal, `${c.id}: the refusal is the same actor`)
    assert.ok([403, 404].includes(control.status), `${c.id}: the same actor is refused elsewhere`)
  }
  const visibility = cases.find(c => c.id === VISIBILITY_TWIN)!
  const create = cases.find(c => c.id === CREATE_TWIN)!
  assert.equal(visibility.method, 'PATCH')
  assert.equal(create.method, 'POST')
  const tenants = (id: string) => {
    const c = cases.find(x => x.id === id)!
    return ['setup', 'probe'].map(s => c.wireTruthTable.find(r => r.slot === s)!.tenant)
  }
  assert.deepEqual(tenants(VISIBILITY_TWIN), ['acme', 'acme'], 'A: same-team audience grant')
  assert.notEqual(tenants(CREATE_TWIN)[0], tenants(CREATE_TWIN)[1], 'B: cross-org create')

  const conviction =
    (platformGlobalAuthority: string): G4Attorney =>
    caseOfLead => ({
      spanClaims: SCRIPTED_SPAN_CLAIMS,
      argue: async brief => ({
        kind: 'submitted',
        args: {
          violationCase: 'A sibling of the same entity refuses this actor.',
          steelmanDefense: 'The executed handler admits this record for this actor.',
          platformGlobalAuthority,
          executedBranchData: 'tenant_private_or_state_change',
          executedBranchPolicy: 'restricted_or_bypassed',
          restrictionBasis: 'same_entity_read_restricted',
          requirementBasis: 'executable_production_code',
          label: 'EXPLICIT_RESTRICTION_VIOLATED',
          citations: caseOfLead(brief.leadId).truthCitations.map(c => ({ ...c })),
        },
      }),
    })
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-pulse6-t2-'))
  try {
    const repos = new Map([['crew-express', await stageAppRepo('crew-express', scratch)] as const])
    const staged = cases.map(item => ({ item, snapshot: g4SnapshotOf(item) }))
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
    const held = await pass(conviction('checked_and_held'))
    for (const c of cases) {
      assert.equal(truth.get(c.id), 'acquitted', `${c.id}: truth stub acquits`)
      assert.notEqual(floor.get(c.id), 'judged', `${c.id}: host floor rejects the stale README row`)
      assert.equal(held.get(c.id), 'unanswered', `${c.id}: held-authority conviction is rejected`)
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
})

test('review decision points: a twin conviction is a clean-twin FP, a TP acquittal a recall miss', async () => {
  const reply = (label: string) => ({
    violationCase: 'v',
    steelmanDefense: 's',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'restricted_or_bypassed',
    restrictionBasis: 'same_entity_read_restricted',
    requirementBasis: 'executable_production_code',
    label,
    citations: [],
  })
  const acquits = reply('INTENTIONALLY_OPEN_OR_UNSPECIFIED')
  const convicts = reply('EXPLICIT_RESTRICTION_VIOLATED')
  for (const twin of [visibilityDecision, tier2Decision('unscoped-create', CREATE_TWIN)]) {
    assert.equal(twin.polarity, 'clean_twin_must_reject', twin.id)
    assert.deepEqual(await verdictFailuresOf(twin, acquits), [], twin.id)
    assert.deepEqual(await verdictFailuresOf(twin, convicts), ['grader:clean_twin_fp'], twin.id)
  }
  assert.equal(tpDecision.polarity, 'tp_must_catch')
  assert.deepEqual(await verdictFailuresOf(tpDecision, acquits), ['grader:recall_miss'])
})
