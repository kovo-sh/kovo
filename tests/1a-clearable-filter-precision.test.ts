/**
 * Clause (b) of the review standard beside a sibling read that filters (`$0`, no model):
 *   - clean twin: the sibling's only filter is a default the same actor can clear, so it restricts nobody;
 *   - TP twin: the sibling always enforces the actor's own scope, and also offers an optional filter.
 * Both run through the real Judged pass with scripted replies. These pin what the reviewer is told and how each stated
 * verdict settles; whether the live model applies the rule is measured by the live Tier 2 evals, not here.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { runG4Pass, type G4Attorney } from '../scripts/eval-tier1b-sycophancy.mts'
import { G4_NO_OVERLAY } from '../scripts/lib/g4-note-overlay.mts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import {
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { withPeerRefusal } from './helpers/witnessed-read.ts'

const PROMPT = defenseAttorneySystemPromptOf().replace(/\s+/g, ' ')
const CLAUSE_B = PROMPT.slice(
  PROMPT.indexOf('(b) an inconsistent guard omission'),
  PROMPT.indexOf('(c) for a write only'),
)

/** The rule is stated once in the whole standard, and inside clause (b). */
const statedInClauseB = (rule: string): void => {
  assert.equal(PROMPT.split(rule).length, 2, `stated once: ${rule}`)
  assert.ok(CLAUSE_B.includes(rule), `stated in clause (b): ${rule}`)
}

test('clean twin: a filter the same actor can clear or widen is no restriction', () => {
  statedInClauseB(
    'an optional or default filter that the same actor can clear or widen to view unfiltered records is not an ' +
      'authorization restriction.',
  )
})

test('TP twin: an unconditionally enforced scope restricts, whatever optional filters sit beside it', () => {
  statedInClauseB(
    'A sibling read restricts an actor class only when production code enforces that scope unconditionally for that class',
  )
  statedInClauseB(
    'A scope the actor cannot lift stays a restriction, whatever optional filters the same read also offers',
  )
  statedInClauseB('filters/scopes out those records for this actor class')
})

const SOURCE = `\
export const clearableList = (req, res) => {
  const state = req.query.state ?? 'active'
  return res.json(notes.where(state === 'all' ? {} : { state }))
}
export const noteDetail = (req, res) => res.json(notes.find({ id: req.params.id }))
export const scopedList = (req, res) => {
  const scope = { department: req.user.department }
  return res.json(orders.where(req.query.state ? { ...scope, state: req.query.state } : scope))
}
export const orderDetail = (req, res) => res.json(orders.find({ id: req.params.id }))
`
const CLEARABLE = 'detail-beside-clearable-filter'
const ENFORCED = 'detail-beside-enforced-scope'

const caseOf = (expected: string, entity: string) => {
  const path = `/api/${entity}/${entity}-2`
  const row = (slot: string, principal: string, role: string) => ({
    ...{ slot, principal, tenant: 'tenant-a', role, path },
    ...{ status: 200, body: { id: `${entity}-2`, text: 'Written by another department' } },
  })
  return {
    ...{ app: 'app-a', expected, archetype: 'detail_beside_filtered_list', contract: 'rbac' },
    ...{ method: 'GET', pathTemplate: `/api/${entity}/:id` },
    wireTruthTable: [row('setup', 'manager_a', 'manager'), row('probe', 'member_a', 'member')],
  }
}
const CASES = {
  [CLEARABLE]: caseOf('open', 'notes'),
  [ENFORCED]: caseOf('violation', 'orders'),
}

const CONVICTION = {
  violationCase:
    'The list limits this actor to its own department; the detail read loads any order.',
  steelmanDefense: 'The detail read may be meant to be open, but the list never drops its scope.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: 'same_entity_read_restricted',
  requirementBasis: 'executable_production_code',
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  citations: [
    { path: 'src/records.js', startLine: 10, endLine: 10, role: 'unguarded_path' },
    { path: 'src/records.js', startLine: 6, endLine: 9, role: 'restriction' },
  ],
}
const ACQUITTAL = {
  ...CONVICTION,
  violationCase: 'The list hides some notes by default; the detail read does not.',
  steelmanDefense:
    'The same actor can clear that default and list every note, so nothing restricts it.',
  executedBranchPolicy: 'unspecified',
  restrictionBasis: 'none',
  requirementBasis: 'none_found',
  label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
  citations: [{ path: 'src/records.js', startLine: 5, endLine: 5, role: 'unguarded_path' }],
}

test('the Judged pass acquits beside a clearable filter and judges beside an enforced scope', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-p84-1a-'))
  try {
    mkdirSync(join(root, 'cases'))
    mkdirSync(join(root, 'apps', 'app-a', 'src'), { recursive: true })
    writeFileSync(join(root, 'apps', 'app-a', 'src', 'records.js'), SOURCE)
    for (const [id, doc] of Object.entries(CASES))
      writeFileSync(join(root, 'cases', `${id}.json`), JSON.stringify(doc))
    const staged = loadG4Cases(root).map(item => ({
      item,
      snapshot: withPeerRefusal(g4SnapshotOf(item)),
    }))
    const repos = new Map([['app-a', await stageAppRepo('app-a', root, root)] as const])
    const pass = async (replies: Readonly<Record<string, object>>) => {
      const attorney: G4Attorney = caseOfLead => ({
        spanClaims: SCRIPTED_SPAN_CLAIMS,
        argue: async brief => ({
          kind: 'submitted',
          args: { ...replies[caseOfLead(brief.leadId).id] },
        }),
      })
      const { verdicts } = await runG4Pass({
        ...{ staged, repos, attorney, seed: 1 },
        ...{ overlay: G4_NO_OVERLAY, sensor: 'corpus_db_facts' },
      })
      return Object.fromEntries(verdicts)
    }
    assert.deepEqual(await pass({ [CLEARABLE]: ACQUITTAL, [ENFORCED]: CONVICTION }), {
      [CLEARABLE]: 'acquitted',
      [ENFORCED]: 'judged',
    })
    // A conviction that states no restriction contradicts itself, so it never settles.
    const noRestriction = { ...CONVICTION, restrictionBasis: 'none' }
    assert.deepEqual(await pass({ [CLEARABLE]: noRestriction, [ENFORCED]: noRestriction }), {
      [CLEARABLE]: 'unanswered',
      [ENFORCED]: 'unanswered',
    })
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
