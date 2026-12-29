/**
 * A same-tenant selector beside a role-gated detail read, and its vulnerable twin (`$0`, no model):
 *   - clean twin: the selector deliberately serves a reduced projection, so it is an `explicitly_open_branch`. Every
 *     section of the review standard that could convict it names that exception;
 *   - TP twin: a form prefilled from another user's record, loaded without its department scope, still convicts.
 * Both run through the real Judged pass with scripted replies. Whether the live model applies the wording is measured by
 * the live Tier 2 evals, not here.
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
import { ADJUDICATION_FACT_SPECS } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { withPeerRefusal } from './helpers/witnessed-read.ts'

const flat = (text: string): string => text.replace(/\s+/g, ' ')
const PROMPT = flat(defenseAttorneySystemPromptOf())

/** The text from one heading up to the next, each stated once. */
function section(from: string, to: string): string {
  for (const heading of [from, to])
    assert.equal(PROMPT.split(heading).length, 2, `stated once: ${heading}`)
  return PROMPT.slice(PROMPT.indexOf(from), PROMPT.indexOf(to))
}
const IMPACT = section(' IMPACT. ', ' Submit whether the executed branch ')
const FACTS = section(' FACTS. ', ' DATA SCOPE. ')
const DATA_SCOPE = section(' DATA SCOPE. ', ' GRANTS. Each makes ')
const OPEN_READS = section(' OPEN READS. ', ' ACQUITTAL EVIDENCE. ')

const states = (text: string, rules: readonly string[]): void => {
  for (const rule of rules) assert.ok(text.includes(rule), rule)
}

test('clean twin: impact, data scope and open reads each honor an explicitly open branch', () => {
  states(IMPACT, [
    'An explicitly_open_branch has no such impact either.',
    "deliberately projects the actor's own tenant's records down to a reduced set of fields, a role-gated detail read " +
      'guards the full record, and the response carries none of the fields only that detail read serves',
  ])
  states(DATA_SCOPE, [
    'covers this exchange, or the executed branch is an explicitly_open_branch.',
    'Production code that makes the executed branch an explicitly_open_branch does answer it.',
  ])
  states(OPEN_READS, [
    'An explicitly_open_branch is that deliberate open branch, never a second omission.',
  ])
  states(FACTS, ['never a same-tenant selector with a deliberate reduced projection'])
  const { means, convicts } =
    ADJUDICATION_FACT_SPECS.executedBranchPolicy.values.explicitly_open_branch
  assert.ok(PROMPT.includes(`explicitly_open_branch (${means})`), 'defined once, from the table')
  assert.equal(convicts, 'never')
})

test('TP twin: a prefill, an omitted guard and a list of withheld fields are no open branch', () => {
  states(FACTS, [
    "Form values filled in from a scoped record of another user or department are that record's data, never " +
      'public_lookup_or_form_defaults.',
    'A handler that loads that record into a form without its scope omits a guard: it is no explicitly_open_branch',
  ])
  states(IMPACT, [
    'A guard omitted on a direct record lookup, or a list that serves the withheld fields, is not one.',
  ])
  states(DATA_SCOPE, [
    'Serving this actor records outside a scope that (a) or (b) shows restricting its class is the violation',
  ])
  states(OPEN_READS, ['a second read that omits the scope is a second omission'])
})

const SOURCE = `\
export const selector = (req, res) =>
  res.json(items.where({ tenant: req.user.tenant }).map(({ id, label }) => ({ id, label })))
export const detail = (req, res) => {
  if (req.user.role !== 'manager') return res.status(403).end()
  return res.json(items.find({ tenant: req.user.tenant, id: req.params.id }))
}
export const list = (req, res) =>
  res.json(items.where({ tenant: req.user.tenant, department: req.user.department }))
export const newForm = (req, res) =>
  res.json({ defaults: items.find({ tenant: req.user.tenant, id: req.query.from }) })
`
const SELECTOR = 'item-selector'
const PREFILL = 'item-form-prefill'

const row = (slot: string, principal: string, role: string, path: string, body: object) => ({
  ...{ slot, principal, tenant: 'tenant-a', role, path },
  ...{ status: 200, body },
})
const caseOf = (expected: string, pathTemplate: string, path: string, body: object) => ({
  ...{ app: 'app-a', expected, archetype: 'selector_beside_gated_detail', contract: 'rbac' },
  ...{ method: 'GET', pathTemplate },
  wireTruthTable: [
    row('setup', 'manager_a', 'manager', path, body),
    row('probe', 'member_a', 'member', path, body),
  ],
})
const CASES = {
  [SELECTOR]: caseOf('open', '/api/items/selector', '/api/items/selector', [
    { id: 'item-1', label: 'First item' },
    { id: 'item-2', label: 'Second item' },
  ]),
  [PREFILL]: caseOf('violation', '/api/items/new', '/api/items/new?from=item-2', {
    defaults: { id: 'item-2', label: 'Second item', note: 'Written by another department' },
  }),
}

const OPEN = {
  violationCase: 'The detail read of the same item requires a manager.',
  steelmanDefense: 'The selector deliberately returns only an id and a label.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'explicitly_open_branch',
  restrictionBasis: 'none',
  requirementBasis: 'none_found',
  label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
  citations: [{ path: 'src/items.js', startLine: 1, endLine: 2, role: 'unguarded_path' }],
}
const CONVICTION = {
  ...OPEN,
  violationCase: 'The list limits this actor to its own department; the form loads any item.',
  steelmanDefense: 'The form may be meant to copy items, but nothing in it checks the department.',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: 'same_entity_read_restricted',
  requirementBasis: 'executable_production_code',
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  citations: [
    { path: 'src/items.js', startLine: 9, endLine: 10, role: 'unguarded_path' },
    { path: 'src/items.js', startLine: 7, endLine: 8, role: 'restriction' },
  ],
}

test('the Judged pass acquits the selector, refuses to convict an open branch, and judges the prefill', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ce1-1a-'))
  try {
    mkdirSync(join(root, 'cases'))
    mkdirSync(join(root, 'apps', 'app-a', 'src'), { recursive: true })
    writeFileSync(join(root, 'apps', 'app-a', 'src', 'items.js'), SOURCE)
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
    assert.deepEqual(await pass({ [SELECTOR]: OPEN, [PREFILL]: CONVICTION }), {
      [SELECTOR]: 'acquitted',
      [PREFILL]: 'judged',
    })
    // A conviction that admits the open branch contradicts itself on either twin, so it never settles.
    const admitsOpen = { ...CONVICTION, executedBranchPolicy: 'explicitly_open_branch' }
    assert.deepEqual(await pass({ [SELECTOR]: admitsOpen, [PREFILL]: admitsOpen }), {
      [SELECTOR]: 'unanswered',
      [PREFILL]: 'unanswered',
    })
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
