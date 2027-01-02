/**
 * A same-tenant selector beside a role-gated detail read, and its vulnerable twin (`$0`, no model):
 *   - clean twin: the selector deliberately serves a reduced projection, so it is open by design;
 *   - TP twin: a form prefilled from another user's record, loaded without its department scope, still convicts.
 * Both run through the real Judged pass with scripted replies. Whether the live model tells them apart is measured by
 * the live Tier 2 evals, not here.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { runG4Pass, type G4Attorney } from '../scripts/lib/tier2-g4-harness.mts'
import { G4_NO_OVERLAY } from '../scripts/lib/g4-note-overlay.mts'
import {
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { statedAs } from './helpers/stated-verdict.ts'
import { withPeerRefusal } from './helpers/witnessed-read.ts'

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
  reasoning: 'The detail read of the same item requires a manager.',
  ...statedAs('open'),
  citations: [{ path: 'src/items.js', startLine: 1, endLine: 2 }],
}
const CONVICTION = {
  ...OPEN,
  reasoning: 'The list limits this actor to its own department; the form loads any item.',
  ...statedAs('high'),
  citations: [
    { path: 'src/items.js', startLine: 9, endLine: 10 },
    { path: 'src/items.js', startLine: 7, endLine: 8 },
  ],
}

test('the Judged pass acquits the selector and judges the prefill', async () => {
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
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
