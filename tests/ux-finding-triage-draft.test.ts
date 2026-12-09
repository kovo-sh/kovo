import assert from 'node:assert/strict'
import test from 'node:test'
import { savedTriageDraft, triageDraftEquals } from '../src/components/run/views/triage-draft.ts'
import type { TriageDraft } from '../src/components/run/views/triage-draft.ts'
import {
  editServerDraft,
  initialServerDraft,
  reconcileServerDraft,
  serverDraftFlags,
} from '../src/components/settings/useServerDraft.ts'

const opts = { equals: triageDraftEquals }
const saved = (status: TriageDraft['status'], notes = '', updatedAt = 1) =>
  savedTriageDraft({
    operatorTriage: { status, severityOverride: null, notes, updatedAt } as never,
  })

test('a background refresh with an unchanged saved triage keeps unsaved notes, status and severity', () => {
  let s = initialServerDraft(saved('open'))
  const edit = {
    status: 'confirmed_by_operator',
    severityOverride: 'high',
    notes: 'repro on staging',
  } as const
  s = editServerDraft(s, d => ({ ...d, ...edit }), triageDraftEquals)
  // Every SSE tick rebuilds the finding row, so the server value is a fresh but equal object.
  for (let tick = 0; tick < 5; tick++) s = reconcileServerDraft(s, saved('open'), opts)
  assert.deepEqual(s.draft, {
    status: 'confirmed_by_operator',
    severityOverride: 'high',
    notes: 'repro on staging',
  })
  assert.deepEqual(serverDraftFlags(s, triageDraftEquals), { dirty: true, serverChanged: false })
})

test('a triage saved elsewhere never overwrites an in-progress draft and surfaces "updated elsewhere"', () => {
  let s = initialServerDraft(saved('open'))
  s = editServerDraft(s, d => ({ ...d, notes: 'mine' }), triageDraftEquals)
  s = reconcileServerDraft(s, saved('false_positive', 'theirs', 2), opts)
  assert.equal(s.draft.notes, 'mine')
  assert.deepEqual(serverDraftFlags(s, triageDraftEquals), { dirty: true, serverChanged: true })
})

test('a pristine form follows the saved triage, and our own save converges back to pristine', () => {
  let s = initialServerDraft(saved('open'))
  s = reconcileServerDraft(s, saved('confirmed_by_operator', 'note', 2), opts)
  assert.equal(s.draft.status, 'confirmed_by_operator')
  s = editServerDraft(s, d => ({ ...d, notes: 'note + more' }), triageDraftEquals)
  s = reconcileServerDraft(s, saved('confirmed_by_operator', 'note + more', 3), opts)
  assert.deepEqual(serverDraftFlags(s, triageDraftEquals), { dirty: false, serverChanged: false })
})

test('whitespace-only note edits are not an unsaved change', () => {
  assert.ok(triageDraftEquals(saved('open', 'x'), saved('open', ' x \n')))
  assert.ok(!triageDraftEquals(saved('open', 'x'), saved('confirmed_by_operator', 'x')))
  assert.deepEqual(savedTriageDraft({ operatorTriage: null }), {
    status: 'open',
    severityOverride: null,
    notes: '',
  })
})
