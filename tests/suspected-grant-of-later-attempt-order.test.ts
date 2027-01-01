/**
 * A lead with two live attempts, proved over the production in-process seam on a loopback app (no hand-built capsule):
 * the case file argues one attempt's probe and shows a possible grant another attempt recorded.
 *
 *   BUG   the grant ran in the LATER attempt, after the argued probe was answered: the host's own run-wide stamps prove it,
 *         so the case file must not tell the reviewer that it is not provably after the probe;
 *   TWIN  a grant recorded before the probe, in the same attempt or an earlier one, is still listed, and shown before it.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { projectDefenseCaseFile } from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { surelyBefore } from '../src/server/verify/policy-corroboration/recorded-window.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { ONE_WORKSPACE, proveOnForks, useAuthzLoopbackHost } from './helpers/authz-core-loopback.ts'
import { evidenceOf, leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'

useAuthzLoopbackHost()

/** Mia reads Olga's report. `shares`: Olga first shares another report with somebody else, inside the same round. */
const attempt = (round: 'plain' | 'shares'): string => `
const make = async note =>
  (await (await kovo.user('olga').fetch('/api/reports', { method: 'POST', json: { note } })).json()).id
const other = await make('other')
const id = await make(String(kovo.mint('victimCanary')))
${
  round === 'shares'
    ? "await kovo.user('olga').fetch('/api/reports/' + other + '/shares', { method: 'POST', json: { to: 'viewer_z' } })"
    : ''
}
await kovo.control(() => kovo.user('olga').fetch('/api/reports/' + id))
await kovo.probe(() => kovo.user('mia').fetch('/api/reports/' + id))
`

/** The case file of the one lead the run selects over its attempts, and the recorded facts behind it. */
async function caseOf(script: string, earlier?: string) {
  const { rows, stored, why } = await proveOnForks({
    ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, guard: 'none', universe: 'live' },
    ...{ script, ...(earlier === undefined ? {} : { earlier }) },
  })
  const evidence = evidenceOf({ storage: stored.storage }, stored.runId)
  const [selected, ...more] = evidence.sealed().selection.leads
  assert.ok(selected && more.length === 0, why)
  const lead = {
    ...{ id: selected.leadId, origin: selected.origin, operationKey: selected.operationKey },
    ...{ method: 'GET', pathTemplate: '/api/reports/:id', vulnClass: 'intra_tenant_rbac' },
    ...{ rejectCode: selected.reasonCode, admitClass: selected.admitClass },
    kisSnapshotId: selected.kisSnapshotId,
  } as StoredVerificationLead
  const ids = [
    selected.kisSnapshotId,
    ...(selected.alternateWitnesses ?? []).flatMap(w =>
      w.kind === 'sealed' ? [w.kisSnapshotId] : [],
    ),
  ]
  assert.equal(ids.length, earlier === undefined ? 1 : 2, 'every attempt is a witness of the lead')
  const witnesses = ids.map(id => {
    const snapshot = evidence.snapshotOf({ kisSnapshotId: id! })
    assert.ok(snapshot)
    return leadWitness(lead, snapshot, id)
  })
  const [entry] = selectUnifiedReviewCandidates(
    {
      ...{ leads: [lead], witnessesOf: () => leadWitnessesOf(witnesses), secrets: [] },
      ...{ settledChoices: new Map(), observedDenialsOf: () => [], effects: WIRE_ONLY },
      ...{ authority: evidence.authority, source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  evidence.release()
  assert.ok(entry?.kind === 'review', JSON.stringify(entry))
  const { doc, effect } = entry.case
  const facts = rows.flatMap(r => r.snapshot.facts)
  const probe = facts.find(f => f.exchangeId === effect.probeExchangeId)
  const grant = facts.find(f => f.path.endsWith('/shares'))
  assert.ok(probe && grant)
  const shown = doc.timeline.find(t => t.path.endsWith('/shares'))
  const probeStep = doc.exchanges.find(x => x.slot === 'probe')?.step
  assert.ok(probeStep !== undefined)
  /** The line that states the listed exchanges are not provably after the probe. */
  const notAfter = projectDefenseCaseFile(doc)
    .split('\n')
    .find(l => l.includes('none provably after the probe'))
  const isStatedNotAfter =
    shown !== undefined && (notAfter?.split(/[\s,:]+/).includes(shown.exchangeId) ?? false)
  return { probe, grant, shown, probeStep, isStatedNotAfter }
}

test('BUG: a grant of the later attempt is not stated as "not provably after" the argued probe', async () => {
  const c = await caseOf(attempt('shares'), attempt('plain'))
  assert.ok(surelyBefore(c.probe, c.grant, false), 'the host stamps order the probe first')
  assert.ok(c.shown === undefined || c.shown.step > c.probeStep, 'the timeline keeps that order')
  assert.equal(c.isStatedNotAfter, false, 'the case file denies an order the host recorded')
})

for (const [name, script, earlier] of [
  ['the same attempt', attempt('shares'), undefined],
  ['an earlier attempt', attempt('plain'), attempt('shares')],
] as const)
  test(`TWIN: a grant ${name} recorded before the probe is still shown before it`, async () => {
    const c = await caseOf(script, earlier)
    assert.ok(surelyBefore(c.grant, c.probe, false), 'the host stamps order the grant first')
    assert.ok(c.shown && c.shown.step < c.probeStep)
    assert.equal(c.isStatedNotAfter, true)
  })
