/**
 * Export-to-grader contract (< 5s, `$0`): every Tier 2 row of `leads.json`, the leads RPC and SARIF names the persona the
 * host recorded as the sender of the judged request, and says `unattested` wherever no host record settles it.
 * The real sealing, lead selection, store and exporters run over a temp folder: no network, no Docker.
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import { createActionContext } from '../src/server/app/action-context.ts'
import {
  buildReviewedLeadsDocument,
  formatReviewedLeadsJson,
  loadRunReviewedLeads,
} from '../src/server/app/export/leads-export.ts'
import { leadsRpc } from '../src/server/app/rpc/leads.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { reconcileOpenLeads } from '../src/server/orchestration/run-session-leads.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import type { JudgedAssessmentRecord } from '../src/server/storage/repos/policy-corroborated-assessments.ts'
import { evidenceOf, sealRecordedRound } from './helpers/lead-witness.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { rmSync } from 'node:fs'
import { join } from 'node:path'

const APP = 'http://127.0.0.1:4311'
const PACKET = 'd'.repeat(64)
/** SYNTHETIC: the shape the Tier 2 gate mints. */
const JUDGED = {
  ...{ tier: 'judged', ciExitPolicy: 0, label: 'EXPLICIT_RESTRICTION_VIOLATED' },
  steelmanDefense: 'Notes may be shared.',
  citedSpans: [
    {
      ...{ spanId: 's1', path: 'src/notes.js', startLine: 1, endLine: 2 },
      ...{ commitSha: 'c'.repeat(40), fileSha256: PACKET, spanSha256: PACKET },
    },
  ],
  packetSha256: PACKET,
} as unknown as JudgedAssessmentRecord

/** One judged lead with two sealed attempts: the first sent by `ann` (or `firstSender`), the other by `bob`. */
async function judgedLead(t: TestContext, firstSender: string | null = 'ann') {
  const dir = storeScratchDir('kovo-p91-s1-')
  const store = openPrimedStore(join(dir, 'data'))
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(store, { seeds: [APP] })
  const assignment = store.makeWorker(run, 'investigation', run.candidates[0]!, 'attempt', 'test')
  const send = (as: string | null, note: number, status: number, forkId: string): string =>
    store.recordExchange({
      ...{ runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision },
      ...{ origin: APP, finalOrigin: APP, redirectOrigins: [], method: 'PUT' },
      ...{ pathAndQuery: `/notes/${note}`, personaHandle: as, status, durationMs: 5 },
      ...{ mediaType: 'application/json', body: '{"ok":true}', extent: 'whole' },
      ...{ respHeaders: {}, secrets: [], reqHeaders: { 'content-type': 'application/json' } },
      reqBody: { text: '{"text":"x"}', wireBytes: 12, truncated: false },
      attribution: { forkId },
    }).id
  const personas = new Map(['ann', 'bob', 'eve'].map(h => [h, { privilege: 'member' }]))
  const attempt = (as: string | null, note: number, fork: string): string => {
    const probe = send(as, note, 200, fork)
    sealRecordedRound(store, run.id, [probe, send('eve', note, 403, fork)], personas)
    return probe
  }
  const first = attempt(firstSender, 7, 'fork-1')
  const other = attempt('bob', 8, 'fork-2')
  const evidence = evidenceOf({ storage: store, trace: createSeamTrace() }, run.id)
  const [lead, ...rest] = reconcileOpenLeads({ storage: store }, run, evidence)
  evidence.release()
  assert.ok(lead)
  assert.equal(rest.length, 0, 'both attempts are witnesses of one lead')
  store.recordPolicyCorroboratedAssessment(run.id, lead, JUDGED, null)

  const judgedOn = (probeExchangeId: string, kind = 'state_delta', packetSha256 = PACKET) =>
    store.event(run.id, TIER2_JUDGED_EVENT.leadJudged, 'Tier 2 Judged lead judged.', {
      ...{ leadId: lead.id, packetSha256, violationCase: 'Only an editor may change a note.' },
      effect: { kind, probeExchangeId, changed: [] },
    })
  /** The one persona every surface names, read off the serialized files a grader opens. */
  const exported = (): unknown => {
    const reviewed = loadRunReviewedLeads(store, run.id, () => true)
    const doc = buildReviewedLeadsDocument(run.id, reviewed)
    const leads = JSON.parse(formatReviewedLeadsJson(doc, { secrets: [], zdr: false }))
    const sarif = JSON.parse(exportReportSarif(store, run.id).content)
    const rpc = leadsRpc.listVerificationLeads(createActionContext({ store: () => store }), {
      runId: run.id,
    })
    const rows = [
      ...leads.judgedAssessments,
      ...sarif.runs[0].results
        .map((r: { properties: { kovo: object } }) => r.properties.kovo)
        .filter((k: { tierSection?: string }) => k.tierSection === 'policy_corroborated'),
      ...rpc.judgedAssessments,
    ] as { leadId: string; actorPersona?: unknown }[]
    assert.deepEqual(
      rows.map(r => r.leadId),
      [lead.id, lead.id, lead.id],
    )
    const named = new Set(rows.map(r => r.actorPersona))
    assert.equal(named.size, 1, 'every surface names the same actor')
    return [...named][0]
  }
  return { first, other, judgedOn, exported }
}

test('the exported actor is the sealed sender of the judged request', async t => {
  const { first, judgedOn, exported } = await judgedLead(t)
  judgedOn(first)
  assert.equal(exported(), 'ann')
})

test('judged on another attempt than the first: the actor is that attempt’s sender', async t => {
  const { other, judgedOn, exported } = await judgedLead(t)
  judgedOn(other)
  assert.equal(exported(), 'bob')
})

test('no host record settles the actor: every surface says `unattested`', async t => {
  await t.test('the judgement was not recorded', async t => {
    assert.equal((await judgedLead(t)).exported(), 'unattested')
  })
  await t.test('the judged request is in no sealed attempt of the lead', async t => {
    const { judgedOn, exported } = await judgedLead(t)
    judgedOn('no-such-exchange')
    assert.equal(exported(), 'unattested')
  })
  await t.test('the recorded judgement is of another packet', async t => {
    const { first, judgedOn, exported } = await judgedLead(t)
    judgedOn(first, 'state_delta', 'e'.repeat(64))
    assert.equal(exported(), 'unattested')
  })
  await t.test('the sealed request names no persona', async t => {
    const { first, judgedOn, exported } = await judgedLead(t, null)
    judgedOn(first)
    assert.equal(exported(), 'unattested')
  })
  await t.test('the probe is the viewer of a stored script, not its writer', async t => {
    const { first, judgedOn, exported } = await judgedLead(t)
    judgedOn(first, 'stored_sink_execution')
    assert.equal(exported(), 'unattested')
  })
})
