/**
 * The steps of a Live Verified finding repeat the attempt the reviewer judged. A lead lists only the requests of its first
 * attempt; when another one (another object, account and lab copy) showed the effect, the steps are that one's, and an
 * attempt that is not on record gives no steps at all.
 * The real sealing, lead selection, store and handler run over a temp folder: no network, no Docker.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { createActionContext } from '../src/server/app/action-context.ts'
import { leadsRpc } from '../src/server/app/rpc/leads.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { reconcileOpenLeads } from '../src/server/orchestration/run-session-leads.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { evidenceOf, sealRecordedRound } from './helpers/lead-witness.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const APP = 'http://127.0.0.1:4310'
const PACKET = 'd'.repeat(64)
const SENT = { text: '{"text":"x"}', wireBytes: 12, truncated: false }
const CASE = 'Only an editor may change a note, but this route changes any note.'

/** One lead with two attempts: `ann` on note 7 (its first), `bob` on note 8, each with a refusal in its own lab copy. */
async function twoAttempts(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-judged-attempt-'))
  const store = openPrimedStore(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(store, { seeds: [APP] })
  const assignment = store.makeWorker(run, 'investigation', run.candidates[0]!, 'attempt', 'test')
  const send = (as: string, note: number, status: number, forkId: string): string =>
    store.recordExchange({
      ...{ runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision },
      ...{ origin: APP, finalOrigin: APP, redirectOrigins: [], method: 'PUT' },
      ...{ pathAndQuery: `/notes/${note}`, personaHandle: as, status, durationMs: 5 },
      ...{
        mediaType: 'application/json',
        body: '{"ok":true}',
        extent: 'whole',
        respHeaders: {},
        secrets: [],
      },
      ...{ reqHeaders: { 'content-type': 'application/json' }, reqBody: SENT },
      attribution: { forkId },
    }).id
  const personas = new Map(['ann', 'bob', 'eve'].map(h => [h, { privilege: 'member' }]))
  const attempt = (as: string, note: number, fork: string): string => {
    const probe = send(as, note, 200, fork)
    sealRecordedRound(store, run.id, [probe, send('eve', note, 403, fork)], personas)
    return probe
  }
  const first = attempt('ann', 7, 'fork-1')
  const other = attempt('bob', 8, 'fork-2')
  const evidence = evidenceOf({ storage: store, trace: createSeamTrace() }, run.id)
  const leads = reconcileOpenLeads({ storage: store }, run, evidence)
  evidence.release()
  assert.equal(leads.length, 1, 'both attempts are witnesses of one lead')
  const [lead] = leads
  assert.ok(lead)
  assert.equal(lead.exchangeIds[0], first)
  assert.ok(!lead.exchangeIds.includes(other), 'the lead lists its first attempt only')

  store.recordPolicyCorroboratedAssessment(
    run.id,
    lead,
    {
      ...{ tier: 'judged', ciExitPolicy: 0, label: 'EXPLICIT_RESTRICTION_VIOLATED' },
      steelmanDefense: 'Notes may be shared.',
      citedSpans: [
        {
          ...{ spanId: 's1', path: 'src/notes.js', startLine: 1, endLine: 2 },
          ...{ commitSha: 'c'.repeat(40), fileSha256: PACKET, spanSha256: PACKET },
        },
      ],
      packetSha256: PACKET,
    } as unknown as Parameters<typeof store.recordPolicyCorroboratedAssessment>[2],
    null,
  )
  /** The event of the judgement (`null`: it was not recorded), then the steps the handler gives. */
  const judgedOn = (probeExchangeId: string | null) => {
    if (probeExchangeId !== null)
      store.event(run.id, TIER2_JUDGED_EVENT.leadJudged, 'Tier 2 Judged lead judged.', {
        ...{ leadId: lead.id, packetSha256: PACKET, violationCase: CASE },
        effect: { kind: 'state_delta', probeExchangeId, changed: ['text'] },
      })
    const context = createActionContext({ store: () => store })
    const asked = { runId: run.id, includeWriteUps: true }
    const [writeUp] = leadsRpc.listVerificationLeads(context, asked).judgedWriteUps ?? []
    assert.ok(writeUp)
    return writeUp
  }
  return { first, other, judgedOn }
}

test('judged on another attempt: the steps are the requests of that one', async t => {
  const { other, judgedOn } = await twoAttempts(t)
  const { reproduction, reason } = judgedOn(other)
  assert.equal(reason, CASE)
  assert.ok(reproduction.kind === 'steps', JSON.stringify(reproduction))
  assert.match(reproduction.script, /As `bob`, send `PUT \/notes\/8`/)
  assert.match(reproduction.script, /`eve`/, 'the refusal of the same attempt is a step too')
  assert.match(reproduction.script, /Kovo saw a change in `text`\./)
  assert.doesNotMatch(reproduction.script, /ann|notes\/7/)
  assert.deepEqual(
    reproduction.accounts.map(a => a.split(' ')[0]),
    ['`bob`', '`eve`'],
  )
})

test('judged on the first attempt: the steps stay the ones the lead lists', async t => {
  const { first, judgedOn } = await twoAttempts(t)
  const { reproduction } = judgedOn(first)
  assert.ok(reproduction.kind === 'steps', JSON.stringify(reproduction))
  assert.match(reproduction.script, /As `ann`, send `PUT \/notes\/7`/)
  assert.doesNotMatch(reproduction.script, /bob|notes\/8/)
})

test('the judged attempt is not on record: no steps of another one stand in for it', async t => {
  for (const probe of ['no-such-exchange', null]) {
    const { judgedOn } = await twoAttempts(t)
    const { reproduction } = judgedOn(probe)
    assert.ok(reproduction.kind === 'incomplete', JSON.stringify(reproduction))
    assert.match(reproduction.why, /no record of which requests the reviewer judged/)
  }
})
