/**
 * A confirmed script closes the review lead of its page only when both scripts came in the same way (no Chromium, no
 * model). Every round is the real `CodingProveHost`, saved by the live KIS taps; the run session, its `FindingSink`, the
 * store, the lead selector and the streaming review are the real ones, and only the reviewer is scripted.
 *   - a finding on a script in the address leaves the stored-script lead of that page open, selected, stored and reviewed;
 *   - a finding on a script that came in the same way closes it, live and after a resume;
 *   - a row that a finding replaced opens again for a later script of another source, and for nothing else.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { closeRunSession } from '../src/server/orchestration/run-session-close.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { createStreamingTier2Coordinator } from '../src/server/orchestration/streaming-tier2-coordinator.ts'
import type { JudgedAssessmentRecord } from '../src/server/storage/repos/policy-corroborated-assessments.ts'
import {
  kernelCustodyReceiptRow,
  buildConfirmedProbeReplaySpec,
} from '../src/server/verify/confirmed-finding-copy.ts'
import { storedWitnessSnapshotIds } from '../src/lead.ts'
import { storedFindingIdOf } from '../src/server/core/ids/finding-id.ts'
import { canonicalLeadOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import type { ConfirmedOutcome } from '../src/server/verify/finding-sink.ts'
import {
  createConfirmedOperationLedger,
  selectWireLeads,
  type LedgerOperation,
} from '../src/server/verify/leads/lead-admission.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ACQUITS, closeScan, stripped } from './helpers/close-scan.ts'
import { committedFinding } from './helpers/committed-finding.ts'
import { backendOf, CONVICTS, scripted } from './helpers/post-loop-close.ts'
import { savedRound, settledRound, type RoundShape } from './helpers/stored-execution-round.ts'

type Capsule = KernelInputSnapshotV1
type Scan = Awaited<ReturnType<typeof closeScan>>
type Source = 'stored' | 'reflected' | 'dom'

const ORIGIN = 'http://127.0.0.1:9'
const PAGE = 'GET /posts/:id'
const PEERS = { writer: { privilege: 'admin' }, viewer: { privilege: 'admin' } } as const
/** A round of each source whose script ran and which still proves nothing: it opens a lead. */
const SHAPES: Readonly<Record<Source, Omit<RoundShape, 'writer' | 'viewer'>>> = {
  stored: {},
  reflected: { scriptIn: 'query', controlStatus: 404 },
  dom: { scriptIn: 'address', controlStatus: 404 },
}
/** The class a finding on a script of each source is stored under. */
const CLASS_OF = { stored: 'xss_stored', reflected: 'xss_reflected', dom: 'xss_dom' } as const
const SOURCES = ['stored', 'reflected', 'dom'] as const

let rounds = 0
/** The saved capsule of one rejected round, its exchanges named apart from every other round's. */
async function rejected(source: Source, over: Pick<RoundShape, 'openedBy'> = {}): Promise<Capsule> {
  const settled = await settledRound({ ...PEERS, ...SHAPES[source], ...over })
  assert.equal(settled.outcome.confirmed, false)
  const snapshot = await savedRound(settled)
  assert.ok(snapshot.causal?.family === 'browser_exec')
  assert.equal(snapshot.causal.sinkCustody.execution.kind, source)
  rounds += 1
  return JSON.parse(JSON.stringify(snapshot).replaceAll('"wire:', `"r${rounds}-wire:`)) as Capsule
}

/** A kernel-confirmed script of `vulnClass` on the page, for the real `FindingSink`. */
function pageFinding(vulnClass: string): ConfirmedOutcome {
  const target = { origin: ORIGIN, method: 'GET', pathAndQuery: '/posts/1002' } as const
  const base = committedFinding({ path: target.pathAndQuery, exchangeIds: ['seen'], vulnClass })
  return {
    ...base,
    ...{ origin: ORIGIN, method: 'GET', sourceOrigins: [ORIGIN] },
    replaySpec: buildConfirmedProbeReplaySpec({
      ...target,
      ...{ title: 'A script ran', category: 'xss', cwe: 'CWE-79', severity: 'high' },
      ...{ stepDescription: 'probe', severityRationale: 'kernel', recheckInstructions: 'Re-run.' },
      ...{ impact: 'It runs in the page.', remediation: 'Encode the value.' },
    }),
    receipt: kernelCustodyReceiptRow({
      ...{ vulnClass, target, exchangeIds: ['seen'], oobEventIds: [], confirmed: true },
      ...{ actor: { kind: 'unattested' }, tenancy: { kind: 'not_crossed' } },
      ...{ rule: 'coding_prove:test', reason: 'confirmed', observed: 'confirmed' },
    }),
    finding: { ...base.finding, category: 'xss', cwe: 'CWE-79' },
  }
}

const provedOnPage = (vulnClass: string): readonly LedgerOperation[] => {
  const ledger = createConfirmedOperationLedger()
  ledger.observe(ORIGIN, 'GET', '/posts/1002', undefined, vulnClass)
  return ledger.operations()
}
/** How many leads the capsules open beside what is proved, and how many attempts that closed. */
const selected = (confirmed: readonly LedgerOperation[], ...capsules: readonly Capsule[]) => {
  const { leads, drops } = selectWireLeads({
    rows: capsules.map((snapshot, i) => ({ id: `kis-${i + 1}`, snapshot })),
    confirmed,
  })
  for (const lead of leads) assert.equal(lead.operationKey, PAGE)
  return [leads.length, drops.get('operation_already_confirmed') ?? 0]
}
const OPEN = [1, 0]
const CLOSED = [0, 1]

describe('the selection', () => {
  test('a finding closes the lead of a script that came in the same way, and no other', async () => {
    for (const lead of SOURCES) {
      const capsule = await rejected(lead)
      assert.deepEqual(selected([], capsule), OPEN, lead)
      for (const proved of SOURCES)
        assert.deepEqual(
          selected(provedOnPage(CLASS_OF[proved]), capsule),
          proved === lead ? CLOSED : OPEN,
          `${CLASS_OF[proved]} -> ${lead}`,
        )
    }
  })

  test('a finding that does not say how its script came in closes each of them', async () => {
    for (const lead of SOURCES)
      assert.deepEqual(selected(provedOnPage('browser_exec'), await rejected(lead)), CLOSED, lead)
  })
})

/** `capsules` saved as the leads of a first session, and a second session that may confirm. */
async function savedLeads(t: TestContext, ...capsules: readonly Capsule[]) {
  const s = await closeScan(t)
  for (const capsule of capsules) s.seal(capsule)
  await s.close(s.open(), 'budget_paused')
  const replaced = () => s.leads().map(l => [l.operationKey, l.supersededByFindingId !== null])
  assert.deepEqual(replaced(), [[PAGE, false]])
  return { s, replaced, session: s.open() }
}
/** The ledger of the live session and the one a resume reads back from the receipts. */
const ledgersOf = (s: Scan, session: ReturnType<Scan['open']>) => [
  session.confirmedOperations.operations(),
  s.open().confirmedOperations.operations(),
]

describe('the stored row', () => {
  test('TP twin: a script in the address leaves the stored lead open: it is argued at the close', async t => {
    for (const proved of ['xss_reflected', 'xss_dom']) {
      const capsule = await rejected('stored')
      const { s, session, replaced } = await savedLeads(t, capsule)
      session.findingSink.confirm(pageFinding(proved))
      assert.deepEqual(replaced(), [[PAGE, false]], proved)
      for (const ledger of ledgersOf(s, session))
        assert.deepEqual(selected(ledger, capsule), OPEN, proved)
      const { argued } = await s.close(s.open(), 'complete')
      assert.deepEqual(
        argued,
        s.leads().map(l => l.id),
        proved,
      )
    }
  })

  test('clean twin: a finding of the same source replaces the row, live and after a resume', async t => {
    for (const source of SOURCES) {
      const capsule = await rejected(source)
      const { s, session, replaced } = await savedLeads(t, capsule)
      session.findingSink.confirm(pageFinding(CLASS_OF[source]))
      assert.deepEqual(replaced(), [[PAGE, true]], source)
      for (const ledger of ledgersOf(s, session))
        assert.deepEqual(selected(ledger, capsule), CLOSED, source)
      assert.deepEqual((await s.close(s.open(), 'complete')).argued, [], source)
    }
  })

  test('TP twin: a row that names rounds of two sources is replaced by a finding on neither alone', async t => {
    const both = [await rejected('stored'), await rejected('dom', { openedBy: 'writer' })]
    for (const proved of ['xss_dom', 'xss_stored']) {
      const { s, session, replaced } = await savedLeads(t, ...both)
      session.findingSink.confirm(pageFinding(proved))
      assert.deepEqual(replaced(), [[PAGE, false]], proved)
      for (const ledger of ledgersOf(s, session))
        assert.deepEqual(selected(ledger, ...both), [1, 1], proved)
    }
  })

  test('a round that cannot be read is covered by no finding', async t => {
    const { s, session, replaced } = await savedLeads(t, await rejected('stored'))
    s.storage.client
      .prepare("UPDATE kernel_input_snapshots SET snapshot_json = '{not json' WHERE run_id = ?")
      .run(s.runId)
    session.findingSink.confirm(pageFinding('xss_stored'))
    assert.deepEqual(replaced(), [[PAGE, false]])
  })

  test('clean twin: a lead of any other claim is replaced by its class alone, whatever its evidence', async t => {
    const s = await closeScan(t)
    const lead = s.storage.upsertVerificationLead({
      ...{ runId: s.runId, origin: ORIGIN, method: 'GET', pathTemplate: '/posts/:id' },
      ...{ operationKey: PAGE, vulnClass: 'bola', oracle: 'bola', kisSnapshotId: 'not on record' },
    })
    const session = s.open()
    s.storage.client
      .prepare("UPDATE verification_leads SET evidence_json = '{not json' WHERE id = ?")
      .run(lead.id)
    session.findingSink.confirm(pageFinding('bola'))
    const row = s.storage.client
      .prepare('SELECT superseded_by_finding_id AS by FROM verification_leads WHERE id = ?')
      .get(lead.id)
    assert.notEqual(row?.['by'], null)
  })
})

describe('a row that a finding replaced', () => {
  /** The lead of a script in the address, as the finding on that script left it. */
  async function replacedLead(
    t: TestContext,
    source: Source,
    before: (s: Scan, leadId: string) => void = () => undefined,
  ) {
    const { s, session, replaced } = await savedLeads(t, await rejected(source))
    const { id } = s.leads()[0]!
    before(s, id)
    session.findingSink.confirm(pageFinding(CLASS_OF[source]))
    assert.deepEqual(replaced(), [[PAGE, true]])
    return { s, session, replaced, id }
  }
  const rowOf = (s: Scan) => {
    const [row, ...more] = s.leads()
    assert.ok(row !== undefined && more.length === 0, 'the page has one row')
    return {
      ...{
        id: row.id,
        rounds: storedWitnessSnapshotIds(row.evidence),
        said: row.operatorDisposition,
      },
      ...{ probedIn: row.kisSnapshotId, isReplaced: row.supersededByFindingId !== null },
    }
  }

  for (const source of ['reflected', 'dom'] as const)
    for (const when of ['in one session', 'in a resumed run'] as const)
      test(`TP twin: it opens for a later stored script and is argued (${source}, ${when})`, async t => {
        const { s, session, id } = await replacedLead(t, source)
        const round = s.seal(await rejected('stored'))
        const { argued } = await s.close(when === 'in one session' ? session : s.open(), 'complete')
        const open = { id, rounds: [round], said: 'open', probedIn: round, isReplaced: false }
        assert.deepEqual(rowOf(s), open)
        assert.deepEqual(argued, [id])
      })

  test('clean twin: another round of the same source leaves it replaced', async t => {
    for (const source of SOURCES) {
      const { s, replaced } = await replacedLead(t, source)
      s.seal(await rejected(source))
      assert.deepEqual((await s.close(s.open(), 'complete')).argued, [], source)
      assert.deepEqual(replaced(), [[PAGE, true]], source)
    }
  })

  test('it opens with what the operator had said of it', async t => {
    for (const said of ['dismissed', 'reverify_requested'] as const) {
      const { s, id } = await replacedLead(t, 'reflected', (scan, leadId) => {
        scan.storage.setVerificationLeadDisposition(scan.runId, leadId, said)
      })
      s.seal(await rejected('stored'))
      const { argued } = await s.close(s.open(), 'complete')
      const { isReplaced, said: now } = rowOf(s)
      assert.deepEqual([isReplaced, now], [false, said])
      assert.deepEqual(argued, said === 'dismissed' ? [] : [id], said)
    }
  })

  test('clean twin: a lead of any other claim stays replaced, though the selection admits it', async t => {
    const s = await closeScan(t)
    s.seal(stripped())
    await s.close(s.open(), 'budget_paused')
    const [lead] = s.leads()
    assert.ok(lead)
    const { findingId } = s
      .open()
      .findingSink.confirm(committedFinding({ path: '/elsewhere', exchangeIds: ['elsewhere'] }))
    // As an older Kovo did: by a finding that does not cover the lead.
    const by = storedFindingIdOf({ id: findingId })
    const { runId, origin, method, pathTemplate } = lead
    const key = canonicalLeadOperationKey(method, pathTemplate)
    assert.equal(
      s.storage.supersedeVerificationLeadByOperation(runId, origin, key, by, () => true),
      1,
    )
    const { argued, settled } = await s.close(s.open(), 'complete')
    assert.equal(settled?.['admitted'], 1)
    assert.deepEqual(argued, [])
    assert.deepEqual(
      s.leads().map(l => [l.id, l.supersededByFindingId]),
      [[lead.id, findingId]],
    )
  })

  test('the store opens only what its caller says may open, and names it', async t => {
    const { s, id } = await replacedLead(t, 'reflected')
    const { method, pathTemplate, operationKey, vulnClass, oracle } = s.leads()[0]!
    const admitted = [
      { runId: s.runId, origin: ORIGIN, method, pathTemplate, operationKey, vulnClass, oracle },
    ]
    const closed = s.storage.reconcileRunLeads(s.runId, admitted, () => false)
    assert.deepEqual([closed.leads, closed.reopened, rowOf(s).isReplaced], [[], [], true])
    const open = s.storage.reconcileRunLeads(s.runId, admitted, () => true)
    assert.deepEqual([open.leads.map(l => l.id), open.reopened], [[id], [id]])
    const again = s.storage.reconcileRunLeads(s.runId, admitted, () => true)
    assert.deepEqual([again.leads.map(l => l.id), again.reopened], [[id], []])
  })

  test('once open again, only a finding on the stored script replaces it', async t => {
    const { s, replaced } = await replacedLead(t, 'reflected')
    s.seal(await rejected('stored'))
    await s.close(s.open(), 'budget_paused')
    assert.deepEqual(replaced(), [[PAGE, false]])
    const { findingSink } = s.open()
    findingSink.confirm(pageFinding('xss_reflected'))
    assert.deepEqual(replaced(), [[PAGE, false]])
    findingSink.confirm(pageFinding('xss_stored'))
    assert.deepEqual(replaced(), [[PAGE, true]])
  })

  const verdictsOf = (s: Scan) =>
    s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).map(a => [a.id, a.standing.kind])

  test('clean twin: a conviction on the stored script does not count for a later one in the address', async t => {
    const s = await closeScan(t)
    s.seal(await rejected('stored'))
    const { argued } = await s.closePaused(s.open(), async () => CONVICTS)
    const [[old] = []] = verdictsOf(s)
    assert.deepEqual(verdictsOf(s), [[old, 'standing']])
    s.open().findingSink.confirm(pageFinding('xss_stored'))
    assert.deepEqual(verdictsOf(s), [[old, 'superseded']])
    const round = s.seal(await rejected('reflected'))
    // The host saw no effect of this round that a reviewer could judge.
    assert.deepEqual((await s.close(s.open(), 'complete')).argued, [])
    const { id, rounds: named, isReplaced } = rowOf(s)
    assert.deepEqual([[id], named, isReplaced], [argued, [round], false])
    assert.deepEqual(verdictsOf(s), [])
  })

  test('TP twin: a verdict on the script in the address makes room for the one on the stored script', async t => {
    const digest = 'a'.repeat(64)
    // SYNTHETIC: no reviewer is asked about a script in the address today, so the store is given the verdict.
    const judged = {
      ...{ tier: 'judged', ciExitPolicy: 0, label: 'EXPLICIT_RESTRICTION_VIOLATED' },
      ...{ reasoning: 'the script in the address', packetSha256: digest },
      citedSpans: [
        {
          ...{ spanId: 's1', path: 'src/keys.js', startLine: 1, endLine: 1 },
          ...{ commitSha: 'c'.repeat(40), fileSha256: digest, spanSha256: digest },
        },
      ],
    } as unknown as JudgedAssessmentRecord
    const { s, session, id } = await replacedLead(t, 'reflected', (scan, _leadId) => {
      scan.storage.recordPolicyCorroboratedAssessment(scan.runId, scan.leads()[0]!, judged, null)
    })
    const [[old] = []] = verdictsOf(s)
    assert.deepEqual(verdictsOf(s), [[old, 'superseded']])
    s.seal(await rejected('stored'))
    const atReview: unknown[] = []
    const { argued } = await s.close(session, 'complete', async () => {
      atReview.push(verdictsOf(s))
      return CONVICTS
    })
    assert.deepEqual(argued, [id])
    assert.deepEqual(atReview, [[]], 'no verdict is in the report before the new review')
    const [[now, standing] = [], ...more] = verdictsOf(s)
    assert.deepEqual([standing, more], ['standing', []])
    assert.notEqual(now, old)
  })
})

describe('the early review', () => {
  async function until(what: string, ready: () => boolean): Promise<void> {
    const deadline = performance.now() + 10_000
    while (!ready()) {
      assert.ok(performance.now() < deadline, `never happened: ${what}`)
      await new Promise(resolve => setTimeout(resolve, 5))
    }
  }

  /** A scan that streams its reviews; each stays open until it is cut, or the close begins. */
  async function streaming(t: TestContext) {
    const s = await closeScan(t)
    const session = s.open('ahead', undefined, { backend: backendOf(() => ''), profiles: [] })
    const seen = { asked: 0, cut: 0 }
    const argued: string[] = []
    const closing = Promise.withResolvers<typeof ACQUITS>()
    const stream = createStreamingTier2Coordinator(
      session,
      scripted((brief, signal) => {
        seen.asked += 1
        argued.push(brief.leadId)
        const cut = new Promise<typeof CONVICTS>(resolve =>
          signal.addEventListener('abort', () => {
            seen.cut += 1
            resolve(CONVICTS)
          }),
        )
        return Promise.race([cut, closing.promise])
      }),
    )
    t.after(() => stream.dispose())
    stream.start()
    const confirm = (vulnClass: string): void => {
      session.findingSink.confirm(pageFinding(vulnClass))
      stream.onConfirmedOperation()
    }
    const close = async (): Promise<void> => {
      closing.resolve(ACQUITS)
      await closeRunSession(
        session,
        {
          ...{ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1, partialReport: true },
          ...{ runStatus: 'complete', threatModel: null, sweep: null },
        },
        () => undefined,
        null,
        (_s, reviewed, parent, released) => stream.drainAndFinalize(reviewed, parent, released),
      )
    }
    return { s, seen, argued, confirm, close }
  }

  test('TP twin: a script in the address cuts no review of the stored one; a stored one does', async t => {
    const { s, seen, confirm } = await streaming(t)
    s.seal(await rejected('stored'))
    await until('the review starts', () => seen.asked === 1)
    confirm('xss_reflected')
    confirm('xss_dom')
    assert.equal(seen.cut, 0)
    confirm('xss_stored')
    assert.equal(seen.cut, 1)
  })

  test('TP twin: a stored round sealed after the finding on the address is still reviewed', async t => {
    const { s, seen, confirm } = await streaming(t)
    confirm('xss_reflected')
    s.seal(await rejected('stored'))
    await until('the review starts', () => seen.asked === 1)
  })

  const isReplaced = (s: Scan) => s.leads()[0]!.supersededByFindingId !== null

  test('TP twin: a row that opens again is reviewed during the scan, and settled at the close', async t => {
    const { s, seen, argued, confirm, close } = await streaming(t)
    s.seal(await rejected('reflected'))
    await until('the lead is stored', () => s.leads().length === 1)
    confirm('xss_reflected')
    assert.equal(isReplaced(s), true)
    s.seal(await rejected('stored'))
    await until('the review starts', () => seen.asked === 1)
    assert.equal(isReplaced(s), false)
    assert.deepEqual(
      argued,
      s.leads().map(l => l.id),
    )
    await close()
    assert.equal(s.abstained().length, 1)
    assert.equal(seen.asked, 1, 'the close takes that review')
  })

  test('a row opened again after its early review was cut gets no second one, and the close decides it', async t => {
    const { s, seen, confirm, close } = await streaming(t)
    s.seal(await rejected('stored'))
    await until('the review starts', () => seen.asked === 1)
    confirm('xss_stored')
    assert.deepEqual([seen.cut, isReplaced(s)], [1, true])
    s.seal(await rejected('reflected'))
    await until('the row opens', () => !isReplaced(s))
    await close()
    assert.equal(seen.asked, 1)
    const settled = s.storage
      .eventsAfter(s.runId, 0)
      .filter(e => e.kind === TIER2_JUDGED_EVENT.settled)
    assert.deepEqual(
      settled.map(e => e.detail?.['outcomes']),
      [{ 'source_excluded.unwitnessed_source_only': 1 }],
    )
  })
})
