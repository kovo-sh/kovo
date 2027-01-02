/**
 * A confirmed script closes the review lead of its page only when both scripts came in the same way (no Chromium, no
 * model). Every round is the real `CodingProveHost`, saved by the live KIS taps; the run session, its `FindingSink`, the
 * store, the lead selector and the streaming review are the real ones, and only the reviewer is scripted.
 *   - a finding on a script in the address leaves the stored-script lead of that page open, selected, stored and reviewed;
 *   - a finding on a script that came in the same way closes it, live and after a resume.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { createStreamingTier2Coordinator } from '../src/server/orchestration/streaming-tier2-coordinator.ts'
import {
  kernelCustodyReceiptRow,
  buildConfirmedProbeReplaySpec,
} from '../src/server/verify/confirmed-finding-copy.ts'
import type { ConfirmedOutcome } from '../src/server/verify/finding-sink.ts'
import {
  createConfirmedOperationLedger,
  selectWireLeads,
  type LedgerOperation,
} from '../src/server/verify/leads/lead-admission.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { closeScan } from './helpers/close-scan.ts'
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

describe('the early review', () => {
  async function until(what: string, ready: () => boolean): Promise<void> {
    const deadline = performance.now() + 10_000
    while (!ready()) {
      assert.ok(performance.now() < deadline, `never happened: ${what}`)
      await new Promise(resolve => setTimeout(resolve, 5))
    }
  }

  /** A scan that streams its reviews; each stays open until it is cut. */
  async function streaming(t: TestContext) {
    const s = await closeScan(t)
    const session = s.open('ahead', undefined, { backend: backendOf(() => ''), profiles: [] })
    const seen = { asked: 0, cut: 0 }
    const stream = createStreamingTier2Coordinator(
      session,
      scripted((_brief, signal) => {
        seen.asked += 1
        return new Promise(resolve =>
          signal.addEventListener('abort', () => {
            seen.cut += 1
            resolve(CONVICTS)
          }),
        )
      }),
    )
    t.after(() => stream.dispose())
    stream.start()
    const confirm = (vulnClass: string): void => {
      session.findingSink.confirm(pageFinding(vulnClass))
      stream.onConfirmedOperation()
    }
    return { s, seen, confirm }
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
})
