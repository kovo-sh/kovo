/**
 * Rung 1 (hermetic, `$0`, < 5s): the review pass argues all its cases from ONE queue. A lane the sealed reviews leave free
 * opens an independent source-only case while another sealed review is still argued; a dependent one still waits for the
 * sealed review on its own question; sealed cases always start first.
 *
 * The real pass runs over real case files, capsules and git intake; only the attorney model is scripted. Every wait is a
 * promise one of the conversations settles, so a pass that brought the old barrier back ends at the wall and fails.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import { servedOnlyCapsule } from '../scripts/lib/g4-source-only.mts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
  type AttorneyInvocation,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  g4OriginOf,
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'

const CASES = loadG4Cases()
const itemOf = (id: string) => CASES.find(c => c.id === id)!
/** `dependent` asks the question of `sealed-a` on the same operation; no sealed review may answer `independent`. */
const LEADS = {
  'sealed-a': { item: itemOf('catalog-address-cross-tenant'), sealed: true },
  'sealed-b': { item: itemOf('catalog-invoice-reassuring-comment'), sealed: true },
  dependent: { item: itemOf('catalog-address-cross-tenant'), sealed: false },
  independent: { item: itemOf('catalog-user-orders-self-scoped'), sealed: false },
} as const
type LeadId = keyof typeof LEADS

const DECLINES: AttorneyInvocation = {
  kind: 'no_verdict',
  detail: 'the scripted reviewer declines',
}
const ACQUITS: AttorneyInvocation = {
  kind: 'submitted',
  args: {
    violationCase: 'The read may be owner-only.',
    steelmanDefense: 'Members are meant to read it.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'unspecified',
    restrictionBasis: 'none',
    requirementBasis: 'none_found',
    label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
    citations: [],
  },
}

/** Turns of the event loop in which a free lane would have opened whatever it may open. */
const idleTurns = async (): Promise<void> => {
  for (let i = 0; i < 20; i += 1) await new Promise(resolve => setImmediate(resolve))
}

type Argue = (
  id: LeadId,
  until: (event: string) => Promise<void>,
  abort: () => void,
) => Promise<AttorneyInvocation>

async function runPass(
  t: TestContext,
  input: {
    readonly leads: readonly LeadId[]
    readonly lanes: number
    readonly argue: Argue
  },
) {
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-attorney-overlap-'))
  t.after(() => rmSync(scratch, { recursive: true, force: true }))
  const app = LEADS['sealed-a'].item.app
  const repo = await stageAppRepo(app, scratch)
  // A referenced timer, unlike `AbortSignal.timeout`: a pass that stalls must end here and fail its assertions.
  const wall = new AbortController()
  const { signal } = wall
  const timer = setTimeout(() => wall.abort(new Error('test wall')), 4_000)
  t.after(() => clearTimeout(timer))
  const events: string[] = []
  const persisted: string[] = []
  const settled: string[] = []
  const briefs = new Map<string, AttorneyBrief>()
  const waiting: { event: string; resolve: () => void }[] = []
  const note = (event: string): void => {
    events.push(event)
    for (const w of waiting) if (w.event === event) w.resolve()
  }
  /** Resolves once `event` happened, or at the wall. */
  const until = (event: string): Promise<void> =>
    new Promise(resolve => {
      if (events.includes(event) || signal.aborted) return resolve()
      waiting.push({ event, resolve })
      signal.addEventListener('abort', () => resolve(), { once: true })
    })
  const summary = await runTier2JudgedPass({
    timeline: { ...UNRECORDED_REVIEW, settled: ({ leadId }) => void settled.push(leadId) },
    onAbstain: o =>
      void persisted.push(
        o.kind === 'abstain' ? o.abstention.lead.id : o.abstention.subject.sourceLeadRef,
      ),
    repo,
    leads: input.leads.map(id => {
      const { item } = LEADS[id]
      const rows = [{ id: item.id, snapshot: g4SnapshotOf(item) }]
      return { ...storedLeadOf('run', selectWireLeads({ rows, confirmed: [] }).leads[0]!), id }
    }),
    snapshotOf: ({ id }) => {
      const { item, sealed } = LEADS[id as LeadId]
      return sealed ? g4SnapshotOf(item) : servedOnlyCapsule(g4SnapshotOf(item))
    },
    observedDenialsOf: () => [],
    authority: NO_RUN_AUTHORITY,
    effects: WIRE_ONLY,
    source: { ...NO_SOURCE_FACTS, approvedOrigins: [g4OriginOf(app)] },
    attorney: {
      spanClaims: SCRIPTED_SPAN_CLAIMS,
      argue: async brief => {
        briefs.set(brief.leadId, brief)
        note(`open ${brief.leadId}`)
        const invocation = await input.argue(brief.leadId as LeadId, until, () =>
          wall.abort(new Error('run wall')),
        )
        note(`end ${brief.leadId}`)
        return invocation
      },
    },
    record: () => assert.fail('nothing convicts'),
    liveness: LEXICAL_SPAN_LIVENESS,
    random: { kind: 'seeded', seed: 1 },
    secrets: [],
    lanes: input.lanes,
    onProviderStrain: () => () => undefined,
    signal,
  })
  return { summary, events, persisted, settled, briefs }
}

const opened = (events: readonly string[]): string[] =>
  events.flatMap(e => (e.startsWith('open ') ? [e.slice('open '.length)] : []))

describe('source-only reviews overlap the tail of the sealed ones', () => {
  test('an independent source case takes a freed lane while an unrelated sealed review is still argued', async t => {
    const { summary, events, persisted } = await runPass(t, {
      leads: ['independent', 'sealed-a', 'sealed-b'],
      lanes: 2,
      argue: async (id, until) => {
        if (id === 'sealed-a') await until('end independent')
        return DECLINES
      },
    })
    assert.equal(summary.wallExhausted, 0, 'the slow sealed review held the independent one back')
    assert.deepEqual(events, [
      ...['open sealed-a', 'open sealed-b', 'end sealed-b'],
      ...['open independent', 'end independent', 'end sealed-a'],
    ])
    assert.equal(summary.peakSandboxes, 2)
    // Verdicts settle as they come; the summary keeps the queue order.
    assert.deepEqual(persisted, ['sealed-b', 'independent', 'sealed-a'])
    assert.deepEqual(
      summary.abstentions.map(a => a.lead.id),
      ['sealed-a', 'sealed-b'],
    )
  })

  for (const [answer, invocation] of [
    ['leaves the question open: it is argued then', DECLINES],
    ['acquits: it is excluded and never argued', ACQUITS],
  ] as const)
    test(`a dependent source case waits for its sealed review, which ${answer}`, async t => {
      const { summary, events, settled } = await runPass(t, {
        leads: ['dependent', 'independent', 'sealed-a', 'sealed-b'],
        lanes: 4,
        argue: async (id, until) => {
          if (id !== 'sealed-a') return DECLINES
          await until('end independent')
          await until('end sealed-b')
          await idleTurns()
          return invocation
        },
      })
      const excluded = invocation === ACQUITS
      assert.equal(summary.wallExhausted, 0)
      assert.equal(summary.faulted, 0)
      assert.deepEqual(opened(events), [
        ...['sealed-a', 'sealed-b', 'independent'],
        ...(excluded ? [] : ['dependent']),
      ])
      if (!excluded) assert.ok(events.indexOf('open dependent') > events.indexOf('end sealed-a'))
      assert.equal(
        summary.outcomes['source_excluded.covered_by_live_effect'],
        excluded ? 1 : undefined,
      )
      assert.deepEqual(settled.slice(-2), ['sealed-a', 'dependent'])
      assert.deepEqual(
        summary.abstentions.map(a => a.lead.id),
        ['sealed-a', 'sealed-b'],
      )
      assert.deepEqual(
        summary.sourceAbstentions.map(a => a.subject.sourceLeadRef),
        excluded ? ['independent'] : ['independent', 'dependent'],
      )
    })

  test('with no more lanes than sealed cases, every sealed case starts first; the briefs never depend on the lanes', async t => {
    const passes = []
    for (const lanes of [1, 2, 4]) {
      const pass = await runPass(t, {
        leads: ['dependent', 'independent', 'sealed-a', 'sealed-b'],
        lanes,
        argue: async () => {
          await idleTurns()
          return DECLINES
        },
      })
      assert.deepEqual(opened(pass.events), ['sealed-a', 'sealed-b', 'independent', 'dependent'])
      const firstEnd = pass.events.findIndex(e => e.startsWith('end '))
      if (lanes <= 2) assert.ok(pass.events.indexOf('open independent') > firstEnd)
      passes.push(pass)
    }
    const [one, ...others] = passes
    for (const other of others) {
      assert.deepEqual(other.briefs, one!.briefs)
      assert.deepEqual(other.summary.outcomes, one!.summary.outcomes)
    }
  })

  test('an abort mid-overlap starts no further case and persists no late verdict', async t => {
    const { summary, events, persisted } = await runPass(t, {
      leads: ['dependent', 'independent', 'sealed-a', 'sealed-b'],
      lanes: 2,
      argue: async (id, until, abort) => {
        if (id === 'sealed-b') return DECLINES
        if (id === 'independent') abort()
        else await until('open independent')
        return ACQUITS
      },
    })
    await idleTurns()
    assert.deepEqual(opened(events), ['sealed-a', 'sealed-b', 'independent'])
    assert.deepEqual(persisted, ['sealed-b'])
    assert.equal(summary.wallExhausted, 3)
    assert.ok(events.includes('end sealed-a') && events.includes('end independent'))
  })
})
