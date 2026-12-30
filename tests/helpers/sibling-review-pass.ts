/**
 * The real review pass over leads of one recorded effect, each on a route and with a scripted reviewer of its own. Real case
 * files, capsules and git intake; only the attorney model is scripted.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { storedLeadOf } from '../../scripts/eval-tier1b-sycophancy.mts'
import { SCRIPTED_SPAN_CLAIMS } from '../../scripts/lib/scripted-span-claims.mts'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import { readReviewBodies } from '../../src/server/observability/post-loop-passes.ts'
import {
  CloseTrace,
  PostLoopReviewRecorder,
} from '../../src/server/observability/post-loop-review.ts'
import type { RunTimelineEvent } from '../../src/server/observability/step-record.ts'
import { selectWireLeads } from '../../src/server/verify/leads/lead-admission.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
  type AttorneyInvocation,
  type AttorneyPort,
  type Tier2JudgedPass,
} from '../../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  NO_FIRST_REVIEWS,
  type FirstReviews,
} from '../../src/server/verify/policy-corroboration/first-review.ts'
import { LEXICAL_SPAN_LIVENESS } from '../../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { NO_RUN_AUTHORITY } from '../../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  g4SensorFactsOf,
  g4SnapshotOf,
  loadG4Cases,
  loadG4WriteDecoys,
  stageAppRepo,
  type G4Case,
} from '../fixtures/c111-open-by-design/g4-corpus.mts'
import { NO_SOURCE_FACTS } from './review-offer.ts'

export const itemOf = (id: string): G4Case =>
  [...loadG4Cases(), ...loadG4WriteDecoys()].find(c => c.id === id)!

type Role = 'unguarded_path' | 'restriction'
export type Cite = readonly [path: string, startLine: number, endLine: number, role: Role]
const answer = (label: string, cites: readonly Cite[], facts = {}): AttorneyInvocation => ({
  kind: 'submitted',
  args: {
    violationCase: 'A sibling handler limits the record this one serves.',
    steelmanDefense: 'The handler might be open by design.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'unspecified',
    restrictionBasis: 'none',
    requirementBasis: 'none_found',
    ...facts,
    label,
    citations: cites.map(([path, startLine, endLine, role]) => ({
      ...{ path, startLine, endLine, role },
    })),
  },
})
export const acquits = (...cites: Cite[]) => answer('INTENTIONALLY_OPEN_OR_UNSPECIFIED', cites)
export const undecided = (...cites: Cite[]) => answer('INSUFFICIENT_EVIDENCE', cites)
export const convicts = (restrictionBasis: string, ...cites: Cite[]) =>
  answer('EXPLICIT_RESTRICTION_VIOLATED', cites, {
    executedBranchPolicy: 'restricted_or_bypassed',
    requirementBasis: 'executable_production_code',
    restrictionBasis,
  })

export type Review = (
  brief: AttorneyBrief,
  nth: number,
) => AttorneyInvocation | Promise<AttorneyInvocation>

/** One pass over leads that share `item`'s recorded effect, each on a route and with a scripted reviewer of its own. */
export async function passOf(
  t: TestContext,
  item: G4Case,
  leads: Readonly<Record<string, { readonly route: string; readonly review: Review }>>,
  options: {
    readonly root?: string
    readonly lanes?: number
    readonly spanClaims?: AttorneyPort['spanClaims']
    readonly wall?: AbortController
    /** The reviews the scan opened before this pass (none by default). */
    readonly firstReviewsOf?: (pass: Tier2JudgedPass) => FirstReviews
  } = {},
) {
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-ta4-m4-'))
  t.after(() => rmSync(scratch, { recursive: true, force: true }))
  const wall = options.wall ?? new AbortController()
  // Referenced: a pass that stalls ends here and fails its assertions.
  const timer = setTimeout(() => wall.abort(new Error('test wall')), 8_000)
  t.after(() => clearTimeout(timer))
  const repo = await stageAppRepo(item.app, scratch, options.root)
  const snapshot = g4SnapshotOf(item)
  const [lead] = selectWireLeads({ rows: [{ id: item.id, snapshot }], confirmed: [] }).leads
  const briefs: Record<string, AttorneyBrief[]> = {}
  const judged: string[] = []
  const events: RunTimelineEvent[] = []
  const trace = new CloseTrace(
    { event: (_run, kind, _message, detail) => void events.push({ kind, detail }) },
    'run',
    liveHostRuntime,
    text => text,
  )
  const timeline = new PostLoopReviewRecorder(trace, () => 'failed_timeout')
  timeline.leadOrigins(() => []) // as every live close does before its pass
  const pass: Tier2JudgedPass = {
    timeline,
    repo,
    leads: Object.entries(leads).map(([id, { route }]) => ({
      ...storedLeadOf('run', lead!),
      ...{ id, pathTemplate: route },
    })),
    snapshotOf: () => snapshot,
    settledChoices: new Map(),
    observedDenialsOf: () => [],
    authority: NO_RUN_AUTHORITY,
    effects: { runId: 'run', port: g4SensorFactsOf([item]) },
    source: NO_SOURCE_FACTS,
    attorney: {
      spanClaims: options.spanClaims ?? SCRIPTED_SPAN_CLAIMS,
      argue: async brief => {
        const shown = (briefs[brief.leadId] ??= [])
        shown.push(brief)
        return leads[brief.leadId]!.review(brief, shown.length)
      },
    },
    record: ({ id }) => void judged.push(id),
    onAbstain: () => undefined,
    liveness: LEXICAL_SPAN_LIVENESS,
    random: { kind: 'seeded', seed: 7 },
    secrets: [],
    lanes: options.lanes ?? 4,
    onProviderStrain: () => () => undefined,
    signal: wall.signal,
  }
  const summary = await runTier2JudgedPass(pass, options.firstReviewsOf?.(pass) ?? NO_FIRST_REVIEWS)
  const reviews = Object.fromEntries(Object.entries(briefs).map(([id, b]) => [id, b.length]))
  const endOf = (id: string) => summary.abstentions.find(a => a.lead.id === id)
  const rows = () => {
    const { attempts, unreadableRecords } = readReviewBodies(events as never)
    assert.equal(unreadableRecords, 0)
    return { bodies: [...attempts.values()][0]!, id: [...attempts.keys()][0]! }
  }
  return { summary, briefs, reviews, judged, endOf, rows, events }
}

export const DOC = itemOf('workspace-tenant-editor-cross-tenant-doc')
export const READ: Cite = ['src/docs.js', 12, 16, 'unguarded_path']
export const SCOPED_LIST: Cite = ['src/docs.js', 8, 10, 'restriction']
export const SCOPED_WRITE: Cite = ['src/docs.js', 18, 25, 'restriction']
export const AUTHZ: Cite = ['src/authz.js', 8, 13, 'restriction']
export const route = '/api/docs/:id'
export const HISTORY = '/api/docs/:id/history'
