/**
 * Rung-1 (<5s, no network, no LLM): an acquittal is cached on ALL the evidence its reviewer was shown, the observed
 * sibling denials included. A restriction recorded after the acquittal reopens the case on resume (TP twin); a repeat of
 * a shown denial, or a refusal the case file leaves out, never buys another draw (clean twin).
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import { observedDenialIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { runTier2JudgedPass } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  g4OriginOf,
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'

const OPEN_VERDICT = {
  violationCase: 'The handler runs with no check.',
  steelmanDefense: 'Members are meant to call it.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'unspecified',
  restrictionBasis: 'none',
  requirementBasis: 'none_found',
  label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
  citations: [{ path: 'src/docs.js', startLine: 8, endLine: 9, role: 'unguarded_path' }],
}

const item = loadG4Cases().find(c => c.id === 'workspace-tenant-editor-cross-tenant-doc')!
const origin = g4OriginOf(item.app)
const sealed = g4SnapshotOf(item)
const personas = new Map(sealed.personas.map(p => [p.handle, { tenantRef: p.tenantRef }]))
const ROUTES = ['/api/docs/:id', '/api/docs/:id/history', '/api/docs/:id/comments'].map(
  pathTemplate => ({ origin, method: 'GET', pathTemplate }),
)

type Exchange = readonly [personaHandle: string, pathAndQuery: string, status: number]
const ACTOR = 'editor_b'
const OWNER = 'manager_a'
const HISTORY: readonly Exchange[] = [
  [OWNER, '/api/docs/d1/history', 200],
  [ACTOR, '/api/docs/d1/history', 403],
]
const COMMENTS: readonly Exchange[] = [
  [OWNER, '/api/docs/d1/comments', 200],
  [ACTOR, '/api/docs/d1/comments', 403],
]

/** One close per call over the broker rows recorded so far, on a fresh host draw. */
async function closerOf(t: TestContext, snapshot: KernelInputSnapshotV1) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-acquittal-denial-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = await stageAppRepo(item.app, dir)
  const { leads } = selectWireLeads({ rows: [{ id: item.id, snapshot }], confirmed: [] })
  assert.equal(leads.length, 1)
  const lead = { ...storedLeadOf('acquittal', leads[0]!), pathTemplate: item.pathTemplate }
  let seed = 0
  return async (exchanges: readonly Exchange[], acquitted: readonly string[] = []) => {
    const caseFiles: string[] = []
    const rows = exchanges.map(([personaHandle, pathAndQuery, status], i) => ({
      ...{ id: `x${i}`, origin, method: 'GET', personaHandle, pathAndQuery, status },
      ...{ requestBody: null, responseBody: '{}', responseHeaders: {}, forkId: null },
    }))
    const summary = await runTier2JudgedPass({
      timeline: UNRECORDED_REVIEW,
      onAbstain: () => undefined,
      repo,
      leads: [lead],
      snapshotOf: () => snapshot,
      settledChoices: new Map(),
      observedDenialsOf: observedDenialIndexOf({
        flips: NO_RUN_AUTHORITY.flips,
        rows,
        routes: ROUTES,
        personas,
      }),
      source: { ...NO_SOURCE_FACTS, acquitted: new Set(acquitted) },
      attorney: {
        argue: async brief => {
          caseFiles.push(brief.caseFile)
          const addressedDenials = brief.conflictingDenials.map(({ ref }) => ({
            denial: ref,
            permittedBecause: 'Only the sibling route is limited to the owner tenant.',
          }))
          const args = addressedDenials.length === 0 ? {} : { addressedDenials }
          return { kind: 'submitted', args: { ...OPEN_VERDICT, ...args } }
        },
        spanClaims: SCRIPTED_SPAN_CLAIMS,
      },
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      record: () => assert.fail('nothing convicts'),
      liveness: LEXICAL_SPAN_LIVENESS,
      random: { kind: 'seeded', seed: ++seed },
      secrets: [],
      lanes: 1,
      onProviderStrain: () => () => undefined,
      signal: new AbortController().signal,
    })
    const [abstention] = summary.abstentions
    return { summary, caseFile: caseFiles[0] ?? '', key: abstention?.acquittalKey ?? null }
  }
}

/** The same probe, served a body that discloses nothing: a kernel reject no live effect was sealed for. */
const undisclosed: KernelInputSnapshotV1 = {
  ...sealed,
  facts: sealed.facts.map(f =>
    f.exchangeId === sealed.claims.probe ? { ...f, responseBody: '', responseJson: null } : f,
  ),
}

test('an undisclosed read is excluded whatever denial is shown beside it, and leaves no acquittal', async t => {
  const close = await closerOf(t, undisclosed)
  for (const exchanges of [[], HISTORY]) {
    const { summary, key } = await close(exchanges)
    assert.deepEqual(summary.outcomes, { 'source_excluded.unwitnessed_source_only': 1 })
    assert.deepEqual([summary.argued, key], [0, null])
  }
})

test('sealed_effect: only a newly shown denial reopens an acquitted case', async t => {
  const close = await closerOf(t, sealed)
  const first = await close([])
  assert.ok(first.key !== null)
  assert.equal(first.summary.observedDenialCount, 0)
  assert.equal((await close([], [first.key])).summary.argued, 0)

  // TP twin: the actor was refused the probed object on a sibling route after the acquittal.
  const reopened = await close(HISTORY, [first.key])
  assert.equal(reopened.summary.argued, 1)
  assert.equal(reopened.summary.observedDenialCount, 1)
  assert.match(reopened.caseFile, /\/api\/docs\/d1\/history/)
  assert.ok(reopened.key !== null)

  // Clean twin: that denial again (any draw), its repeat, or one the case file never shows.
  const cached = [first.key, reopened.key]
  for (const more of [
    [],
    [[ACTOR, '/api/docs/d1/history?again=1', 401]],
    [
      [OWNER, '/api/docs/d2/history', 200],
      [ACTOR, '/api/docs/d2/history', 403],
    ],
  ] satisfies Exchange[][]) {
    const resumed = await close([...HISTORY, ...more], cached)
    assert.equal(resumed.summary.argued, 0)
    assert.deepEqual(resumed.summary.outcomes, { 'source_excluded.already_acquitted': 1 })
  }

  // A second restriction is new evidence again, whatever order the wire recorded the two in.
  const second = await close([...HISTORY, ...COMMENTS], cached)
  assert.equal(second.summary.argued, 1)
  assert.equal((await close([...COMMENTS, ...HISTORY])).key, second.key)
})
