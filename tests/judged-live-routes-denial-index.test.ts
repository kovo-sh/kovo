/**
 * Rung-1 (<5s, no network, no LLM): the Tier 2 observed-denial index joins broker rows against the routes persisted
 * DURING the run, not only the session-open snapshot.
 *   1. a session opened with zero Phase-0 routes, whose route + lower-privilege refusal are persisted later (live
 *      surface probing), indexes the refusal and surfaces it in the judged case file (`observedDenialCount` > 0);
 *   2. clean control: the same broker rows with no persisted route index nothing (`observedDenialCount: 0`, visible);
 *   3. session-open Phase-0 catalog routes are kept beside the live-discovered ones;
 *   4. the recorded count is what the case file shows, never an indexed refusal of an object the probe did not name.
 */
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { BrokerExchangeOriginLike } from '../src/server/core/dedup/origin-policy.ts'
import { observedDenialIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import { runJudgedPass, type JudgedPassSession } from './helpers/judged-pass.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import type { AttorneyPort } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { pinRepoIntake } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { ORIGIN, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { bodylessExchange } from './helpers/run-wire-summaries.ts'

const KEY_ROUTE = { method: 'DELETE', pathTemplate: '/api/orgs/{orgId}/api-keys/{keyId}' }
const MEMBERS_ROUTE = { method: 'GET', pathTemplate: '/api/orgs/{orgId}/members' }

const row = (
  method: string,
  pathAndQuery: string,
  personaHandle: string,
  status: number,
): BrokerExchangeOriginLike => ({ origin: ORIGIN, method, pathAndQuery, personaHandle, status })

const BROKER_ROWS = [
  row('DELETE', '/api/orgs/org-a/api-keys/k2', 'member_a', 403),
  row('DELETE', '/api/orgs/org-a/api-keys/k2', 'owner_a', 204),
  row('GET', '/api/orgs/org-a/members', 'member_a', 403),
  row('GET', '/api/orgs/org-a/members', 'owner_a', 200),
]

const persona = (privilege: string) => ({
  roleLabel: privilege,
  privilege,
  tenantRef: 'tenant-a',
  secret: `secret-${privilege}`,
})
const PERSONAS = new Map([
  ['owner_a', persona('owner')],
  ['member_a', persona('member')],
  ['viewer_a', persona('viewer')],
])

const gridRoute = (r: { method: string; pathTemplate: string }): GridRoute => ({
  routeKey: `${ORIGIN} ${r.method} ${r.pathTemplate}`,
  origin: ORIGIN,
  method: r.method,
  pathTemplate: r.pathTemplate,
  authSchemes: [],
  isMutation: r.method !== 'GET',
  isAuthInfra: false,
  authoritative: true,
  provenance: 'captured',
})

function pinnedRepo(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-judged-live-routes-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'src'), { recursive: true })
  writeFileSync(join(root, 'src/keys.js'), 'export const rotate = () => 1\n')
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', root, '-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa', ...args],
      {
        stdio: 'ignore',
      },
    )
  git('init', '-q')
  git('add', '.')
  git('commit', '-qm', 'fixture')
  return { root, intakeSnapshotParent: join(dir, 'pins') }
}

/** Run one Judged pass; `persisted` = endpoints stored after session open (live surface probing). */
async function judge(
  t: TestContext,
  sessionRoutes: readonly GridRoute[],
  persisted: readonly { method: string; pathTemplate: string }[],
  brokerRows: readonly BrokerExchangeOriginLike[] = BROKER_ROWS,
) {
  const { root, intakeSnapshotParent } = pinnedRepo(t)
  const snap = strippedSnapshotRow()
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const cases: string[] = []
  const storage = {
    event: (_: string, kind: string, __: string, detail: Record<string, unknown>) =>
      void events.push({ kind, detail }),
    listVerificationLeadsForRun: () => [
      {
        id: 'lead-1',
        origin: ORIGIN,
        method: 'post',
        pathTemplate: '/api/orgs/{id}/api-keys/rotate',
        operationKey: 'POST /api/orgs/:id/api-keys/rotate',
        kisSnapshotId: snap.id,
        evidence: {},
      } as StoredVerificationLead,
    ],
    listKernelInputSnapshots: () => [{ id: snap.id, snapshotJson: snap.snapshotJson }],
    createKisExchangeReader: () => ({ read: () => null, dispose: () => undefined }),
    run: () => ({ budgetUsd: 1, spentUsd: 0 }),
    client: { prepare: () => ({ all: () => [] }) }, // no earlier close recorded an event
    listBoardLeads: () => [],
    listPolicyCorroboratedAssessmentsForRun: () => [],
    listSourceEvidencedFindingsForRun: () => [],
    recordPolicyCorroboratedAssessment: () => undefined,
    findingsRepo: { listRunBrokerOriginRows: () => brokerRows },
    getExchange: bodylessExchange,
    listEndpoints: (_: string, page: { offset: number }) =>
      page.offset > 0
        ? []
        : persisted.map(r => ({
            origin: ORIGIN,
            authRequirement: null,
            source: 'surface_probe',
            ...r,
          })),
    listProjectSpecsFull: () => [],
    sealedEffectFacts: { port: () => ({ kind: 'wire_only' }) },
  }
  const session = {
    run: {
      id: 'run-live-routes',
      projectId: 'p-a',
      candidates: [{ id: 'c-a', origin: ORIGIN }],
      approved: ['c-a'],
    },
    assignment: { id: 'w-tier2' },
    repoDir: root,
    intakeSnapshotParent,
    secrets: [],
    turnSource: 'llm',
    routes: sessionRoutes,
    personas: PERSONAS,
    maxDurationMs: 60_000,
    graph: {
      runtime: liveHostRuntime,
      trace: createSeamTrace(),
      storage,
      signal: new AbortController().signal,
      backend: {},
      profiles: [],
    },
  } as unknown as JudgedPassSession
  const attorney: AttorneyPort = {
    spanClaims: SCRIPTED_SPAN_CLAIMS,
    argue: brief => {
      cases.push(brief.caseFile)
      return Promise.resolve({ kind: 'no_verdict', detail: 'stub abstains' })
    },
  }
  const pending = runJudgedPass(session, () => ({
    kind: 'bound',
    model: 'scripted',
    port: attorney,
    close: async () => undefined,
    spendUsd: () => 0,
  }))
  assert.ok(pending !== null)
  await pending
  const abstained = events.find(e => e.kind === 'policy.tier2_judged.lead_abstained')!
  const settled = events.find(e => e.kind === 'policy.tier2_judged.settled')!
  assert.equal(cases.length, 1)
  return { caseFile: cases[0]!, abstained: abstained.detail, settled: settled.detail }
}

test('1. a route persisted after a zero-route session open indexes its live refusal into the case file', async t => {
  const { caseFile, abstained, settled } = await judge(t, [], [KEY_ROUTE])
  assert.equal(abstained.observedDenialCount, 1)
  assert.equal(settled.observedDenialCount, 1)
  assert.ok(caseFile.includes('observed denials'), 'the live refusal reaches the attorney')
  assert.ok(caseFile.includes(KEY_ROUTE.pathTemplate))
})

test('2. control: no persisted route leaves the index empty, and the empty index is visible', async t => {
  const { caseFile, abstained, settled } = await judge(t, [], [])
  assert.equal(abstained.observedDenialCount, 0)
  assert.equal(settled.observedDenialCount, 0)
  assert.ok(!caseFile.includes('observed denials'))
})

test('3. session-open Phase-0 catalog routes are kept beside the live-discovered ones', async t => {
  const { caseFile, abstained } = await judge(t, [gridRoute(MEMBERS_ROUTE)], [KEY_ROUTE])
  assert.equal(abstained.observedDenialCount, 2)
  assert.ok(caseFile.includes(KEY_ROUTE.pathTemplate))
  assert.ok(caseFile.includes(MEMBERS_ROUTE.pathTemplate))
})

test('4. the count is what the case file shows: an indexed refusal of an unrelated object is not in it', async t => {
  const unrelated = [
    row('DELETE', '/api/orgs/org-z/api-keys/k9', 'member_a', 403),
    row('DELETE', '/api/orgs/org-z/api-keys/k9', 'owner_a', 204),
  ]
  const lead = { origin: ORIGIN, method: 'post', pathTemplate: '/api/orgs/{id}/api-keys/rotate' }
  const routes = [gridRoute(KEY_ROUTE)]
  const indexed = observedDenialIndexOf({
    flips: NO_RUN_AUTHORITY.flips,
    rows: unrelated.map(r => ({ ...r, forkId: null })),
    routes,
    personas: PERSONAS,
  })(lead)
  assert.equal(indexed.length, 1, 'the origin-wide index does hold the unrelated refusal')

  const none = await judge(t, routes, [], unrelated)
  assert.equal(none.abstained.observedDenialCount, 0)
  assert.equal(none.settled.observedDenialCount, 0)
  assert.ok(!none.caseFile.includes('observed denials'))

  const mixed = await judge(t, routes, [], [...unrelated, ...BROKER_ROWS])
  assert.equal(mixed.abstained.observedDenialCount, 1)
  assert.equal(mixed.settled.observedDenialCount, 1)
  assert.ok(mixed.caseFile.includes('observed denials'))
})
