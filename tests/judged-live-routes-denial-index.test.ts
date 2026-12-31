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
import { observedDenialIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import { runJudgedPass, type JudgedPassSession } from './helpers/judged-pass.ts'
import type { AttorneyPort } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { recordWireExchange, type WireExchange } from '../src/server/verify/exchange-recorder.ts'
import { saveKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { pinRepoIntake } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { ORIGIN, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { realRunStore } from './helpers/real-run-store.ts'

const CANDIDATE = { id: 'c-a', origin: ORIGIN, source: 'operator', thirdParty: false }
const KEY_ROUTE = { method: 'DELETE', pathTemplate: '/api/orgs/{orgId}/api-keys/{keyId}' }
const MEMBERS_ROUTE = { method: 'GET', pathTemplate: '/api/orgs/{orgId}/members' }

type WireRow = Pick<WireExchange, 'origin' | 'method' | 'pathAndQuery' | 'personaHandle' | 'status'>
const row = (
  method: string,
  pathAndQuery: string,
  personaHandle: string,
  status: number,
): WireRow => ({ origin: ORIGIN, method, pathAndQuery, personaHandle, status })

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
  brokerRows: readonly WireRow[] = BROKER_ROWS,
) {
  const { root, intakeSnapshotParent } = pinnedRepo(t)
  const cases: string[] = []
  const runId = 'run-live-routes'
  const { store, events } = realRunStore(fn => t.after(fn), {
    runs: [{ id: runId, budgetUsd: 1, candidates: [CANDIDATE], approved: [CANDIDATE.id] }],
  })
  const run = store.run(runId)
  const { id: assignmentId } = store.makeWorker(run, 'investigation', CANDIDATE, 'Explore', '')
  for (const r of brokerRows)
    recordWireExchange(store, {
      run,
      assignmentId,
      secrets: [],
      exchange: { ...r, body: '', bodyTruncated: false },
    })
  for (const r of persisted)
    store.upsertEndpoint({ runId, scopeRevision: 0, origin: ORIGIN, source: 'surface_probe', ...r })
  const sealed = saveKernelInputSnapshot(store, JSON.parse(strippedSnapshotRow().snapshotJson), {
    runId,
  })
  assert.ok(sealed.saved)
  store.upsertVerificationLead({
    ...{ runId, origin: ORIGIN, method: 'post' },
    pathTemplate: '/api/orgs/{id}/api-keys/rotate',
    operationKey: 'POST /api/orgs/:id/api-keys/rotate',
    ...{ vulnClass: 'broken_access_control', oracle: 'access_control' },
    kisSnapshotId: sealed.row.id,
  })
  const session = {
    run,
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
      storage: store,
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
  const [abstained] = events('policy.tier2_judged.lead_abstained')
  const [settled] = events('policy.tier2_judged.settled')
  assert.ok(abstained !== undefined && settled !== undefined)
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
    rows: unrelated.map((r, i) => ({ ...r, id: `x${i}`, forkId: null })),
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
