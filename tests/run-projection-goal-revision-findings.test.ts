// Contract: the run projection places findings per goal revision. A defect confirmed again after the operator
// revises the goal stays in the run UI, and a row left over from the earlier goal is not listed as confirmed.
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { and, desc, eq, inArray, lt, sql } from 'drizzle-orm'
// @ts-expect-error untyped zero-dependency CLI module
import { isReportableFinding } from '../packages/cli/src/fix-prompt.mjs'
import { buildRunModel, buildVerdict, normalizeRunDetail } from '../src/components/run/model.ts'
import type { Detail } from '../src/components/run/model.ts'
import { newProject, newRun, runCommand } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { buildBoundedRunProjection } from '../src/server/app/rpc/run-projection.ts'
import {
  autoAdmitAnchorForOrigin,
  matchesAutoAdmitAnchor,
  rankScopeAssets,
} from '../src/server/discovery/surface/subdomain-discovery.ts'
import * as tables from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://app-a.example.test'
const DEPS = {
  rankScopeAssets,
  autoAdmitAnchorForOrigin,
  matchesAutoAdmitAnchor,
  tables,
  and,
  desc,
  eq,
  inArray,
  lt,
  sql,
}
// Insertion order and id order agree, so row order does not depend on which index SQLite scans.
const FIRST_ID = '00000000-0000-4000-8000-000000000001'
const SECOND_ID = '00000000-0000-4000-8000-000000000002'

function fixture(t: test.TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-proj-goal-rev-'))
  const store = new Store(dir, { ftsMode: 'off' })
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = store.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: 'App A',
      environment: 'public',
      seeds: [ORIGIN],
    }),
  )
  const runId = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Check record ownership',
      capabilityTier: 2,
    }),
  ).id
  store.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
  store.updateRun(runId, { approved: [store.run(runId).candidates[0]!.id], scopeRevision: 1 })

  const confirm = (id: string) => {
    const run = store.run(runId)
    const asset = run.candidates[0]!
    const worker = store.makeWorker(
      run,
      'verification',
      asset,
      'Verifier',
      'Verify record ownership',
    )
    const spec = {
      version: 1,
      kind: 'http_chain',
      origin: ORIGIN,
      title: 'Cross-account record read',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'Ownership differential',
      impact: 'Cross-account data exposure',
      remediation: 'Enforce ownership checks',
      recheckInstructions: 'Replay owner and peer requests',
      assertionsJq: '.status == 200',
      spaCatchallControl: false,
      steps: [
        {
          id: 'p1',
          role: 'probe',
          description: 'Probe',
          request: {
            origin: ORIGIN,
            method: 'GET',
            pathAndQuery: '/api/records/1',
            followRedirects: false,
          },
        },
      ],
    } as unknown as DeclarativeReplaySpec
    const stored = store.createReplaySpec(run, worker, id, spec, [ORIGIN], {
      verifiedInline: true,
      lastVerificationDiff: {
        verdict: 'confirmed',
        controlPassed: true,
        assertionSummary: { observed: 'confirmed', expected: 'confirmed' },
        stepStatuses: [{ id: 'p1', role: 'probe', status: 200, bodyLen: 16 }],
        retriesRemaining: 0,
      },
    })
    const evidence = store.addArtifact(
      run,
      worker,
      'replay',
      'Confirmed replay',
      '{"verdict":"confirmed"}',
    )
    return store.upsertChainFinding(
      run,
      asset.id,
      {
        id,
        origin: ORIGIN,
        title: 'Cross-account record read',
        status: 'confirmed',
        severity: 'high',
        category: 'broken-access-control',
        cwe: 'CWE-639',
        confidence: 'high',
        reason: 'A peer account reads the record.',
        remediation: 'Enforce ownership checks',
        verification: 'Replay confirmed',
        verificationTier: 'runtime_confirmed',
        findingKind: 'multi_step_chain',
        fingerprintHash: 'fp-record-read',
        evidenceIds: [evidence.id],
        scopeRevision: run.scopeRevision,
      },
      stored.id,
      [ORIGIN],
    )
  }
  const revise = () => {
    store.command(
      runCommand.parse({
        requestId: randomUUID(),
        runId,
        action: 'revise',
        goal: 'Check record ownership for peer accounts',
      }),
    )
    assert.equal(store.run(runId).goalRevision, 1)
  }
  const projection = () => buildBoundedRunProjection(store, runId, DEPS)
  return { confirm, revise, projection }
}

type Projection = ReturnType<ReturnType<typeof fixture>['projection']>
const cliListed = (p: Projection) => p.findings.filter(f => isReportableFinding(f)).map(f => f.id)
// Same composition as the run page: the verdict is built from the model's current findings.
const uiVerdict = (p: Projection) => {
  const detail = normalizeRunDetail(p as unknown as Detail)
  return buildVerdict(detail, buildRunModel(detail).findings, false)
}

test('control: a chain finding confirmed under the current goal is listed once by the CLI and the run UI', t => {
  const { confirm, projection } = fixture(t)
  confirm(FIRST_ID)
  const p = projection()
  assert.deepEqual(cliListed(p), [FIRST_ID])
  assert.equal(uiVerdict(p).confirmed, 1)
})

test('a defect confirmed again after a goal revision stays in the run UI headline', t => {
  const { confirm, revise, projection } = fixture(t)
  confirm(FIRST_ID)
  revise()
  confirm(SECOND_ID)
  const p = projection()
  assert.deepEqual(
    p.findings.map(f => [f.id, f.goalRevision]),
    [
      [FIRST_ID, 0],
      [SECOND_ID, 1],
    ],
    'one row per goal revision',
  )
  assert.equal(
    uiVerdict(p).confirmed,
    1,
    'run UI counts the finding confirmed under the current goal',
  )
})

test('a defect confirmed again after a goal revision is listed under its current row', t => {
  const { confirm, revise, projection } = fixture(t)
  confirm(FIRST_ID)
  revise()
  confirm(SECOND_ID)
  assert.deepEqual(
    cliListed(projection()),
    [SECOND_ID],
    'CLI and MCP list the current-revision row',
  )
})

test('a finding from an earlier goal revision is not listed as confirmed by the CLI', t => {
  const { confirm, revise, projection } = fixture(t)
  confirm(FIRST_ID)
  revise()
  const p = projection()
  assert.equal(uiVerdict(p).confirmed, 0, 'run UI leaves the earlier-goal row out')
  assert.deepEqual(cliListed(p), [], 'CLI and MCP agree with the run UI')
})
