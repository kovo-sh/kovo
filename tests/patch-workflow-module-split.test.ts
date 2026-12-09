/**
 * Author / static-gate / repair-loop / Gate-6 / baseline stage split of `patch-workflow.ts`: the facade
 * re-exports the moved stages by identity and binds its ratchet-pinned helpers (focused context, baseline
 * caller ranking, per-run trial lock) into the host port; the moved Gate-6 orchestration still serializes
 * per run, fails closed, and restores the lab workspace.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { LabRunner } from '../src/server/lab-runner.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import * as facade from '../src/server/remediation/patch-workflow.ts'
import type { PatchLabRetestContext } from '../src/server/remediation/patch-workflow.ts'
import * as author from '../src/server/remediation/patch-workflow-author.ts'
import * as gate6 from '../src/server/remediation/patch-workflow-gate6.ts'
import * as repairLoop from '../src/server/remediation/patch-workflow-repair-loop.ts'
import * as staticGates from '../src/server/remediation/patch-workflow-static-gates.ts'
import { patchWorkflowHost } from '../src/server/remediation/patch-workflow-types.ts'

const ORIGIN = 'http://127.0.0.1:4555'
const VULN_CODE =
  'export function downloadExport(ownerTenant: string, callerTenant: string) {\n  return { ok: true, ownerTenant }\n}\n'

function makeTempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), `kovo-pw-split-${prefix}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function makeGrant(canRead = true): Grant {
  return {
    origin: ORIGIN,
    tier: 2,
    allowLocalLab: true,
    canRead: (o: string) => canRead && o === ORIGIN,
    audit: () => {},
  } as unknown as Grant
}

const stubBackend: WorkerBackend = {
  async run() {
    return {
      exitCode: 0,
      stdout: 'syntax-ok\n',
      stderr: '',
      outputs: {},
      durationMs: 1,
      timedOut: false,
    }
  },
  async openSession() {
    throw new Error('unused')
  },
} as unknown as WorkerBackend

const finding = {
  id: 'finding-split',
  origin: ORIGIN,
  title: 'Missing tenant check',
  cwe: 'CWE-639',
  category: 'broken-access-control',
  severity: 'high',
  status: 'confirmed',
  reason: 'Missing check.',
  remediation: 'Add check.',
  evidenceIds: [],
  scopeRevision: 1,
  codeLocations: [{ repo: 'svc', file: 'src/export.ts', startLine: 2, endLine: 2 }],
} as unknown as Finding & {
  codeLocations: Array<{ repo: string; file: string; startLine: number; endLine: number }>
}

const candidatePatch = {
  fixBefore: '  return { ok: true, ownerTenant }',
  fixAfter:
    '  if (ownerTenant !== callerTenant) return { ok: false, error: "forbidden" }\n  return { ok: true, ownerTenant }',
  codeLocations: [{ repo: 'svc', file: 'src/export.ts', startLine: 2, endLine: 2 }],
  rationale: 'Add tenant check.',
}

function makeRepos(t: { after: (fn: () => void) => void }) {
  const reposDir = makeTempDir(t, 'repos')
  const liveDir = makeTempDir(t, 'live')
  mkdirSync(join(reposDir, 'svc', 'src'), { recursive: true })
  mkdirSync(join(liveDir, 'src'), { recursive: true })
  writeFileSync(join(reposDir, 'svc', 'src/export.ts'), VULN_CODE)
  writeFileSync(join(liveDir, 'src/export.ts'), VULN_CODE)
  return { reposDir, liveDir }
}

function httpChainSpec(controlPath: string): DeclarativeReplaySpec {
  return {
    version: 1,
    kind: 'http_chain',
    origin: ORIGIN,
    title: 'Cross-tenant export',
    steps: [
      {
        id: 'c1',
        role: 'control',
        request: { origin: ORIGIN, method: 'GET', pathAndQuery: controlPath, persona: 'alice' },
      },
      {
        id: 'p1',
        role: 'probe',
        request: {
          origin: ORIGIN,
          method: 'GET',
          pathAndQuery: '/api/v1/exports/9',
          persona: 'bob',
        },
      },
    ],
  } as unknown as DeclarativeReplaySpec
}

test('facade re-exports the moved author, static-gate, repair-loop and Gate-6 stages by identity', () => {
  assert.strictEqual(facade.createPatchAuthorSession, author.createPatchAuthorSession)
  assert.strictEqual(facade.evaluatePatchStaticGates, staticGates.evaluatePatchStaticGates)
  assert.strictEqual(facade.generateAndReviewPatch, repairLoop.generateAndReviewPatch)
  assert.strictEqual(facade.deriveGate6EnvelopeTrust, gate6.deriveGate6EnvelopeTrust)
})

test('loading the facade binds its pinned helpers into the host port', () => {
  const port = patchWorkflowHost()
  assert.strictEqual(port.extractFocusedFileContext, facade.extractFocusedFileContext)
  assert.strictEqual(port.synthesizeGate6BaselineCaller, facade.synthesizeGate6BaselineCaller)
  assert.equal(typeof port.withGate6RunLock, 'function')
})

test('host-port Gate-6 lock serializes trials per run and isolates distinct runs', async () => {
  const { withGate6RunLock } = patchWorkflowHost()
  const order: string[] = []
  let releaseFirst!: () => void
  const firstHeld = new Promise<void>(r => (releaseFirst = r))
  const first = withGate6RunLock('run-a', async () => {
    order.push('a1:start')
    await firstHeld
    order.push('a1:end')
  })
  const second = withGate6RunLock('run-a', async () => {
    order.push('a2')
  })
  const other = withGate6RunLock('run-b', async () => {
    order.push('b1')
  })
  await other
  assert.deepEqual(order, ['a1:start', 'b1'])
  releaseFirst()
  await Promise.all([first, second])
  assert.deepEqual(order, ['a1:start', 'b1', 'a1:end', 'a2'])
  await assert.rejects(
    withGate6RunLock('run-a', async () => {
      throw new Error('trial failed')
    }),
    /trial failed/,
  )
  assert.equal(await withGate6RunLock('run-a', async () => 'next'), 'next')
})

test('baseline synthesis composes recipe and spec control candidates from the split module', () => {
  const recipeSpec = {
    ...httpChainSpec('/api/v1/org/directory'),
    recipe: {
      recipeId: 'access_boundary',
      args: {
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/v1/items/1',
        owner: { handle: 'alice' },
        headers: { Authorization: 'Bearer redact-me', 'x-tenant': 'acme' },
      },
    },
  } as unknown as DeclarativeReplaySpec
  assert.deepEqual(
    facade.synthesizeGate6BaselineCaller({ replaySpec: recipeSpec, grant: makeGrant() }),
    {
      caller: {
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/v1/items/1',
        persona: 'alice',
        headers: { 'x-tenant': 'acme' },
      },
      expectStatus: [200, 201, 202, 204],
      source: 'recipe_control',
    },
  )

  const specOnly = facade.synthesizeGate6BaselineCaller({
    replaySpec: httpChainSpec('/api/v1/org/directory'),
    grant: makeGrant(),
  })
  assert.equal(specOnly?.source, 'spec_control')
  assert.equal(specOnly?.caller.pathAndQuery, '/api/v1/org/directory')

  assert.equal(
    facade.synthesizeGate6BaselineCaller({
      replaySpec: httpChainSpec('relative/path'),
      grant: makeGrant(),
    }),
    null,
  )
  assert.equal(
    facade.synthesizeGate6BaselineCaller({
      replaySpec: httpChainSpec('/api/v1/org/directory'),
      grant: makeGrant(false),
    }),
    null,
  )
})

test('moved Gate-6 orchestration skips the lab when the host static gates reject', async t => {
  const { reposDir } = makeRepos(t)
  let rebuilds = 0
  const res = await facade.generateAndReviewPatch({
    registryPolicy: 'allow_public',
    runId: 'run-split-rejected',
    finding,
    repo: 'svc',
    reposDir,
    backend: stubBackend,
    // Gate 3 fails on host facts: an inventoried sibling route the diff does not cover.
    candidatePatch: {
      ...candidatePatch,
      coverageInventory: [
        {
          file: 'src/export.ts',
          line: 2,
          symbol: 'downloadExport',
          role: 'primary_sink',
          coveredByPatch: true,
          notes: '',
        },
        {
          file: 'src/bulk.ts',
          line: 4,
          symbol: 'bulkExport',
          role: 'sibling_route',
          coveredByPatch: false,
          notes: '',
        },
      ],
    },
    labRetest: {
      runId: 'run-split-rejected',
      labRunner: { rebuildWithPatch: async () => void (rebuilds += 1) } as unknown as LabRunner,
      replaySpec: httpChainSpec('/api/v1/org/directory'),
      grant: makeGrant(),
    } as unknown as PatchLabRetestContext,
  })
  assert.equal(res.status, 'rejected')
  assert.equal(rebuilds, 0)
  assert.equal(
    res.gates[5]?.detail,
    'Dynamic retest skipped because static gate status was "rejected".',
  )
  assert.equal(res.gates[2]?.passed, false)
  assert.equal(res.dynamicRetestVerdict, 'skipped')
})

test('moved Gate-6 orchestration fails closed on a lab rebuild error and restores the workspace', async t => {
  const { reposDir, liveDir } = makeRepos(t)
  const lr = {
    runId: 'run-split-rebuild-error',
    sanitizedRepoDir: liveDir,
    labRunner: {
      rebuildWithPatch: async () => {
        throw new Error('lab rebuild unavailable')
      },
    } as unknown as LabRunner,
    replaySpec: httpChainSpec('/api/v1/org/directory'),
    grant: makeGrant(),
  } as unknown as PatchLabRetestContext
  const res = await facade.generateAndReviewPatch({
    registryPolicy: 'allow_public',
    runId: lr.runId,
    finding,
    repo: 'svc',
    reposDir,
    backend: stubBackend,
    candidatePatch,
    labRetest: lr,
  })
  assert.equal(res.status, 'withheld')
  assert.equal(res.dynamicRetestVerdict, 'skipped')
  assert.equal(res.dynamicRetestSummary, 'Dynamic fix retest failed: lab rebuild unavailable')
  assert.deepEqual(res.gates[5], {
    gate: 6,
    name: 'dynamic_retest',
    passed: false,
    detail: 'Dynamic fix retest failed: lab rebuild unavailable',
  })
  assert.ok(
    res.reviewNotes.endsWith(
      '\nGate 6 (dynamic_retest): FAIL — Dynamic fix retest failed: lab rebuild unavailable',
    ),
  )
  assert.equal(readFileSync(join(liveDir, 'src/export.ts'), 'utf8'), VULN_CODE)
  assert.equal(
    await patchWorkflowHost().withGate6RunLock(lr.runId, async () => 'released'),
    'released',
  )
})

test('baseline ranking never replays the spec-attested probe persona as the benign caller', () => {
  const exchange = (id: string, personaHandle: string | null) => ({
    id,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/v1/exports/9',
    status: 200,
    personaHandle,
  })
  // Probe exchange cited first: before the fix it out-ranked (tied, first wins) the owner's own read.
  const exchanges = new Map([
    ['ex-probe', exchange('ex-probe', 'bob')],
    ['ex-owner', exchange('ex-owner', 'alice')],
    ['ex-anon', exchange('ex-anon', null)],
  ])
  const storage = {
    agentProofForFinding: () => null,
    getExchange: (_runId: string, id: string) => exchanges.get(id),
    searchExchanges: () => [],
  }
  const pick = (ids: string[]) =>
    facade.synthesizeGate6BaselineCaller({
      replaySpec: httpChainSpec('relative/path'),
      finding: {
        ...finding,
        endpoint: '/api/v1/exports/9',
        exchangeIds: ids,
      } as unknown as Finding,
      storage: storage as unknown as NonNullable<
        Parameters<typeof facade.synthesizeGate6BaselineCaller>[0]['storage']
      >,
      runId: 'run-baseline-roles',
      grant: makeGrant(),
    })
  const owner = pick(['ex-probe', 'ex-owner', 'ex-anon'])
  assert.equal(owner?.source, 'receipt_exchange')
  assert.equal(owner?.caller.persona, 'alice')
  // Only the probe persona's exchange was cited: it is excluded, never chosen as the baseline.
  assert.equal(pick(['ex-probe']), null)
  assert.equal(pick(['ex-probe', 'ex-anon'])?.caller.persona, undefined)
})
