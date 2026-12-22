/**
 * Gate-6 fail-closed contract: a composite proof that is present but malformed (or unreadable) withholds the
 * proposal instead of silently downgrading to single-spec replay, and the lab rollback runs under the registered
 * rollback ceiling (never the trial's possibly-aborted signal) and quarantines the lab target on desync.
 *
 * Real seams: a real `LabRunner` (scripted Docker exec edge + `127.0.0.1` loopback target, `tests/helpers/
 * scripted-patch-lab.ts`), a real primed `Store`, and a real `RequestBroker` replaying against the loopback lab.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { eq } from 'drizzle-orm'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { PATCH_AUTHOR_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-patch-author.ts'
import '../src/server/remediation/patch-workflow.ts'
import {
  runGate6LabTrial,
  type Gate6State,
} from '../src/server/remediation/patch-workflow-gate6.ts'
import { resolvePersistedCompositeProofForGate6 } from '../src/server/remediation/patch-workflow-persist.ts'
import type {
  PatchAuthorOutput,
  PatchLabRetestContext,
  PatchWorkflowParams,
} from '../src/server/remediation/patch-workflow-types.ts'
import { replaySpecs } from '../src/server/storage/schema.ts'
import type { Store } from '../src/server/store.ts'
import {
  BOOT_CONTAINER,
  startScriptedPatchLab,
  type ScriptedPatchLab,
} from './helpers/scripted-patch-lab.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'

type Cleanup = { after: (fn: () => void | Promise<void>) => void }

const VULN = 'export const allow = (a: string, b: string) => true\n'
const DIFF =
  '--- a/src/guard.ts\n+++ b/src/guard.ts\n@@ -1 +1 @@\n' +
  '-export const allow = (a: string, b: string) => true\n' +
  '+export const allow = (a: string, b: string) => a === b\n'
const finding = { id: 'f-g6', replaySpecId: null } as unknown as Finding

function spec(origin: string): DeclarativeReplaySpec {
  return {
    version: 1,
    kind: 'http_chain',
    origin,
    title: 'cross-tenant read',
    steps: [
      {
        id: 'p1',
        role: 'probe',
        request: { origin, method: 'GET', pathAndQuery: '/api/items/9', persona: 'bob' },
      },
    ],
  } as unknown as DeclarativeReplaySpec
}

function grant(origin: string): Grant {
  return {
    origin,
    tier: 2,
    allowLocalLab: true,
    canRead: o => o === origin,
    audit: () => {},
    personas: new Map([
      [
        'bob',
        {
          id: 'p-bob',
          handle: 'bob',
          roleLabel: 'member (org-b)',
          originAllowlist: [origin],
          authKind: 'bearer',
          headerName: 'Authorization',
          secret: 'Bearer tok-bob',
          canaryMarkers: [],
        },
      ],
    ]),
  }
}

/** A real primed store holding one scoped local-lab run (the lab runs under the same run id). */
function storeRun(t: Cleanup, origin: string) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-g6-fc-store-'))
  const storage = openPrimedStore(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'Gate-6 fail-closed',
    seeds: [origin],
    environment: 'local-lab',
  })
  const run = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Gate-6 fail-closed rollback',
    sourceMode: 'public',
    capabilityTier: 2,
    budgetUsd: 5,
    budgetRequests: 50,
    maxRpsPerOrigin: 10,
    workerConcurrency: 1,
    workerMaxTurns: 5,
  })
  storage.command({ requestId: randomUUID(), runId: run.id, action: 'discover', consent: true })
  const asset = storage.run(run.id).candidates[0]!
  storage.command({
    requestId: randomUUID(),
    runId: run.id,
    action: 'scope',
    expectedScopeRevision: 0,
    assetIds: [asset.id],
    consent: true,
    capabilityTier: 2,
  })
  const hydrated = storage.run(run.id)
  const worker = storage.makeWorker(hydrated, 'investigation', asset, 'Probe', 'Gate-6 worker')
  return { storage, run: hydrated, worker }
}

interface Trial {
  lab: ScriptedPatchLab
  storage: Store
  lr: PatchLabRetestContext
  events: () => string[]
}

/** The guarded item read behind the lab origin: the patched guard denies the foreign read. */
async function labTrial(
  t: Cleanup,
  opts: {
    failLaunch?: (attempt: number) => Error | undefined
    onContainerRemoved?: (container: string) => void
    extra?: Partial<PatchLabRetestContext>
  } = {},
): Promise<Trial> {
  // The store needs the origin's seed before the lab exists; the loopback port is only known once it listens.
  const placeholder = 'http://127.0.0.1:4556'
  const { storage, run } = storeRun(t, placeholder)
  let liveDir = ''
  const lab = await startScriptedPatchLab(t, {
    runId: run.id,
    files: { 'src/guard.ts': VULN },
    ...(opts.failLaunch ? { failLaunch: opts.failLaunch } : {}),
    ...(opts.onContainerRemoved ? { onContainerRemoved: opts.onContainerRemoved } : {}),
    app: (_req, res) => {
      const patched = readFileSync(join(liveDir, 'src/guard.ts'), 'utf8') !== VULN
      res.writeHead(patched ? 403 : 200, { 'content-type': 'application/json' })
      res.end(patched ? '{"error":"forbidden"}' : '{"id":9,"tenant":"org-a"}')
    },
  })
  liveDir = lab.liveDir
  const lr = {
    labRunner: lab.runner,
    runId: run.id,
    sanitizedRepoDir: lab.liveDir,
    replaySpec: spec(lab.origin),
    broker: new RequestBroker(),
    grant: grant(lab.origin),
    storage,
    ...opts.extra,
  } as PatchLabRetestContext
  const events = () => storage.eventsAfter(run.id, 0, 10_000).map(e => e.kind)
  return { lab, storage, lr, events }
}

async function trial(lr: PatchLabRetestContext, signal?: AbortSignal): Promise<Gate6State> {
  const st = {
    finalStatus: 'proposed',
    callerCompatibility: 'unknown',
    dynamicRetestVerdict: 'skipped',
    gates: [],
  } as unknown as Gate6State
  const params = {
    runId: lr.runId,
    finding,
    ...(signal ? { signal } : {}),
  } as unknown as PatchWorkflowParams
  const authorOutput = { diff: DIFF } as unknown as PatchAuthorOutput
  await runGate6LabTrial(params, lr, authorOutput, 'proposal-g6', st)
  return st
}

const liveGuard = (lab: ScriptedPatchLab): string =>
  readFileSync(join(lab.liveDir, 'src/guard.ts'), 'utf8')

test('malformed composite receipt withholds before any lab rebuild (no single-spec downgrade)', async t => {
  const { lab, lr } = await labTrial(t, { extra: { compositeReceipt: { chainId: 'c1' } as never } })
  const st = await trial(lr)
  assert.equal(st.finalStatus, 'withheld')
  assert.equal(st.dynamicRetestVerdict, 'skipped')
  assert.ok(
    st.dynamicRetestSummary?.startsWith(
      'Dynamic fix retest failed: Gate-6 composite proof from Gate-6 context is malformed',
    ),
  )
  assert.equal(lab.launches.length, 0)
  assert.deepEqual(lab.launched, [])
  assert.equal(liveGuard(lab), VULN)
})

test('persisted composite lookup: malformed row and storage errors throw; single-spec rows resolve null', t => {
  const origin = 'http://127.0.0.1:4556'
  const { storage, run, worker } = storeRun(t, origin)
  /** A persisted replay spec row carrying `proofReceipt`, claimed by the Gate-6 context. */
  const claimed = (proofReceipt: unknown, store: Store = storage) => {
    const findingId = `f-g6-${randomUUID().slice(0, 8)}`
    const row = storage.createReplaySpec(run, worker, findingId, spec(origin), [origin])
    storage.db
      .update(replaySpecs)
      .set({ proofReceipt: proofReceipt as typeof row.proofReceipt })
      .where(eq(replaySpecs.id, row.id))
      .run()
    const lr = { runId: run.id, replaySpecId: row.id, storage: store } as PatchLabRetestContext
    return { lr, finding: { id: findingId, replaySpecId: null }, specId: row.id }
  }
  const malformed = claimed({ compositeReceipt: { hops: 1 } })
  assert.throws(
    () => resolvePersistedCompositeProofForGate6(malformed.lr, malformed.finding),
    new RegExp(`replay spec ${malformed.specId} is malformed`),
  )
  const bare = claimed({ hops: [], chainId: 'c' })
  assert.throws(
    () => resolvePersistedCompositeProofForGate6(bare.lr, bare.finding),
    /refusing to downgrade/,
  )
  const single = claimed({ verdict: 'confirmed' })
  assert.equal(resolvePersistedCompositeProofForGate6(single.lr, single.finding), null)
  assert.equal(
    resolvePersistedCompositeProofForGate6(
      { runId: run.id, replaySpecId: single.specId } as PatchLabRetestContext,
      single.finding,
    ),
    null,
  )
  // An unreadable store (closed under the lookup) throws; it never resolves to "no composite proof".
  const closedDir = mkdtempSync(join(tmpdir(), 'kovo-g6-fc-closed-'))
  t.after(() => rmSync(closedDir, { recursive: true, force: true }))
  const closed = openPrimedStore(closedDir)
  closed.close()
  const unreadable = claimed({ hops: [], chainId: 'c' }, closed)
  assert.throws(
    () => resolvePersistedCompositeProofForGate6(unreadable.lr, unreadable.finding),
    /Failed query: select .* from "replay_specs"/,
  )
})

test('rollback rebuild ignores an aborted trial signal and restores the lab', async t => {
  const ac = new AbortController()
  // The run is cancelled as the forward patch swap lands (the boot container is retired): the trial goes on aborted.
  const { lab, lr } = await labTrial(t, {
    onContainerRemoved: container => {
      if (container === BOOT_CONTAINER) ac.abort(new Error('run cancelled'))
    },
  })
  const st = await trial(lr, ac.signal)
  assert.ok(ac.signal.aborted, 'the trial signal aborted after the forward rebuild')
  assert.equal(lab.launches.length, 2, st.dynamicRetestSummary ?? '')
  const [forward, rollback] = lab.launches
  assert.equal(forward!.abortedAtCall, false)
  assert.equal(rollback!.abortedAtCall, false, 'rollback must not inherit the aborted trial signal')
  assert.notEqual(rollback!.signal, ac.signal)
  assert.notEqual(st.reasonCode, 'rollback_desync')
  assert.ok(lab.isServing(), 'a restored lab is never quarantined')
  assert.ok(lab.runner.getTarget(lab.runId), 'the restored lab target stays active')
  assert.equal(lab.launched.length, 2, 'forward swap, then the inverse rollback swap')
  assert.equal(lab.runner.getTarget(lab.runId)?.containerName, lab.launched[1])
  assert.equal(liveGuard(lab), VULN)
  assert.ok(PATCH_AUTHOR_BUDGETS.gate6RollbackWallClockMs > 30_000)
})

test('rollback desync withholds and quarantines the patched lab target', async t => {
  const { lab, lr, events } = await labTrial(t, {
    failLaunch: attempt => (attempt > 1 ? new Error('docker image inspect aborted') : undefined),
  })
  const st = await trial(lr)
  assert.equal(lab.launches.length, 3, 'forward rebuild, inverse rebuild, identity rebuild')
  assert.strictEqual(lab.launches[1]!.signal, lab.launches[2]!.signal, 'one shared rollback ceiling')
  assert.equal(st.finalStatus, 'withheld')
  assert.equal(st.reasonCode, 'rollback_desync')
  assert.equal(lab.runner.getTarget(lab.runId), undefined, 'the desynced lab target is stopped')
  assert.equal(lab.isServing(), false, 'the quarantined lab origin no longer serves the patched build')
  assert.ok(events().includes('lab.patch_rollback_quarantined'))
  assert.equal(st.gates[5]?.detail, st.dynamicRetestSummary)
  assert.ok(
    st.dynamicRetestSummary?.endsWith(
      'Gate-6 rollback desync: failed to revert live container to pre-trial state (docker image inspect aborted)' +
        '; lab target stopped (quarantined)',
    ),
    st.dynamicRetestSummary,
  )
  assert.equal(liveGuard(lab), VULN)
})
