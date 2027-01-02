/**
 * Gate-6 fail-closed contract: a legacy pre-v9 composite row (or an unreadable spec store) withholds the proposal instead of silently
 * downgrading to single-spec replay, and the lab rollback runs under the registered
 * rollback ceiling (never the trial's possibly-aborted signal) and quarantines the lab target on desync.
 *
 * Real seams: a real `LabRunner` (scripted Docker exec edge + `127.0.0.1` loopback target, `tests/helpers/
 * scripted-patch-lab.ts`), a real primed `Store`, and a real `RequestBroker` replaying against the loopback lab.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { eq } from 'drizzle-orm'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { type Grant } from '../src/server/boundary/transport/broker.ts'
import type { NamedSecret } from '../src/server/redact.ts'
import { PATCH_AUTHOR_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-patch-author.ts'
import '../src/server/remediation/patch-workflow.ts'
import {
  runGate6LabTrial,
  type Gate6State,
} from '../src/server/remediation/patch-workflow-gate6.ts'
import type {
  PatchAuthorOutput,
  PatchLabRetestContext,
  PatchWorkflowParams,
} from '../src/server/remediation/patch-workflow-types.ts'
import { replaySpecs } from '../src/server/storage/schema.ts'
import type { Store } from '../src/server/store.ts'
import { failFs } from './helpers/fs-fault.ts'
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
  })
  const run = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Gate-6 fail-closed rollback',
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

const liveGuard = (lab: ScriptedPatchLab): string =>
  readFileSync(join(lab.liveDir, 'src/guard.ts'), 'utf8')

interface Trial {
  lab: ScriptedPatchLab
  storage: Store
  lr: PatchLabRetestContext
  events: () => string[]
  worker: ReturnType<Store['makeWorker']>
  /** Every request the lab target answered, in order. */
  sent: string[]
}

/** The guarded item read behind the lab origin: the patched guard denies the foreign read. */
async function labTrial(
  t: Cleanup,
  opts: {
    failLaunch?: (attempt: number) => Error | undefined
  } = {},
): Promise<Trial> {
  const lab = await startScriptedPatchLab(t, {
    files: { 'src/guard.ts': VULN },
    ...(opts.failLaunch ? { failLaunch: opts.failLaunch } : {}),
  })
  const { storage, run, worker } = storeRun(t, lab.origin)
  const sent: string[] = []
  const lr = {
    labRunner: lab.attach(run.id),
    runId: run.id,
    sanitizedRepoDir: lab.liveDir,
    replaySpec: spec(lab.origin),
    broker: lab.broker(url => {
      sent.push(url)
      const patched = liveGuard(lab) !== VULN
      return {
        status: patched ? 403 : 200,
        headers: { 'content-type': 'application/json' },
        body: patched ? '{"error":"forbidden"}' : '{"id":9,"tenant":"org-a"}',
      }
    }),
    grant: grant(lab.origin),
    signal: new AbortController().signal,
    storage,
  } as PatchLabRetestContext
  const events = () => storage.eventsAfter(run.id, 0, 10_000).map(e => e.kind)
  return { lab, storage, lr, events, worker, sent }
}

async function trial(
  lr: PatchLabRetestContext,
  signal?: AbortSignal,
  secrets: readonly NamedSecret[] = [],
): Promise<Gate6State> {
  const st = {
    finalStatus: 'proposed',
    callerCompatibility: 'unknown',
    dynamicRetestVerdict: 'skipped',
    gates: [],
  } as unknown as Gate6State
  const params = {
    runId: lr.runId,
    finding,
    secrets,
    ...(signal ? { signal } : {}),
  } as unknown as PatchWorkflowParams
  const authorOutput = { diff: DIFF } as unknown as PatchAuthorOutput
  await runGate6LabTrial(params, lr, authorOutput, 'proposal-g6', st)
  return st
}

test('legacy pre-v9 composite rows are refused before any lab rebuild or replay (no single-spec downgrade)', async t => {
  const legacy: Array<[string, unknown]> = [
    ['wrapped receipt', { compositeReceipt: { chainId: 'c1', hops: [], causalEdges: [] } }],
    ['bare receipt', { chainId: 'c1', hops: [] }],
    ['malformed receipt', { compositeReceipt: { hops: 1 } }],
  ]
  for (const [name, proofReceipt] of legacy) {
    for (const claimed of [true, false]) {
      const { lab, storage, lr, worker, sent } = await labTrial(t)
      const row = storage.createReplaySpec(
        storage.run(lr.runId),
        worker,
        finding.id,
        lr.replaySpec,
        [lab.origin],
      )
      storage.db
        .update(replaySpecs)
        .set({ proofReceipt: proofReceipt as typeof row.proofReceipt })
        .where(eq(replaySpecs.id, row.id))
        .run()
      // Reached by the claimed spec id, or only through the finding's own spec rows.
      const st = await trial(claimed ? { ...lr, replaySpecId: row.id } : lr)
      const label = `${name} (claimed=${claimed})`
      assert.equal(st.finalStatus, 'withheld', label)
      assert.equal(st.dynamicRetestVerdict, 'skipped', label)
      assert.equal(
        st.dynamicRetestSummary,
        `Dynamic fix retest failed: replay spec ${row.id} holds a legacy composite receipt that Gate 6 no longer ` +
          'replays; re-confirm the finding first',
      )
      assert.equal(st.gates[5]?.passed, false, label)
      assert.deepEqual(lab.launched, [], label)
      assert.deepEqual(sent, [], label)
      assert.equal(liveGuard(lab), VULN, label)
    }
  }
})

test('clean twin: a single-spec proof row is not refused and its trial reaches the patched lab', async t => {
  const { lab, storage, lr, worker } = await labTrial(t)
  const row = storage.createReplaySpec(storage.run(lr.runId), worker, finding.id, lr.replaySpec, [
    lab.origin,
  ])
  storage.db
    .update(replaySpecs)
    .set({ proofReceipt: { verdict: 'confirmed' } as unknown as typeof row.proofReceipt })
    .where(eq(replaySpecs.id, row.id))
    .run()
  const st = await trial({ ...lr, replaySpecId: row.id })
  assert.doesNotMatch(st.dynamicRetestSummary ?? '', /legacy composite receipt/)
  assert.equal(lab.launched.length, 2, 'forward swap, then the inverse rollback swap')
})

test('an unreadable replay-spec store withholds instead of reading as "no composite row"', async t => {
  const { lab, lr } = await labTrial(t)
  const closedDir = mkdtempSync(join(tmpdir(), 'kovo-g6-fc-closed-'))
  t.after(() => rmSync(closedDir, { recursive: true, force: true }))
  const closed = openPrimedStore(closedDir)
  closed.close()
  const st = await trial({ ...lr, storage: closed })
  assert.equal(st.finalStatus, 'withheld')
  assert.match(st.dynamicRetestSummary ?? '', /Failed query: select .* from "replay_specs"/)
  assert.deepEqual(lab.launched, [])
})

test('rollback rebuild ignores an aborted trial signal and restores the lab', async t => {
  const ac = new AbortController()
  const { lab, lr } = await labTrial(t)
  // The run is cancelled as the forward patch swap lands (the boot container is retired): the trial goes on aborted.
  lab.onContainerRemoved(container => {
    if (container === BOOT_CONTAINER) ac.abort(new Error('run cancelled'))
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
  assert.ok(lab.runner.getTarget(lr.runId), 'the restored lab target stays active')
  assert.equal(lab.launched.length, 2, 'forward swap, then the inverse rollback swap')
  assert.equal(lab.runner.getTarget(lr.runId)?.containerName, lab.launched[1])
  assert.equal(liveGuard(lab), VULN)
  assert.ok(PATCH_AUTHOR_BUDGETS.gate6RollbackWallClockMs > 30_000)
})

test('rollback desync withholds and quarantines the patched lab target', async t => {
  const { lab, lr, events } = await labTrial(t, {
    failLaunch: attempt => (attempt > 1 ? new Error('docker image inspect aborted') : undefined),
  })
  const st = await trial(lr)
  assert.equal(lab.launches.length, 3, 'forward rebuild, inverse rebuild, identity rebuild')
  assert.strictEqual(
    lab.launches[1]!.signal,
    lab.launches[2]!.signal,
    'one shared rollback ceiling',
  )
  assert.equal(st.finalStatus, 'withheld')
  assert.equal(st.reasonCode, 'rollback_desync')
  assert.equal(lab.runner.getTarget(lr.runId), undefined, 'the desynced lab target is stopped')
  assert.equal(
    lab.isServing(),
    false,
    'the quarantined lab origin no longer serves the patched build',
  )
  assert.ok(events().includes('lab.patch_rollback_quarantined'))
  assert.equal(st.gates[5]?.detail, st.dynamicRetestSummary)
  assert.ok(
    st.dynamicRetestSummary?.endsWith(
      'Gate-6 rollback desync: failed to revert live container to pre-trial state (docker image inspect aborted)' +
        '; lab target stopped (quarantined)',
    ),
    st.dynamicRetestSummary ?? 'no Gate-6 summary',
  )
  assert.equal(liveGuard(lab), VULN)
})

/** The inverse swap leaves the live guard changed; reads of the guard then fail `failures` times with `EMFILE`. */
async function driftedRollback(t: Cleanup, failures: number) {
  const { lab, lr } = await labTrial(t)
  let left = 0
  lab.onContainerRemoved(container => {
    if (lab.launched.length !== 2 || container !== lab.launched[0]) return
    writeFileSync(join(lab.liveDir, 'src/guard.ts'), `${VULN}// drifted\n`)
    left = failures
  })
  using _ = failFs('openSync', 'EMFILE', path => path.endsWith('src/guard.ts') && left-- > 0)
  return { lab, lr, st: await trial(lr) }
}

test('a rollback whose files cannot be read is not clean: the snapshot is restored', async t => {
  // 0: both sides read and differ. 2: the live file and its backup both fail to read once.
  for (const failures of [0, 2]) {
    const { lab, lr, st } = await driftedRollback(t, failures)
    assert.equal(liveGuard(lab), VULN, `${failures} failed reads: the drift is rolled back`)
    assert.equal(lab.launched.length, 3, 'forward swap, inverse swap, identity rebuild')
    assert.notEqual(st.reasonCode, 'rollback_desync')
    assert.ok(lab.runner.getTarget(lr.runId), 'the restored lab stays active')
  }
})

test('a rollback whose files stay unreadable quarantines the lab', async t => {
  const { lab, lr, st } = await driftedRollback(t, Number.POSITIVE_INFINITY)
  assert.equal(st.finalStatus, 'withheld')
  assert.equal(st.reasonCode, 'rollback_desync')
  assert.equal(lab.runner.getTarget(lr.runId), undefined)
  assert.equal(lab.isServing(), false)
})

test('a work tree that cannot be removed is told without the password its error quotes', async t => {
  const { lab, storage, lr } = await labTrial(t)
  // Made up, and of a shape no pattern names a secret. It stands in the path of the scratch folder.
  const secret = { value: 'plum-orchard-17-west', placeholder: '[persona:member-a:secret]' }
  const dir = mkdtempSync(join(tmpdir(), 'kovo-g6-fc-scratch-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  using _env = withEnv({ KOVO_TMPDIR: join(dir, secret.value) })
  const isWorkTree = (path: string) => path.includes('kovo-patch-gate6-work-')
  {
    using _ = failFs('rmSync', 'EIO', isWorkTree)
    await trial(lr, undefined, [secret])
  }
  assert.equal(lab.launched.length, 2, 'the trial ran and was rolled back')
  const told = storage
    .eventsAfter(lr.runId, 0, 10_000)
    .filter(e => e.kind === 'lab.patch_trial_scratch_cleanup_failed')
  assert.equal(told.length, 1)
  const { message } = told[0]!
  assert.equal(message.includes(secret.value), false, 'the password is readable')
  assert.match(
    message,
    /^EIO: injected, rm '.*\/\[persona:member-a:secret\]\/kovo-patch-gate6-work-/,
  )
})
