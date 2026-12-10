/**
 * Gate-6 fail-closed contract: a composite proof that is present but malformed (or unreadable) withholds the
 * proposal instead of silently downgrading to single-spec replay, and the lab rollback runs under the registered
 * rollback ceiling (never the trial's possibly-aborted signal) and quarantines the lab target on desync.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { PATCH_AUTHOR_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-patch-author.ts'
import type { LabRunner } from '../src/server/lab-runner.ts'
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
import type { Store } from '../src/server/store.ts'

const ORIGIN = 'http://127.0.0.1:4556'
const VULN = 'export const allow = (a: string, b: string) => true\n'
const DIFF =
  '--- a/src/guard.ts\n+++ b/src/guard.ts\n@@ -1 +1 @@\n' +
  '-export const allow = (a: string, b: string) => true\n' +
  '+export const allow = (a: string, b: string) => a === b\n'
const finding = { id: 'f-g6', replaySpecId: null } as unknown as Finding

const spec = {
  version: 1,
  kind: 'http_chain',
  origin: ORIGIN,
  title: 'cross-tenant read',
  steps: [
    {
      id: 'p1',
      role: 'probe',
      request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/items/9', persona: 'bob' },
    },
  ],
} as unknown as DeclarativeReplaySpec

function liveRepo(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-g6-fc-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'src'))
  writeFileSync(join(dir, 'src/guard.ts'), VULN)
  return dir
}

function newState(): Gate6State {
  return {
    finalStatus: 'proposed',
    callerCompatibility: 'unknown',
    dynamicRetestVerdict: 'skipped',
    gates: [],
  } as unknown as Gate6State
}

interface FakeLab {
  rebuilds: Array<{ diff: string; signal: AbortSignal | undefined; abortedAtCall: boolean }>
  stops: string[]
  runner: LabRunner
}

function fakeLab(liveDir: string, failRollback: boolean): FakeLab {
  const lab: FakeLab = { rebuilds: [], stops: [], runner: undefined as unknown as LabRunner }
  lab.runner = {
    rebuildWithPatch: async (_runId: string, diff: string, signal?: AbortSignal) => {
      lab.rebuilds.push({ diff, signal, abortedAtCall: signal?.aborted ?? false })
      if (lab.rebuilds.length > 1 && failRollback) throw new Error('docker build aborted')
      if (lab.rebuilds.length === 1)
        writeFileSync(join(liveDir, 'src/guard.ts'), VULN.replace('true', 'a === b'))
      else writeFileSync(join(liveDir, 'src/guard.ts'), VULN)
    },
    stopLabTarget: async (runId: string) => void lab.stops.push(runId),
  } as unknown as LabRunner
  return lab
}

function context(
  lab: FakeLab,
  liveDir: string,
  extra: Partial<PatchLabRetestContext>,
  events: string[],
) {
  return {
    labRunner: lab.runner,
    runId: 'run-g6-fc',
    sanitizedRepoDir: liveDir,
    replaySpec: spec,
    broker: {
      executeHttp: async () => {
        throw new Error('lab offline')
      },
    },
    grant: { origin: ORIGIN, canRead: () => true, audit: () => {} },
    storage: {
      event: (_r: string, kind: string) => void events.push(kind),
      listReplaySpecsForFinding: () => [],
      findingsRepo: { proveArtifact: () => null },
    },
    ...extra,
  } as unknown as PatchLabRetestContext
}

async function trial(lr: PatchLabRetestContext, signal?: AbortSignal): Promise<Gate6State> {
  const st = newState()
  const params = {
    runId: lr.runId,
    finding,
    ...(signal ? { signal } : {}),
  } as unknown as PatchWorkflowParams
  const authorOutput = { diff: DIFF } as unknown as PatchAuthorOutput
  await runGate6LabTrial(params, lr, authorOutput, 'proposal-g6', st)
  return st
}

test('malformed composite receipt withholds before any lab rebuild (no single-spec downgrade)', async t => {
  const dir = liveRepo(t)
  const lab = fakeLab(dir, false)
  const events: string[] = []
  const st = await trial(
    context(lab, dir, { compositeReceipt: { chainId: 'c1' } as never }, events),
  )
  assert.equal(st.finalStatus, 'withheld')
  assert.equal(st.dynamicRetestVerdict, 'skipped')
  assert.ok(
    st.dynamicRetestSummary?.startsWith(
      'Dynamic fix retest failed: Gate-6 composite proof from Gate-6 context is malformed',
    ),
  )
  assert.equal(lab.rebuilds.length, 0)
  assert.equal(readFileSync(join(dir, 'src/guard.ts'), 'utf8'), VULN)
})

test('persisted composite lookup: malformed row and storage errors throw; single-spec rows resolve null', () => {
  const rows = (proofReceipt: unknown) => ({
    getReplaySpec: () => ({ id: 's1', proofReceipt }),
    listReplaySpecsForFinding: () => [{ id: 's2', proofReceipt: null }],
  })
  const lr = (storage: unknown) =>
    ({
      runId: 'r',
      replaySpecId: 's1',
      storage: storage as Store,
    }) as unknown as PatchLabRetestContext
  assert.throws(
    () =>
      resolvePersistedCompositeProofForGate6(lr(rows({ compositeReceipt: { hops: 1 } })), finding),
    /replay spec s1 is malformed/,
  )
  assert.throws(
    () => resolvePersistedCompositeProofForGate6(lr(rows({ hops: [], chainId: 'c' })), finding),
    /refusing to downgrade/,
  )
  const unreadable = {
    getReplaySpec: () => {
      throw new Error('db locked')
    },
  }
  assert.throws(() => resolvePersistedCompositeProofForGate6(lr(unreadable), finding), /db locked/)
  assert.equal(
    resolvePersistedCompositeProofForGate6(lr(rows({ verdict: 'confirmed' })), finding),
    null,
  )
  assert.equal(resolvePersistedCompositeProofForGate6(lr(undefined), finding), null)
})

test('rollback rebuild ignores an aborted trial signal and restores the lab', async t => {
  const dir = liveRepo(t)
  const lab = fakeLab(dir, false)
  const events: string[] = []
  const st = await trial(
    context(lab, dir, {}, events),
    AbortSignal.abort(new Error('run cancelled')),
  )
  assert.equal(lab.rebuilds.length, 2, st.dynamicRetestSummary ?? '')
  const rollback = lab.rebuilds[1]!
  assert.equal(rollback.abortedAtCall, false, 'rollback must not inherit the aborted trial signal')
  assert.notEqual(st.reasonCode, 'rollback_desync')
  assert.deepEqual(lab.stops, [])
  assert.equal(readFileSync(join(dir, 'src/guard.ts'), 'utf8'), VULN)
  assert.ok(PATCH_AUTHOR_BUDGETS.gate6RollbackWallClockMs > 30_000)
})

test('rollback desync withholds and quarantines the patched lab target', async t => {
  const dir = liveRepo(t)
  const lab = fakeLab(dir, true)
  const events: string[] = []
  const st = await trial(context(lab, dir, {}, events))
  assert.equal(lab.rebuilds.length, 3, 'forward rebuild, inverse rebuild, identity rebuild')
  assert.strictEqual(
    lab.rebuilds[1]!.signal,
    lab.rebuilds[2]!.signal,
    'one shared rollback ceiling',
  )
  assert.equal(st.finalStatus, 'withheld')
  assert.equal(st.reasonCode, 'rollback_desync')
  assert.deepEqual(lab.stops, ['run-g6-fc'])
  assert.ok(events.includes('lab.patch_rollback_quarantined'))
  assert.equal(st.gates[5]?.detail, st.dynamicRetestSummary)
  assert.ok(
    st.dynamicRetestSummary?.endsWith(
      'Gate-6 rollback desync: failed to revert live container to pre-trial state (docker build aborted)' +
        '; lab target stopped (quarantined)',
    ),
  )
  assert.equal(readFileSync(join(dir, 'src/guard.ts'), 'utf8'), VULN)
})
