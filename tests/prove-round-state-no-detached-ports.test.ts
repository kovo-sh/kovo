/**
 * Rung-1 (<1s) guard for post-merge P0 pmr-0e39f6925fd3: every port a prove round carries must have a live production
 * binding. The P8B landing added `RoundState.fork` / `RoundState.planeCaptures` ports that `newRoundExecLedgers()`
 * (the ONE `RoundState` builder) always set `detached`, while the SDK surface told the model to wrap destructive chains
 * in `kovo.fork` and bind values `{ from: 'smtp' | 'db' | 'dom' }`: a guaranteed `fork_unavailable` /
 * `plane_capture_unavailable` rejection in every production run. Until a real lab adapter exists, no round ledger may
 * be a hard-wired `detached` port and the LLM-facing surface may not advertise a member that can only reject.
 * KOVO-NEXT-P5C: `kovo.fork` / `kovo.prove({ twins })` now ride the live `LabRunner.forkPortFor` -> `ProveHostCore.forkUniverse`
 * port; the round only carries its fork ledger (where hops dial), never a port.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { newRoundExecLedgers } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  runForkUniverseBinding,
  startRunForkPrewarm,
} from '../src/server/orchestration/run-fork-prewarm.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-router.ts'

test('newRoundExecLedgers builds no hard-wired detached port', () => {
  const ledgers = newRoundExecLedgers() as unknown as Record<string, unknown>
  assert.deepEqual(Object.keys(ledgers).sort(), [
    'browserAttestations',
    'browserExecNonces',
    'chain',
    'dbRowSnapshots',
    'deltaMints',
    'fork',
    'openWsSockets',
    'proveCalls',
    'settleSeries',
  ])
  const detached = (v: unknown): boolean =>
    v !== null &&
    typeof v === 'object' &&
    ((v as { kind?: unknown }).kind === 'detached' || Object.values(v).some(detached))
  for (const [key, value] of Object.entries(ledgers))
    assert.equal(detached(value), false, `${key} is a detached port`)
})

test('the kovo SDK surface advertises kovo.fork / kovo.prove({ twins }) only over the live LabRunner fork port', async () => {
  const dts = renderKovoSdkDts()
  // P5C: `kovo.fork` / `kovo.prove({ twins })` ride `ProveHostCore.forkUniverse` (`LabRunner.forkPortFor`), never a
  // round port; the retired `kovo.raceFork` member is gone.
  assert.match(dts, /readonly fork: <T>\(fn: \(\) => Promise<T> \| T\) => Promise<T>/)
  assert.match(dts, /readonly twins\?: "race" \| "race_mutual" \| "prerequisite"/)
  assert.doesNotMatch(dts, /raceFork/)
  const fork = newRoundExecLedgers().fork
  assert.deepEqual(Object.keys(fork).sort(), [
    'active',
    'entered',
    'explore',
    'phase',
    'probeSends',
    'scopes',
    'sentinels',
    'used',
  ])
  assert.equal(fork.active.kind, 'canonical')
  // A ledger, never a port: the round's planted FS sentinel trees and the universe their drop listings read.
  assert.deepEqual(fork.sentinels, { universe: { kind: 'live' }, planted: [] })
  // pmr-7c16aefc05ef: the bound fork port's depth-1 standby prewarm is started (never hollow) on the run signal by
  // the post-seed `startRunForkPrewarm`, and its failure is surfaced as a run event, never swallowed.
  const prewarmed: AbortSignal[] = []
  const boom = new Error('standby launch failed')
  const port: LabForkPort = {
    prewarm: async signal => {
      prewarmed.push(signal)
      throw boom
    },
    fork: async () => ({ kind: 'unavailable', reason: 'no_lab_db' }),
  }
  const bound = runForkUniverseBinding({ forkPortFor: () => port }, 'run-1', { kind: 'lab' })
  assert.equal(bound.kind === 'bound' && bound.port, port)
  assert.equal(prewarmed.length, 0, 'binding alone never prewarms (post-seed only)')
  const run = new AbortController()
  const events: { kind: string; detail: Record<string, unknown> | undefined }[] = []
  const handle = startRunForkPrewarm({
    runId: 'run-1',
    forkUniverse: bound,
    sourceKind: 'llm',
    runSignal: run.signal,
    now: () => 0,
    event: (kind, _message, detail) => void events.push({ kind, detail }),
  })
  await handle.done
  assert.equal(prewarmed.length, 1)
  assert.equal(prewarmed[0]!.aborted, false)
  run.abort()
  assert.equal(prewarmed[0]!.aborted, true, 'the standby signal follows the run signal')
  assert.deepEqual(
    events.map(e => e.kind),
    ['fork_prewarm.started', 'fork_prewarm.failed'],
  )
  assert.equal(events[1]!.detail?.error, boom.message)
  // A prewarm that lands on `unavailable` is never reported `ready`: its reason rides the event.
  const unreachable: LabForkPort = {
    prewarm: async () => ({ kind: 'unavailable', reason: 'fork_peers_unreachable' }),
    fork: async () => ({ kind: 'unavailable', reason: 'fork_peers_unreachable' }),
  }
  const unavailable: typeof events = []
  await startRunForkPrewarm({
    runId: 'run-1',
    forkUniverse: { kind: 'bound', port: unreachable },
    sourceKind: 'llm',
    runSignal: new AbortController().signal,
    now: () => 0,
    event: (kind, _message, detail) => void unavailable.push({ kind, detail }),
  }).done
  assert.deepEqual(
    unavailable.map(e => e.kind),
    ['fork_prewarm.started', 'fork_prewarm.unavailable'],
  )
  assert.equal(unavailable[1]!.detail?.reason, 'fork_peers_unreachable')
  assert.deepEqual(runForkUniverseBinding(null, 'run-1', { kind: 'lab' }), {
    kind: 'unavailable',
    reason: 'run_no_lab_runner',
  })
  // P8B-1: `smtp` / `webhook` ride the live `ProveHostCore.planeCaptures` port (`LabRunner.extPlaneCapturesFor`).
  assert.match(
    dts,
    /readonly bindFromHop: \(hop: KovoExchangeRef, pointer: string, options\?: \{ from\?: 'body' \| 'location' \| 'smtp' \| 'webhook' \}\)/,
  )
  for (const plane of ['dom', 'db']) assert.ok(!dts.includes(`from: '${plane}'`), plane)
  assert.ok(renderProveSdkDocs().some(doc => doc.markdown.includes('kovo.fork')))
})
