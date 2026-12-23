/**
 * Rung-1 (<1s) guard for post-merge P0 pmr-0e39f6925fd3: every port a prove round carries must have a live production
 * binding. The P8B landing added `RoundState.fork` / `RoundState.planeCaptures` ports that `newRoundExecLedgers()`
 * (the ONE `RoundState` builder) always set `detached`, while the SDK surface told the model to wrap destructive chains
 * in `kovo.fork` and bind values `{ from: 'smtp' | 'db' | 'dom' }`: a guaranteed `fork_unavailable` /
 * `plane_capture_unavailable` rejection in every production run. Until a real lab adapter exists, no round ledger may
 * be a hard-wired `detached` port and the LLM-facing surface may not advertise a member that can only reject.
 * KOVO-NEXT-P5C: `kovo.fork` / `kovo.raceFork` now ride the live `LabRunner.forkPortFor` -> `ProveHostCore.forkUniverse`
 * port; the round only carries its fork ledger (where hops dial), never a port.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { newRoundExecLedgers } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { runForkUniverseBinding } from '../src/server/orchestration/run-session.ts'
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
  ])
  const detached = (v: unknown): boolean =>
    v !== null &&
    typeof v === 'object' &&
    ((v as { kind?: unknown }).kind === 'detached' || Object.values(v).some(detached))
  for (const [key, value] of Object.entries(ledgers))
    assert.equal(detached(value), false, `${key} is a detached port`)
})

test('the kovo SDK surface advertises kovo.fork / kovo.raceFork only over the live LabRunner fork port', async () => {
  const dts = renderKovoSdkDts()
  // P5C: `kovo.fork` / `kovo.raceFork` ride `ProveHostCore.forkUniverse` (`LabRunner.forkPortFor`), never a round port.
  assert.match(dts, /readonly fork: <T>\(fn: \(\) => Promise<T> \| T\) => Promise<T>/)
  assert.match(dts, /readonly raceFork: \(fn: \(twin: 'parallel' \| 'serial'\) => /)
  const fork = newRoundExecLedgers().fork
  assert.deepEqual(Object.keys(fork).sort(), [
    'active',
    'entered',
    'explore',
    'probeSends',
    'scopes',
    'used',
  ])
  assert.equal(fork.active.kind, 'canonical')
  // pmr-7c16aefc05ef: binding a live fork port starts its depth-1 standby prewarm on the session signal (never hollow).
  const prewarmed: AbortSignal[] = []
  const failures: unknown[] = []
  const boom = new Error('standby launch failed')
  const port: LabForkPort = {
    prewarm: async signal => {
      prewarmed.push(signal)
      throw boom
    },
    fork: async () => ({ kind: 'unavailable', reason: 'no_lab_db' }),
  }
  const session = new AbortController()
  const bound = runForkUniverseBinding(
    { forkPortFor: () => port },
    'run-1',
    { kind: 'lab' },
    session.signal,
    error => failures.push(error),
  )
  assert.equal(bound.kind === 'bound' && bound.port, port)
  assert.deepEqual(prewarmed, [session.signal])
  await Promise.resolve()
  await Promise.resolve()
  assert.deepEqual(failures, [boom])
  assert.deepEqual(
    runForkUniverseBinding(undefined, 'run-1', { kind: 'lab' }, session.signal, error => {
      throw error
    }),
    { kind: 'unavailable', reason: 'run_no_lab_runner' },
  )
  // P8B-1: `smtp` / `webhook` ride the live `ProveHostCore.planeCaptures` port (`LabRunner.extPlaneCapturesFor`).
  assert.match(
    dts,
    /readonly bindFromHop: \(hop: KovoExchangeRef, pointer: string, options\?: \{ from\?: 'body' \| 'location' \| 'smtp' \| 'webhook' \}\)/,
  )
  for (const plane of ['dom', 'db']) assert.ok(!dts.includes(`from: '${plane}'`), plane)
  assert.ok(renderProveSdkDocs().some(doc => doc.markdown.includes('kovo.fork')))
})
