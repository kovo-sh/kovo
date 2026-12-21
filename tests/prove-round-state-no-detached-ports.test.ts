/**
 * Rung-1 (<1s) guard for post-merge P0 pmr-0e39f6925fd3: every port a prove round carries must have a live production
 * binding. The P8B landing added `RoundState.fork` / `RoundState.planeCaptures` ports that `newRoundExecLedgers()`
 * (the ONE `RoundState` builder) always set `detached`, while the SDK surface told the model to wrap destructive chains
 * in `kovo.fork` and bind values `{ from: 'smtp' | 'db' | 'dom' }`: a guaranteed `fork_unavailable` /
 * `plane_capture_unavailable` rejection in every production run. Until a real lab adapter exists, no round ledger may
 * be a hard-wired `detached` port and the LLM-facing surface may not advertise a member that can only reject.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { newRoundExecLedgers } from '../src/server/verify/coding-prove/prove-round-state.ts'

test('newRoundExecLedgers builds no hard-wired detached port', () => {
  const ledgers = newRoundExecLedgers() as unknown as Record<string, unknown>
  assert.deepEqual(Object.keys(ledgers).sort(), [
    'browserAttestations',
    'browserExecNonces',
    'chain',
    'dbRowSnapshots',
    'deltaMints',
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

test('the kovo SDK surface advertises no fork or sealed-plane binding without a production port', () => {
  const dts = renderKovoSdkDts()
  assert.doesNotMatch(dts, /readonly fork\s*:/)
  // P8B-1: `smtp` / `webhook` ride the live `ProveHostCore.planeCaptures` port (`LabRunner.extPlaneCapturesFor`).
  assert.match(
    dts,
    /readonly bindFromHop: \(hop: KovoExchangeRef, pointer: string, options\?: \{ from\?: 'body' \| 'location' \| 'smtp' \| 'webhook' \}\)/,
  )
  for (const plane of ['dom', 'db']) assert.ok(!dts.includes(`from: '${plane}'`), plane)
  for (const doc of renderProveSdkDocs()) {
    assert.ok(!doc.markdown.includes('kovo.fork'), doc.file)
    assert.ok(!doc.markdown.includes('fork_unavailable'), doc.file)
  }
})
