/**
 * Rung-1 (<1s) guard for post-merge P0 pmr-0e39f6925fd3: every port a prove round carries must have a live production
 * binding. The P8B landing added `RoundState.fork` / `RoundState.planeCaptures` ports that `newRoundExecLedgers()`
 * (the ONE `RoundState` builder) always set `detached`, while the SDK surface told the model to wrap destructive chains
 * in `kovo.fork` and bind values `{ from: 'smtp' | 'db' | 'dom' }`: a guaranteed `fork_unavailable` /
 * `plane_capture_unavailable` rejection in every production run. Until a real lab adapter exists, no round ledger may
 * be a hard-wired `detached` port and the LLM-facing surface may not advertise a member that can only reject.
 * KOVO-NEXT-P5C: `kovo.fork` and the host race twins now ride the live `LabRunner.forkPortFor` -> `ProveHostCore.forkUniverse`
 * port; the round only carries its fork ledger (where hops dial), never a port.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { roundMarkerSiteOf } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { newRoundExecLedgers } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  runForkUniverseBinding,
  RunLabCopy,
  startRunForkPrewarm,
} from '../src/server/orchestration/run-fork-prewarm.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { boundForkUniverse } from './helpers/fork-db-ports.ts'
import { NO_FORK_DB } from './helpers/fork-db-ports.ts'
const noForkDb = () => NO_FORK_DB

test('newRoundExecLedgers builds no hard-wired detached port', () => {
  const ledgers = newRoundExecLedgers() as unknown as Record<string, unknown>
  assert.deepEqual(Object.keys(ledgers).sort(), [
    'asyncFsControlHoldMs',
    'bracketPeer',
    'browserAttestations',
    'browserExecNonces',
    'choreography',
    'dbRowSnapshots',
    'deltaMints',
    'earlierRounds',
    'forgedSessions',
    'fork',
    'hasArmedTimer',
    'hostClock',
    'jarRotationListeners',
    'nonceEgress',
    'openWsSockets',
    'phases',
    'planeDeliveries',
    'postReads',
    'preProbeObserve',
    'probeAdjudication',
    'proveCalls',
    'scriptPhase',
    'secretCustody',
    'settleSeries',
    'standingSettlement',
    'usedStagedSentinelRead',
    'vaultAtomReads',
    'webauthnMints',
    'webhookKeys',
    'wsLedger',
  ])
  const detached = (v: unknown): boolean =>
    v !== null &&
    typeof v === 'object' &&
    ((v as { kind?: unknown }).kind === 'detached' || Object.values(v).some(detached))
  for (const [key, value] of Object.entries(ledgers))
    assert.equal(detached(value), false, `${key} is a detached port`)
})

test('the kovo SDK surface advertises kovo.fork and host twins only over the live LabRunner fork port', async () => {
  const dts = renderKovoSdkDts()
  // P5C: `kovo.fork` and the twins ride `ProveHostCore.forkUniverse` (`LabRunner.forkPortFor`), never a
  // round port; the retired `kovo.raceFork` member is gone.
  assert.match(dts, /readonly fork: <T>\(fn: \(\) => Promise<T> \| T\) => Promise<T>/)
  assert.match(dts, /`kovo\.sync\(\[\.\.\.\]\)` for a race/)
  assert.match(dts, /A race runs on fresh target copies where the lab can fork/)
  assert.doesNotMatch(dts, /\btwins\?:/)
  assert.doesNotMatch(dts, /raceFork/)
  const fork = newRoundExecLedgers().fork
  assert.deepEqual(Object.keys(fork).sort(), [
    'boot',
    'canonicalDemanded',
    'coldRestart',
    'onEachClone',
    'raceTwins',
    'scopes',
    'send',
    'sentinels',
    'served',
    'sibling',
    'universe',
  ])
  // One state holds the round's universe, its fork plan, whether it asks for a live replay, and its fork's callbacks.
  assert.deepEqual(
    { ...fork.universe },
    {
      kind: 'uncommitted',
      plan: { kind: 'shared_recon_readonly', unforkable: null },
      asks: 'nothing',
      peers: { kind: 'none' },
    },
  )
  assert.deepEqual(fork.raceTwins, { kind: 'none' })
  // Data, never a port: the round's place in a harmless-sibling replay (none until its settlement asks for one).
  assert.deepEqual(fork.sibling, { kind: 'none' })
  // Data, never a port: what `kovo.coldRestart()` did to the round's fork.
  assert.deepEqual(fork.coldRestart, { kind: 'none' })
  // A ledger, never a port: the round's planted FS sentinel trees. Which world holds them is asked of the universe above.
  assert.deepEqual(fork.sentinels, { planted: [], readsPrePlanted: false })
  assert.deepEqual(roundMarkerSiteOf(fork), { kind: 'lab' })
  // A listener of this ledger's own transitions, never a port: a round on the live target reaches no VM clone.
  fork.onEachClone(cloneId => assert.fail(`no clone was dialed: ${cloneId}`))
  // pmr-7c16aefc05ef: the bound fork port's depth-1 standby prewarm is started (never hollow) on the run signal by
  // the post-seed `startRunForkPrewarm`, and its failure is surfaced as a run event, never swallowed.
  const prewarmed: AbortSignal[] = []
  const boom = new Error('standby launch failed')
  const port: LabForkPort = {
    forkability: async () => ({ kind: 'unsettled', fault: 'not_started', detail: boom.message }),
    prewarm: async signal => {
      prewarmed.push(signal)
      throw boom
    },
    fork: async () => ({ kind: 'unavailable', reason: 'engine_unforkable' }),
  }
  const bound = runForkUniverseBinding(
    { forkPortFor: () => port },
    'run-1',
    { kind: 'lab' },
    noForkDb,
  )
  assert.equal(bound.kind, 'bound')
  assert.equal(prewarmed.length, 0, 'binding alone never prewarms (post-seed only)')
  const run = new AbortController()
  const events: { kind: string; detail: Record<string, unknown> | undefined }[] = []
  const handle = startRunForkPrewarm({
    runId: 'run-1',
    forkUniverse: bound,
    labCopy: new RunLabCopy(() => 0),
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
  const detailOf = (from: typeof events, kind: string) => from.find(e => e.kind === kind)?.detail
  assert.deepEqual(events.map(e => e.kind).sort(), [
    'fork_prewarm.failed',
    'fork_prewarm.started',
    'lab.fork.s0_forkability_unsettled',
  ])
  assert.equal(detailOf(events, 'fork_prewarm.failed')?.error, boom.message)
  assert.equal(detailOf(events, 'lab.fork.s0_forkability_unsettled')?.fault, 'not_started')
  // A prewarm that lands on `unavailable` is never reported `ready`: its reason rides the event.
  // The one start's attestation is reported with the containers it started (none).
  const unreachable: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'unavailable', reason: 'fork_peers_unreachable' }),
    fork: async () => ({ kind: 'unavailable', reason: 'fork_peers_unreachable' }),
  }
  const unavailable: typeof events = []
  await startRunForkPrewarm({
    runId: 'run-1',
    forkUniverse: boundForkUniverse(unreachable),
    labCopy: new RunLabCopy(() => 0),
    sourceKind: 'llm',
    runSignal: new AbortController().signal,
    now: () => 0,
    event: (kind, _message, detail) => void unavailable.push({ kind, detail }),
  }).done
  assert.deepEqual(unavailable.map(e => e.kind).sort(), [
    'fork_prewarm.started',
    'fork_prewarm.unavailable',
    'lab.fork.s0_forkability_attested',
  ])
  const refused = detailOf(unavailable, 'fork_prewarm.unavailable')
  assert.equal(refused?.reason, 'fork_peers_unreachable')
  const attested = detailOf(unavailable, 'lab.fork.s0_forkability_attested')
  assert.equal(attested?.forkability, 'forkable')
  assert.equal(attested?.trial_container_spawns, 0)
  assert.deepEqual(runForkUniverseBinding(null, 'run-1', { kind: 'lab' }, noForkDb), {
    kind: 'unavailable',
    reason: 'run_no_lab_runner',
  })
  // P8B-1: `smtp` / `webhook` ride the live `ProveHostCore.planeCaptures` port (`LabRunner.extPlaneCapturesFor`).
  assert.match(
    dts,
    /readonly delivery: \(kind: 'smtp' \| 'webhook', opts: \{ readonly to: KovoMintHandle \}\)/,
  )
  for (const plane of ['dom', 'db']) assert.ok(!dts.includes(`kind: '${plane}'`), plane)
  assert.ok(renderProveSdkDocs().some(doc => doc.markdown.includes('kovo.fork')))
})
