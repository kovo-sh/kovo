/**
 * Proof check (P1 candidate 3, class cross-run-flight-abort-bleed): the process-wide per-persona refresh
 * single-flight must not hand one run's lifecycle cancellation to a different run that joined the flight.
 *
 * Shape mirrors `jsonBearerRefresh`: each run's pool entry refresh closure calls `joinRunRefreshFlight`
 * with the shared credential key, and the task is bound to that caller's AbortSignal (credentialFetch rejects
 * with the signal's reason). Run A's periodic refresh is in flight; run B's 401 reauth joins it; run A then
 * stops its refreshers (`Persona refreshers stopped for run A.`). Run B's own signal is never aborted, so B
 * must not see a failed refresh, a `persona.refresh_failed` callback, or a backoff charge.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test } from 'node:test'
import { PersonaSessionPool } from '../src/server/boundary/auth/persona-auth.ts'
import {
  drainJoinedIndependentSignalCount,
  joinRunRefreshFlight,
  latestPersonaRefreshToken,
  personaRefreshFlightKey,
  recordPersonaRefreshToken,
} from '../src/server/boundary/auth/persona-refresh-flight.ts'
import { KillSwitchTrippedError } from '../src/server/kill-switch.ts'
import type { MintedPersonaSession } from '../src/server/boundary/custody/vault.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { expiredAt, PERIODIC } from './helpers/refresh-trigger.ts'
import { ok } from '../src/server/core/fx/result.ts'

function session(token: string): MintedPersonaSession {
  return { headers: { Authorization: `Bearer ${token}` } } as unknown as MintedPersonaSession
}

test('persona refresh flight: a joined run never inherits another run abort as its own refresh failure', async () => {
  const key = personaRefreshFlightKey('json', {
    id: 'p1',
    secretPath: `/vault/${randomUUID()}.json`,
  })
  const runA = `run-a-${randomUUID()}`
  const runB = `run-b-${randomUUID()}`
  const pool = new PersonaSessionPool({ minRefreshIntervalMs: 0, now: () => 1_000_000 })
  let upstreamRefreshes = 0
  let releaseUpstream: () => void = () => undefined
  const upstreamGate = new Promise<void>(resolve => (releaseUpstream = resolve))

  // Same closure shape for both runs: task bound to the CALLER's signal and runId.
  const refreshFor = (runId: string) => (signal?: AbortSignal) =>
    joinRunRefreshFlight(
      key,
      () =>
        new Promise<MintedPersonaSession>((resolve, reject) => {
          upstreamRefreshes += 1
          if (signal?.aborted) return reject(signal.reason)
          signal?.addEventListener('abort', () => reject(signal.reason), { once: true })
          void upstreamGate.then(() => resolve(session(`fresh-${runId}`)))
        }),
      { persist: true, runId, signal: undefined },
    )

  const refreshErrorsB: unknown[] = []
  pool.register(
    'p1',
    { session: session('a0'), allowlist: [], refresh: () => refreshFor(runA)().then(ok) },
    runA,
  )
  pool.register(
    'p1',
    {
      session: session('b0'),
      allowlist: [],
      refresh: () => refreshFor(runB)().then(ok),
      onRefreshError: err => refreshErrorsB.push(err),
    },
    runB,
  )

  try {
    const ctrlA = new AbortController()
    // Run A's periodic refresher starts the upstream flight.
    const outcomeA = pool.refresh('p1', PERIODIC, runA, { signal: ctrlA.signal })
    // Run B hits a 401 and reauths (its own signal is live and never aborted) -> joins A's flight.
    const ctrlB = new AbortController()
    const outcomeB = pool.refresh('p1', expiredAt(1), runB, { signal: ctrlB.signal })
    // Run A ends and stops its refreshers.
    ctrlA.abort(new Error(`Persona refreshers stopped for run ${runA}.`))
    releaseUpstream()

    assert.equal(await outcomeA, 'aborted', 'run A itself was cancelled')
    assert.equal(ctrlB.signal.aborted, false)
    const b = await outcomeB
    assert.equal(
      b,
      'refreshed',
      `run B joined run A's flight and inherited A's abort as its own outcome (got '${b}', upstream calls=${upstreamRefreshes})`,
    )
    assert.deepEqual(
      refreshErrorsB,
      [],
      'run B must not emit persona.refresh_failed for run A abort',
    )
    // No backoff was charged to B's entry: an immediate follow-up refresh is not paced / circuit-open.
    const follow = await pool.refresh('p1', PERIODIC, runB)
    assert.equal(follow, 'refreshed', 'run B entry must carry no failure backoff from run A abort')
  } finally {
    releaseUpstream()
    runAllRunDisposers(runA)
    runAllRunDisposers(runB)
  }
})

function deferred(): { promise: Promise<void>; resolve: () => void } {
  let resolve: () => void = () => undefined
  const promise = new Promise<void>(r => (resolve = r))
  return { promise, resolve }
}

const freshKey = () =>
  personaRefreshFlightKey('json', { id: 'p', secretPath: `/vault/${randomUUID()}.json` })

test('refresh flight: the last waiter detaching pre-send aborts the flight and nothing reaches the wire', async () => {
  const key = freshKey()
  const runId = `run-${randomUUID()}`
  const preSend = deferred()
  let sent = 0
  let flightSignal: AbortSignal | undefined
  const ctrl = new AbortController()
  const settled = deferred()
  const waiter = joinRunRefreshFlight(
    key,
    async flight => {
      flightSignal = flight.signal
      try {
        // Pre-send work (target validation) honours the flight signal, as every production task does.
        await new Promise<void>(resolve => {
          void preSend.promise.then(resolve)
          flight.signal.addEventListener('abort', () => resolve(), { once: true })
        })
        flight.commitSend()
        sent += 1
        return 'sent'
      } finally {
        settled.resolve()
      }
    },
    { persist: true, runId, signal: ctrl.signal },
  )
  ctrl.abort(new Error('caller cancelled'))
  await assert.rejects(waiter, /caller cancelled/)
  assert.equal(flightSignal?.aborted, true, 'sole pre-send waiter detached: the flight is aborted')
  await settled.promise
  assert.equal(sent, 0, 'commitSend refuses an aborted flight')
  runAllRunDisposers(runId)
})

test('refresh flight: once sent, the flight outlives every detached waiter and persists the rotated token', async () => {
  const key = freshKey()
  const runId = `run-${randomUUID()}`
  recordPersonaRefreshToken(key, 'rt-0', runId)
  const upstream = deferred()
  const persisted = deferred()
  const replayed: string[] = []
  let flightSignal: AbortSignal | undefined
  const rotate = (signal: AbortSignal | undefined, gate: Promise<void>) =>
    joinRunRefreshFlight(
      key,
      async flight => {
        flightSignal = flight.signal
        const token = latestPersonaRefreshToken(key, null)!
        flight.commitSend()
        replayed.push(token)
        await gate
        recordPersonaRefreshToken(key, `${token}-next`, runId)
        persisted.resolve()
        return token
      },
      { persist: true, runId, signal },
    )
  const ctrl = new AbortController()
  const waiter = rotate(ctrl.signal, upstream.promise)
  await Promise.resolve()
  ctrl.abort(new Error('run refreshers stopped'))
  await assert.rejects(waiter, /run refreshers stopped/)
  assert.equal(flightSignal?.aborted, false, 'a sent flight is never aborted')
  upstream.resolve()
  await persisted.promise
  await new Promise(resolve => setImmediate(resolve)) // let the sent flight settle and unregister
  assert.equal(
    latestPersonaRefreshToken(key, null),
    'rt-0-next',
    'rotated token recorded with zero waiters',
  )
  assert.equal(
    await rotate(undefined, Promise.resolve()),
    'rt-0-next',
    'the next flight replays the rotated token',
  )
  assert.deepEqual(replayed, ['rt-0', 'rt-0-next'], 'no refresh token is ever replayed twice')
  runAllRunDisposers(runId)
})

test('refresh flight: same-run waiters are ref-counted; one detaching never aborts the shared flight', async () => {
  const key = freshKey()
  const runId = `run-${randomUUID()}`
  const gate = deferred()
  let starts = 0
  let flightSignal: AbortSignal | undefined
  const task = async (flight: { signal: AbortSignal }) => {
    starts += 1
    flightSignal = flight.signal
    await gate.promise
    return 'fresh'
  }
  const ctrlA = new AbortController()
  const ctrlB = new AbortController()
  const a = joinRunRefreshFlight(key, task, { persist: true, runId, signal: ctrlA.signal })
  const b = joinRunRefreshFlight(key, task, { persist: true, runId, signal: ctrlB.signal })
  ctrlA.abort(new Error('timer tick cancelled'))
  await assert.rejects(a, /timer tick cancelled/)
  assert.equal(flightSignal?.aborted, false, 'a live waiter keeps the pre-send flight running')
  gate.resolve()
  assert.equal(await b, 'fresh')
  assert.equal(starts, 1, 'the joiner never started a second upstream refresh')
  assert.equal(
    drainJoinedIndependentSignalCount(runId),
    1,
    'joined_independent_signal counted once',
  )
  assert.equal(drainJoinedIndependentSignalCount(runId), 0, 'drain resets the tally')
  runAllRunDisposers(runId)
})

test('refresh flight: a kill-switch trip detaches only its run and never cancels another run flight', async () => {
  const key = freshKey()
  const runA = `run-a-${randomUUID()}`
  const runB = `run-b-${randomUUID()}`
  const gate = deferred()
  let flightSignalB: AbortSignal | undefined
  const order: string[] = []
  const b = joinRunRefreshFlight(
    key,
    async flight => {
      flightSignalB = flight.signal
      order.push('b:start')
      await gate.promise
      return 'b'
    },
    { persist: true, runId: runB, signal: new AbortController().signal },
  )
  const ctrlA = new AbortController()
  const a = joinRunRefreshFlight(
    key,
    async () => {
      order.push('a:start')
      return 'a'
    },
    { persist: true, runId: runA, signal: ctrlA.signal },
  )
  const tripped = new KillSwitchTrippedError({
    active: true,
    reason: 'operator halt',
    trippedBy: 'test',
    trippedAt: 1,
    tenantId: 'tenant-a',
    generation: 1,
  })
  ctrlA.abort(tripped)
  await assert.rejects(a, (err: unknown) => err === tripped)
  assert.equal(
    flightSignalB?.aborted,
    false,
    "run A's kill-switch trip never touches run B's flight",
  )
  gate.resolve()
  assert.equal(await b, 'b')
  assert.deepEqual(order, ['b:start'], 'run A detached while queued and never started its task')
  assert.equal(drainJoinedIndependentSignalCount(runA), 0, 'cross-run callers never join')
  runAllRunDisposers(runA)
  runAllRunDisposers(runB)
})
