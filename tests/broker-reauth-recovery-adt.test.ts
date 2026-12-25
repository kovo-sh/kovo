/**
 * C99 M2 typed persona recovery: every broker re-auth settles one exhaustive `PersonaRecoveryOutcome`; a thrown
 * handler is surfaced (`broker.persona_reauth.failed_surfaced`) with its error class, and a kill-switch trip
 * propagates instead of being swallowed into `failed`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { KillSwitchTrippedError } from '../src/server/kill-switch.ts'
import { emptyState } from '../src/server/core/kill-switch/kill-switch-state.ts'
import type { ReauthOutcome } from '../src/server/boundary/auth/session-liveness.ts'
import { CANONICAL_LOGIN, IsolatedSessionCache } from '../src/server/broker-session-isolation.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerReauthHandler } from '../src/server/boundary/transport/broker-types.ts'
import {
  invokeBrokerReauth,
  type PersonaReauthSurface,
  refreshBrokerPersonaHeadersForRetry,
} from '../src/server/boundary/transport/broker-reauth-recovery.ts'
import { UNATTRIBUTED_GENERATION } from '../src/server/boundary/auth/persona-auth-types.ts'
import { expiredAt } from './helpers/refresh-trigger.ts'

const ORIGIN = 'https://app.reauth-recovery.example'
const SURFACED = 'broker.persona_reauth.failed_surfaced'

function recordingSurface(): {
  surface: PersonaReauthSurface
  events: Array<{ kind: string; detail: unknown }>
} {
  const events: Array<{ kind: string; detail: unknown }> = []
  const store = {
    event: (_run: string | null, kind: string, _msg: string, detail?: unknown) =>
      void events.push({ kind, detail }),
  }
  return { surface: { store, runKey: 'run-adt' }, events }
}

const killTrip = () =>
  new KillSwitchTrippedError({
    ...emptyState(1),
    active: true,
    reason: 'operator halt',
    trippedAt: 1,
  })

function invoke(handler: BrokerReauthHandler, surface: PersonaReauthSurface) {
  return invokeBrokerReauth({
    handler,
    personaHandle: 'alice',
    runId: 'run-adt',
    origin: ORIGIN,
    trigger: expiredAt(1),
    signal: undefined,
    surface,
  })
}

function retry(
  reauthHandler: BrokerReauthHandler,
  surface: PersonaReauthSurface,
  callerSignal?: AbortSignal,
) {
  const cleared: Array<Record<string, string> | null> = []
  const pending = refreshBrokerPersonaHeadersForRetry({
    ...{
      runId: 'run-adt',
      initialOrigin: ORIGIN,
      urlOrigin: ORIGIN,
      personaHandle: 'alice',
      isolatedKey: null,
      servedIsolated: null,
      servedGeneration: UNATTRIBUTED_GENERATION,
    },
    ...{
      isolatedSessions: new IsolatedSessionCache(),
      universe: CANONICAL_LOGIN,
      reauthHandler,
      callerSignal,
      surface,
    },
    rebuildSharedHeaders: () => ({ Authorization: 'Bearer fresh' }),
    clearJarCookies: rebuilt => void cleared.push(rebuilt),
  })
  return { pending, cleared }
}

test('every typed ReauthOutcome maps onto exactly one PersonaRecoveryOutcome', async () => {
  const { surface, events } = recordingSurface()
  const cases: Array<[ReauthOutcome, unknown]> = [
    [{ kind: 'refreshed' }, { kind: 'recovered', rebuilt: null, credential: 'rotated' }],
    [{ kind: 'already_fresh' }, { kind: 'recovered', rebuilt: null, credential: 'current' }],
    [{ kind: 'unchanged' }, { kind: 'failed', errorClass: null }],
    [{ kind: 'skipped', reason: 'no_handler' }, { kind: 'unconfigured' }],
    [{ kind: 'skipped', reason: 'aborted' }, { kind: 'aborted' }],
    [
      { kind: 'skipped', reason: 'paced' },
      { kind: 'failed', errorClass: null },
    ],
    [
      { kind: 'failed', reason: 'refresh_failed', errorClass: 'ECONNRESET' },
      { kind: 'failed', errorClass: 'ECONNRESET' },
    ],
    [
      { kind: 'failed', reason: 'refresh_failed' },
      { kind: 'failed', errorClass: 'refresh_failed' },
    ],
  ]
  for (const [outcome, expected] of cases)
    assert.deepEqual(await invoke(async () => outcome, surface), expected)
  assert.deepEqual(events, [], 'typed outcomes are never surfaced as throws')
})

test('a thrown handler settles failed with its error class and surfaces exactly one event (0 silent erasures)', async () => {
  const { surface, events } = recordingSurface()
  const boom = Object.assign(new Error('secret-bearing message tok_abc'), { code: 'LOGIN_BROKEN' })
  const outcome = await invoke(async () => {
    throw boom
  }, surface)
  assert.deepEqual(outcome, { kind: 'failed', errorClass: 'LOGIN_BROKEN' })
  assert.equal(events.length, 1)
  assert.equal(events[0]!.kind, SURFACED)
  assert.deepEqual(events[0]!.detail, {
    persona: 'alice',
    errorClass: 'LOGIN_BROKEN',
    origin: ORIGIN,
  })
  assert.ok(
    !JSON.stringify(events).includes('tok_abc'),
    'the error message never reaches the event',
  )
})

test('a KillSwitchTrippedError propagates immediately (never swallowed into failed, never surfaced)', async () => {
  const { surface, events } = recordingSurface()
  await assert.rejects(
    invoke(async () => Promise.reject(killTrip()), surface),
    KillSwitchTrippedError,
  )
  const { pending, cleared } = retry(async () => Promise.reject(killTrip()), surface)
  await assert.rejects(pending, KillSwitchTrippedError)
  assert.deepEqual(events, [])
  assert.deepEqual(cleared, [], 'a halted re-auth never clears the jar')
})

test('retry path: recovered rebuilds headers; throw, no handler, and abort fail closed without a rebuild', async () => {
  const { surface, events } = recordingSurface()
  const ok = retry(async () => ({ kind: 'refreshed' }), surface)
  assert.deepEqual(await ok.pending, {
    kind: 'recovered',
    rebuilt: { Authorization: 'Bearer fresh' },
    credential: 'rotated',
  })
  assert.deepEqual(ok.cleared, [{ Authorization: 'Bearer fresh' }])

  const threw = retry(async () => Promise.reject(new TypeError('x')), surface)
  assert.deepEqual(await threw.pending, { kind: 'failed', errorClass: 'TypeError' })
  assert.deepEqual(threw.cleared, [])
  assert.deepEqual(
    events.map(e => e.kind),
    [SURFACED],
  )

  const noHandler = await refreshBrokerPersonaHeadersForRetry({
    ...{
      runId: 'run-adt',
      initialOrigin: ORIGIN,
      urlOrigin: ORIGIN,
      personaHandle: 'alice',
      isolatedKey: null,
      servedIsolated: null,
      servedGeneration: UNATTRIBUTED_GENERATION,
    },
    ...{ isolatedSessions: new IsolatedSessionCache(), universe: CANONICAL_LOGIN, surface },
    rebuildSharedHeaders: () => assert.fail('no rebuild without a handler'),
    clearJarCookies: () => assert.fail('no jar clear without a handler'),
  })
  assert.deepEqual(noHandler, { kind: 'failed', errorClass: null })

  const aborted = retry(async () => ({ kind: 'refreshed' }), surface, AbortSignal.abort())
  assert.deepEqual(await aborted.pending, { kind: 'aborted' })
  const controller = new AbortController()
  const hanging = retry(() => new Promise<ReauthOutcome>(() => {}), surface, controller.signal)
  controller.abort()
  assert.deepEqual(await hanging.pending, { kind: 'aborted' })
  assert.deepEqual(hanging.cleared, [])
})

test('invalidate-and-remint surfaces a thrown re-auth instead of erasing it into reminted=false', async () => {
  const events: Array<{ kind: string; detail: unknown }> = []
  const storage = {
    insertSecondOrderCanary: () => assert.fail('no canary'),
    event: (_run: string | null, kind: string, _msg: string, detail?: unknown) =>
      void events.push({ kind, detail }),
  }
  const broker = new RequestBroker({
    storage,
    reauth: async () => {
      throw new RangeError('login form drifted')
    },
  })
  const out = await broker.invalidateAndRemintPersonaSession({
    personaHandle: 'alice',
    runId: 'run-adt',
    origin: ORIGIN,
  })
  assert.equal(out.reminted, false)
  const surfaced = events.filter(e => e.kind === SURFACED)
  assert.deepEqual(
    surfaced.map(e => e.detail),
    [{ persona: 'alice', errorClass: 'RangeError', origin: ORIGIN }],
  )

  const halted = new RequestBroker({ storage, reauth: async () => Promise.reject(killTrip()) })
  await assert.rejects(
    halted.invalidateAndRemintPersonaSession({ personaHandle: 'alice', runId: 'run-adt' }),
    KillSwitchTrippedError,
  )
  broker.closeTransport()
  halted.closeTransport()
})
