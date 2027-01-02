/**
 * BFP-B1: `kovo.diff` `control` / `probe` page jars fork the round jar (`forkFromRound`) over a real `RequestBroker` +
 * in-process transport ($0, no Chromium, no network, well under 5s). The page scope is the live lease's own
 * (`liveJarScopeOf` over the real `openPlaywrightRoundRecorder` tap, read inside real `runDiffArms` phases):
 *
 *  (a) a `control` / `probe` page's jar starts with the round jar's cookies (session + double-submit CSRF cookie);
 *  (b) a `Set-Cookie` rotation on the `control` fork never reaches the `probe` fork or the round jar (nor the reverse);
 *  (c) a page opened outside every `kovo.diff` (or in `setup`) keeps riding the round jar itself.
 *
 * A fork is jar-only: it rides the persona's existing upstream session (never an isolated `control` login).
 */
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { liveJarScopeOf } from '../src/server/boundary/browser/scoped-browser-live-page-jar.ts'
import type { WireTapBrokerScope } from '../src/server/boundary/browser/wire-tap.ts'
import type {
  BrokerHttpRequest,
  Grant,
  PublicAddress,
} from '../src/server/boundary/transport/broker.ts'
import { resolveIsolatedSessionKey } from '../src/server/broker-session-isolation.ts'
import {
  NO_BROWSER_RECEIPT,
  runDiffArms,
  type DiffArmCallbacks,
  type KovoDiffDeps,
} from '../src/server/verify/coding-prove/prove-diff.ts'
import { newRoundPhaseLedger } from '../src/server/verify/coding-prove/prove-phase-ledger.ts'
import { NO_READBACKS } from '../src/server/verify/coding-prove/prove-phase-runner.ts'
import { recordScopedExchange } from '../src/server/verify/coding-prove/prove-exchange-scope.ts'
import { openPlaywrightRoundRecorder } from '../src/server/verify/coding-prove/prove-playwright-round-recorder.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { barrierQuiescePort, testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'

const ORIGIN = 'https://app.fork-jar.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const RUN = 'run-bfp-b1-fork'
const ASSIGNMENT = 'a1'

/** `/set/<name>/<value>` answers `Set-Cookie: <name>=<value>`; every hop records the `Cookie` it presented. */
function harness() {
  const wire: string[] = []
  const transport = async (
    url: URL,
    _address: unknown,
    _signal: unknown,
    options?: { headers?: Record<string, string> },
  ) => {
    const cookie =
      Object.entries(options?.headers ?? {}).find(([k]) => k.toLowerCase() === 'cookie')?.[1] ?? ''
    wire.push(cookie)
    const [, verb, name, value] = url.pathname.split('/')
    const headers: Record<string, string> = { 'content-type': 'application/json' }
    if (verb === 'set' && name && value) headers['set-cookie'] = `${name}=${value}; Path=/; Secure`
    return { status: 200, headers, body: '{"ok":true}' }
  }
  const grant: Grant = {
    origin: ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 1000,
    canRead: o => o === ORIGIN,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
  }
  const broker = new SealedRunBroker({
    resolve: async () => [PUBLIC_ADDR],
    transport: transport as never,
  })
  /** One hop on `scope` (a page's `liveJarScopeOf`), returning the `Cookie` header it presented. */
  const send = async (path: string, scope: WireTapBrokerScope): Promise<string> => {
    const { runId, assignmentId, session, sessionGroupRole, forkFromRound } = scope
    const req: BrokerHttpRequest = {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: path,
      ...(runId !== undefined ? { runId } : {}),
      ...(assignmentId !== undefined ? { assignmentId } : {}),
      ...(session !== undefined ? { session } : {}),
      ...(sessionGroupRole !== undefined ? { sessionGroupRole } : {}),
      ...(forkFromRound !== undefined ? { forkFromRound } : {}),
    }
    await broker.executeHttp(req, grant, AbortSignal.timeout(5_000))
    return wire.at(-1) ?? ''
  }
  return { broker, send, close: () => broker.closeTransport() }
}

/** A structural proof round whose real round tap keys the round jar under `ASSIGNMENT`. */
function roundTap() {
  const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun(RUN)
  const core = testProveHostCore({
    runId: RUN,
    originQuiesce: barrierQuiescePort(barrier, ASSIGNMENT),
  })
  const state = { session: 'r1:7', exchanges: [], seq: 0 } as unknown as RoundState
  const tap = openPlaywrightRoundRecorder(core, state, CANONICAL_DIAL)
  /** The page scope a `user.newPage()` opened in the calling async context rides. */
  const pageScope = () => liveJarScopeOf(RUN, tap, tap.scopeRef, CANONICAL_LOGIN)
  return { tap, pageScope }
}

/** A real `kovo.diff`; `phase(name)` records the page scope a phase opens and one exchange it is attributed to. */
function diffRunner(pageScope: () => WireTapBrokerScope) {
  const scopes: Record<string, WireTapBrokerScope> = {}
  let seq = 0
  const phase = (name: string) => () => {
    scopes[name] ??= pageScope()
    const recorded = {
      exchangeId: `x-${name}-${++seq}`,
      seq,
      method: 'GET',
      actorPersona: 'owner',
      usedHandles: [],
    }
    recordScopedExchange(recorded as unknown as RecordedProveExchange)
  }
  const deps: KovoDiffDeps = {
    gate: op => op(),
    callScript: async (fn, args) => (fn as (...a: unknown[]) => unknown)(...args),
    onCounter: undefined,
    bind: () => {},
    view: () => null,
    isOwnerCanary: () => false,
    isSinkHandle: () => false,
    isBlindExecHandle: () => false,
    readsFsSentinel: () => false,
    onStagedSentinelRead: () => {},
    afterControl: async () => {},
    observesBeforeProbe: () => true,
    afterProbe: async () => {},
    record: () => {},
    crossSite: { kind: 'none' },
  }
  const diff = (
    arms: Partial<Omit<DiffArmCallbacks, 'browserReceipt'>> & Pick<DiffArmCallbacks, 'probe'>,
  ) =>
    runDiffArms(deps, newRoundPhaseLedger(), {
      setup: null,
      control: null,
      readbacks: NO_READBACKS,
      browserReceipt: () => NO_BROWSER_RECEIPT,
      ...arms,
    })
  return { diff, phase, scopes }
}

describe('kovo.diff control / probe page jars fork the round jar', () => {
  test('(c) a page outside every kovo.diff, or in setup, rides the round jar itself', async () => {
    const { tap, pageScope } = roundTap()
    const outside = pageScope()
    assert.deepEqual(outside, { runId: RUN, session: tap.scopeRef, assignmentId: ASSIGNMENT })
    const { diff, phase, scopes: phases } = diffRunner(pageScope)
    await diff({
      setup: phase('setup'),
      control: phase('control'),
      readbacks: { kind: 'observe', observe: phase('observe') },
      probe: phase('probe'),
    })
    assert.deepEqual(phases['setup'], outside)
    assert.deepEqual(phases['observe'], outside)
    assert.deepEqual(phases['control'], {
      ...outside,
      sessionGroupRole: 'control',
      forkFromRound: tap.scopeRef,
    })
    assert.deepEqual(phases['probe'], {
      ...outside,
      sessionGroupRole: 'probe',
      forkFromRound: tap.scopeRef,
    })
  })

  test('(a) + (b) forks start from the round jar; a fork rotation reaches no sibling and not the round', async () => {
    const h = harness()
    const { pageScope } = roundTap()
    const round = pageScope()
    const { diff, phase, scopes } = diffRunner(pageScope)
    await diff({ control: phase('control'), probe: phase('probe') })
    const control = scopes['control']!
    const probe = scopes['probe']!
    try {
      // The round jar holds the session + double-submit CSRF cookies before any phase page opens.
      await h.send('/set/sid/ROUND_SID', round)
      await h.send('/set/XSRF-TOKEN/ROUND_CSRF', round)

      // (a) the control fork's first hop presents the round's cookies.
      const controlFirst = await h.send('/plain', control)
      assert.match(controlFirst, /sid=ROUND_SID/)
      assert.match(controlFirst, /XSRF-TOKEN=ROUND_CSRF/)

      // (b) the control fork rotates its session + CSRF cookies: only the control fork sees them.
      await h.send('/set/sid/CONTROL_SID', control)
      await h.send('/set/XSRF-TOKEN/CONTROL_CSRF', control)
      const controlAfter = await h.send('/plain', control)
      assert.match(controlAfter, /sid=CONTROL_SID/)
      assert.match(controlAfter, /XSRF-TOKEN=CONTROL_CSRF/)

      const probeFirst = await h.send('/plain', probe)
      assert.match(probeFirst, /sid=ROUND_SID/, 'the probe fork starts from the round jar')
      assert.match(probeFirst, /XSRF-TOKEN=ROUND_CSRF/)
      assert.doesNotMatch(probeFirst, /CONTROL_/, 'a control rotation never reaches the probe fork')

      const roundAfter = await h.send('/plain', round)
      assert.match(roundAfter, /sid=ROUND_SID/)
      assert.doesNotMatch(roundAfter, /CONTROL_/, 'a fork never writes back into the round jar')

      // The reverse direction: a probe fork rotation reaches neither the control fork nor the round.
      await h.send('/set/sid/PROBE_SID', probe)
      assert.doesNotMatch(await h.send('/plain', control), /PROBE_SID/)
      assert.doesNotMatch(await h.send('/plain', round), /PROBE_SID/)

      // The browser mirror resolves the same fork jar the hops ride.
      const mirrored = (scope: WireTapBrokerScope) =>
        h.broker.sessionCookiesForBrowser(scope, ORIGIN).find(c => c.name === 'sid')?.value
      assert.equal(mirrored(control), 'CONTROL_SID')
      assert.equal(mirrored(probe), 'PROBE_SID')
      assert.equal(mirrored(round), 'ROUND_SID')

      // Round-end release disposes the round jar and its forks together.
      assert.equal(h.broker.releaseRoundSessionJar(RUN, round.session!), 3)
    } finally {
      h.close()
    }
  })

  test('a fork is jar-only: a control fork never mints an isolated upstream login', () => {
    const personaHandle = 'owner'
    const session = 'jar-0123456789abcdef0123456789ab'
    const fork = {
      session,
      sessionGroupRole: 'control',
      forkFromRound: session,
      assignmentId: ASSIGNMENT,
    }
    assert.equal(resolveIsolatedSessionKey(fork, { personaHandle }), null)
    // A host verification-group control (no fork) keeps its isolated control session.
    const { forkFromRound: _drop, ...hostControl } = fork
    assert.notEqual(resolveIsolatedSessionKey(hostControl, { personaHandle }), null)
  })
})
