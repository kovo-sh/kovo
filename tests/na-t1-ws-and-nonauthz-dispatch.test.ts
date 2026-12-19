/**
 * Rung-1 (<5s, no network): host adapter wiring of `kovo.ws` `untilFirstNext` and three non-authz custody shapers.
 *
 *   1. `kovo.ws`: `untilFirstNext: true` reaches the broker plan (`graphqlSubscription.untilFirstNext`); a
 *      non-boolean value or a non-GraphQL / mismatched conversation fails closed.
 *   2. `serial_twin_race`: distinct fresh-state ids + host readbacks settle a genuine race; the clean twin
 *      (`parallelDelta <= serialDelta`), a shared state, and unbracketed readbacks reject (0 FP).
 *   3. `timing_dose`: host-carried trials settle under any registered linear mechanism; unregistered or empty
 *      mechanisms fail closed in the kernel.
 *   4. `browser_exec`: host-minted sink nonce + attested binding + clean twin are forwarded; a missing twin or a
 *      reflection-only probe rejects (0 FP).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import type { BrowserExecutionAttestation } from '../src/server/boundary/browser/scoped-browser-types.ts'
import {
  normalizeProveWsCall,
  planProveWebsocket,
  ProveWsRequestError,
} from '../src/server/verify/coding-prove/prove-ws-external.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import type {
  CustodyAttestedNavigation,
  CustodyBrowserSinkCustody,
  RaceStateCustody,
} from '../src/server/verify/inline/non-authz-custody-observations.ts'
import { attestedBrowserExecInput } from '../src/server/verify/inline/non-authz-custody-observations.ts'
import {
  dispatchNonAuthzCustody,
  serialTwinRaceCustodyRequest,
} from '../src/server/verify/inline/non-authz-dispatch.ts'
import { timingDoseTrials } from '../src/server/verify/inline/timing-dose-carriers.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'

const ORIGIN = 'http://127.0.0.1:9'
const RUN_ID = 'run-na-t1'

describe('kovo.ws untilFirstNext', () => {
  const scope = {
    targetOrigin: ORIGIN,
    allowedOrigins: new Set([ORIGIN]),
    canaryOrigins: new Set<string>(),
  }
  const subscribe = (type: string) => ({
    id: '7',
    type,
    payload: { query: 'subscription { feed }', variables: { room: 'H1' }, operationName: 'Feed' },
  })

  it('passes untilFirstNext to the broker GraphQL-over-WS plan', () => {
    const call = normalizeProveWsCall('alice', {
      url: '/graphql',
      protocol: 'graphql-transport-ws',
      subscribeMessage: subscribe('subscribe'),
      untilFirstNext: true,
    })
    assert.equal(call.untilFirstNext, true)
    const plan = planProveWebsocket(call, scope, t => t.replace('H1', 'room-9'))
    assert.deepEqual(plan.graphqlSubscription, {
      dialect: 'graphql-ws',
      query: 'subscription { feed }',
      variables: { room: 'room-9' },
      operationName: 'Feed',
      untilFirstNext: true,
    })
    assert.equal(plan.sendMessages, undefined)
    // Legacy subprotocol `graphql-ws` = the subscriptions-transport-ws dialect (`start` frames).
    const legacy = planProveWebsocket(
      {
        url: '/graphql',
        protocol: 'graphql-ws',
        subscribeMessage: JSON.stringify(subscribe('start')),
        untilFirstNext: true,
      },
      scope,
      t => t,
    )
    assert.equal(legacy.graphqlSubscription?.dialect, 'subscriptions-transport-ws')
    assert.equal(legacy.graphqlSubscription?.untilFirstNext, true)
  })

  it('untilFirstNext: false keeps the raw script-composed frame path', () => {
    const plan = planProveWebsocket(
      {
        url: '/ws',
        protocol: 'graphql-transport-ws',
        subscribeMessage: subscribe('subscribe'),
        untilFirstNext: false,
      },
      scope,
      t => t,
    )
    assert.equal(plan.graphqlSubscription, undefined)
    assert.deepEqual(plan.sendMessages, [JSON.stringify(subscribe('subscribe'))])
  })

  it('an omitted protocol defaults to graphql-transport-ws; an explicit protocol stays authoritative', () => {
    for (const protocol of [undefined, '', '  ']) {
      const plan = planProveWebsocket(
        {
          url: '/graphql',
          ...(protocol === undefined ? {} : { protocol }),
          subscribeMessage: subscribe('subscribe'),
          untilFirstNext: true,
        },
        scope,
        t => t,
      )
      assert.equal(plan.graphqlSubscription?.dialect, 'graphql-ws', `protocol ${String(protocol)}`)
      assert.equal(plan.subprotocols, undefined)
    }
    // The default dialect speaks `subscribe` frames: a legacy `start` frame needs the explicit legacy protocol.
    assert.throws(
      () =>
        planProveWebsocket(
          { url: '/graphql', subscribeMessage: subscribe('start'), untilFirstNext: true },
          scope,
          t => t,
        ),
      (e: unknown) => e instanceof ProveWsRequestError && /graphql-transport-ws/.test(e.message),
    )
    const explicit = planProveWebsocket(
      {
        url: '/graphql',
        protocol: 'graphql-ws',
        subscribeMessage: subscribe('start'),
        untilFirstNext: true,
      },
      scope,
      t => t,
    )
    assert.equal(explicit.graphqlSubscription?.dialect, 'subscriptions-transport-ws')
    // Without untilFirstNext an omitted protocol stays an offer-free raw socket (no default injected).
    const raw = planProveWebsocket(
      { url: '/graphql', subscribeMessage: subscribe('subscribe') },
      scope,
      t => t,
    )
    assert.equal(raw.subprotocols, undefined)
    assert.equal(raw.graphqlSubscription, undefined)
  })

  it('rejects a non-boolean untilFirstNext and unplannable conversations (fail closed)', () => {
    for (const bad of ['true', 1, null]) {
      assert.throws(
        () => normalizeProveWsCall({ url: '/ws', untilFirstNext: bad }),
        (e: unknown) => e instanceof ProveSandboxApiMisuseError && /untilFirstNext/.test(e.message),
      )
    }
    const invalid = (req: Parameters<typeof planProveWebsocket>[0]) =>
      assert.throws(
        () => planProveWebsocket(req, scope, t => t),
        (e: unknown) => e instanceof ProveWsRequestError && e.code === 'invalid_request',
      )
    const base = { url: '/graphql', untilFirstNext: true } as const
    invalid({ ...base, protocol: 'chat.v1', subscribeMessage: subscribe('subscribe') })
    invalid({ ...base, protocol: 'graphql-transport-ws', subscribeMessage: subscribe('start') })
    invalid({ ...base, protocol: 'graphql-transport-ws', subscribeMessage: { type: 'subscribe' } })
    invalid({ ...base, protocol: 'graphql-transport-ws', subscribeMessage: 'not json' })
    invalid({
      ...base,
      protocol: 'graphql-transport-ws',
      subscribeMessage: subscribe('subscribe'),
      initMessage: { type: 'start' },
    })
    invalid({
      ...base,
      protocol: 'graphql-transport-ws',
      subscribeMessage: subscribe('subscribe'),
      messages: ['x'],
    })
    // A script `connection_init` rides the conversation as its init payload (VS-FIX-5B).
    const carried = planProveWebsocket(
      {
        ...base,
        protocol: 'graphql-transport-ws',
        subscribeMessage: subscribe('subscribe'),
        initMessage: { type: 'connection_init', payload: { token: 'x' } },
      },
      scope,
      t => t,
    )
    assert.deepEqual(carried.graphqlSubscription?.initPayload, { token: 'x' })
  })
})

describe('serial_twin_race custody adapter', () => {
  const EMPTY_SHA256 = createHash('sha256').update('').digest('hex')
  type Arm = { exchangeId: string; status: number }
  const record = (
    t: TranscriptStore,
    method: string,
    path: string,
    status: number,
    body: unknown,
    startedAt: number,
    durationMs: number,
  ): Arm => {
    const text = JSON.stringify(body)
    const rec = t.record({
      op: 'http',
      startedAt,
      durationMs,
      request: {
        origin: ORIGIN,
        method,
        pathAndQuery: path,
        headers: {},
        bodyBytes: 0,
        bodySha256: EMPTY_SHA256,
        personaHandle: 'alice',
        nonce: 'n',
      },
      response: {
        status,
        headers: {},
        bodyBytes: text.length,
        bodySha256: '1'.repeat(64),
        mediaType: 'application/json',
      },
      body: text,
    })
    return { exchangeId: rec.exchangeId, status }
  }

  /** Parallel burst of 3 (all accepted) then a serial twin of 3 (1 accepted, 2 semantic refusals). */
  function scenario(parallelAfter: number) {
    const t = new TranscriptStore(undefined, { runId: RUN_ID })
    const read = (n: number, at: number) =>
      record(t, 'GET', '/wallet', 200, { wallet: { balance: n } }, at, 5)
    const pBefore = read(100, 900)
    const burst = [0, 1, 2].map(i =>
      record(t, 'POST', '/redeem', 200, { redeemed: true }, 1000 + i, 50),
    )
    const pAfter = read(parallelAfter, 1100)
    const sBefore = read(100, 1900)
    const serial = [0, 1, 2].map(i =>
      record(
        t,
        'POST',
        '/redeem',
        i === 0 ? 200 : 409,
        i === 0 ? { redeemed: true } : { used: true },
        2000 + i * 20,
        10,
      ),
    )
    const sAfter = read(90, 2100)
    const fresh: RaceStateCustody = {
      kind: 'fresh_twins',
      statePath: ['wallet', 'balance'],
      parallel: {
        freshStateId: 'state-a',
        freshStateToken: 'a',
        beforeReadId: pBefore.exchangeId,
        afterReadId: pAfter.exchangeId,
      },
      serial: {
        freshStateId: 'state-b',
        freshStateToken: 'b',
        beforeReadId: sBefore.exchangeId,
        afterReadId: sAfter.exchangeId,
      },
    }
    const run = (state: RaceStateCustody) => {
      const req = serialTwinRaceCustodyRequest({
        transcript: t,
        batchId: 'b1',
        burst,
        serial,
        state,
      })
      return { req, out: dispatchNonAuthzCustody(req) }
    }
    return { fresh, run, pBefore }
  }

  it('forwards distinct fresh-state ids + numeric readbacks and confirms a genuine race', () => {
    const { fresh, run } = scenario(70)
    const { req, out } = run(fresh)
    assert.equal(req.family, 'protocol_state')
    const input =
      req.family === 'protocol_state' && req.input.oracle === 'serial_twin_race'
        ? req.input.input
        : null
    assert.ok(input)
    assert.deepEqual(
      [
        input.parallelBatch?.freshStateId,
        input.parallelBatch?.stateBefore,
        input.parallelBatch?.stateAfter,
      ],
      ['state-a', 100, 70],
    )
    assert.deepEqual(
      [
        input.serialControlTwin?.freshStateId,
        input.serialControlTwin?.stateBefore,
        input.serialControlTwin?.stateAfter,
      ],
      ['state-b', 100, 90],
    )
    assert.equal(out.confirmed, true, out.reason)
    assert.equal(out.reasonCode, 'confirmed')
  })

  it('rejects the clean twin, a shared state and unbracketed readbacks (0 FP)', () => {
    const clean = scenario(90)
    const cleanOut = clean.run(clean.fresh).out
    assert.equal(cleanOut.confirmed, false)
    assert.equal(cleanOut.reasonCode, 'serial_twin_race_parallel_delta_not_exceeding')

    const race = scenario(70)
    assert.equal(
      race.run({ kind: 'shared_state' }).out.reasonCode,
      'serial_twin_race_serial_not_fresh_state',
    )
    if (race.fresh.kind !== 'fresh_twins') throw new Error('fixture')
    const sameState = { ...race.fresh, serial: { ...race.fresh.serial, freshStateId: 'state-a' } }
    assert.equal(race.run(sameState).out.reasonCode, 'serial_twin_race_serial_not_fresh_state')
    // An "after" readback recorded before the burst never brackets it -> no numeric readback.
    const unbracketed = {
      ...race.fresh,
      parallel: { ...race.fresh.parallel, afterReadId: race.pBefore.exchangeId },
    }
    assert.equal(race.run(unbracketed).out.reasonCode, 'serial_twin_race_missing_state_readback')
    assert.equal(
      race.run({ ...race.fresh, statePath: ['wallet', 'missing'] }).out.reasonCode,
      'serial_twin_race_missing_state_readback',
    )
  })
})

describe('timing_dose custody adapter', () => {
  // 6 samples per dose, interleaved; latency = 20ms + dose + small non-trending jitter.
  const order = [0, 1, 2, 2, 0, 1, 1, 2, 0, 0, 2, 1, 2, 1, 0, 1, 0, 2]
  const jitter = [3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3, 2, 3]
  const t = new TranscriptStore(undefined, { runId: RUN_ID })
  // Host-recorded request bytes: only the dose numeral inside the injected construct varies across arms.
  const arms = order.map((dose, i) => {
    const request = {
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: `/items?id=${encodeURIComponent(`1 AND sleep(${dose})`)}&page=1`,
      headers: {},
      bodyBytes: 0,
      bodySha256: '0'.repeat(64),
      nonce: `n${i}`,
    }
    const rec = t.record({ op: 'http', startedAt: 1000 + i * 3000, durationMs: 0, request })
    return {
      doseSeconds: dose,
      exchangeId: rec.exchangeId,
      durationMs: 20 + dose * 1000 + jitter[i]!,
    }
  })
  const trials = timingDoseTrials(
    arms.map(a => {
      const q = t.get(a.exchangeId)?.request
      return {
        seq: t.get(a.exchangeId)?.seq ?? Number.NaN,
        doseSeconds: a.doseSeconds,
        latencyMs: a.durationMs,
        ...{ completed: true, status: 200, trialDeadlineMs: 60_000 },
        req: q
          ? { ...q, requestHeaders: q.headers, requestBody: t.requestBody(a.exchangeId) }
          : null,
      }
    }),
  )
  const run = (mechanism: string) =>
    dispatchNonAuthzCustody({
      family: 'timing_dose',
      input: { mechanism, baselineCarrier: '1', trials },
    })

  it('settles host-carried trials under every registered linear mechanism', () => {
    for (const mechanism of [
      'mysql_sleep',
      'pg_sleep',
      'mssql_waitfor_delay',
      'oracle_dbms_sleep',
      'shell_sleep',
    ]) {
      const out = run(mechanism)
      assert.equal(out.confirmed, true, `${mechanism}: ${out.reasonCode}`)
      assert.equal(out.reasonCode, 'timing_dose_confirmed')
    }
  })

  it('fails closed on unregistered, banned or empty mechanisms', () => {
    assert.equal(run('mssql_waitfor').reasonCode, 'timing_dose_mechanism_unknown')
    assert.equal(run('').reasonCode, 'timing_dose_mechanism_unknown')
    assert.equal(run('mysql_benchmark').reasonCode, 'timing_dose_mechanism_unknown')
    assert.equal(run('timing').confirmed, false)
  })
})

describe('browser_exec custody adapter', () => {
  const NONCE = 'Kx7_q2Lm9Pz-R4tW8vYb3Nc'
  const attestation = (calls: number, rejected = 0): BrowserExecutionAttestation => ({
    nonce: NONCE,
    bindingName: '__kovoSink',
    verified: calls > 0,
    callbackCount: calls,
    rejectedAttempts: rejected,
    shortAlias: { status: 'unattached' },
    priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
    attestedSinks: calls > 0 ? ['eval'] : [],
    sinkTagsOmitted: 0,
    frameOrigin: calls > 0 ? ORIGIN : null,
    attestedAt: calls > 0 ? 5_050 : null,
    callbacks: Array.from({ length: calls }, () => ({
      frameUrl: `${ORIGIN}/search`,
      runtimeOrigin: ORIGIN,
      attestedAt: 5_050,
      channel: 'isolated_binding',
    })),
  })
  const nav = (
    id: string,
    at: number,
    a: BrowserExecutionAttestation,
  ): CustodyAttestedNavigation => ({
    navigationId: id,
    browserContextId: `ctx-${id}`,
    persona: 'alice',
    origin: ORIGIN,
    pathTemplate: '/search',
    startedAtMs: at,
    endedAtMs: at + 100,
    bindingInstalled: true,
    carriesNonce: false,
    attestation: a,
    documentLoad: { finalUrl: `${ORIGIN}/search`, status: 200 },
  })
  const custody = (over: Partial<CustodyBrowserSinkCustody> = {}): CustodyBrowserSinkCustody => ({
    runId: RUN_ID,
    sinkNonce: NONCE,
    probe: nav('nav-probe', 5_000, attestation(1)),
    cleanTwin: nav('nav-twin', 6_000, attestation(0)),
    write: null,
    reflectedInMarkup: false,
    ...over,
  })
  const run = (sinkCustody: CustodyBrowserSinkCustody) => {
    const input = attestedBrowserExecInput({
      runId: RUN_ID,
      vulnClass: 'xss_dom',
      targetOrigin: ORIGIN,
      custody: sinkCustody,
    })
    const req = { family: 'browser_exec', input } as const
    return { req, out: dispatchNonAuthzCustody(req) }
  }

  it('forwards the host-minted sink nonce, attested binding and clean twin and confirms', () => {
    const { req, out } = run(custody())
    assert.equal(req.family, 'browser_exec')
    if (req.family !== 'browser_exec') return
    assert.deepEqual(req.input.sinkNonce, { runId: RUN_ID, nonce: NONCE })
    assert.equal(req.input.probe.bindingInstalled, true)
    assert.equal(req.input.probe.witnesses[0]?.context, 'isolated_binding')
    assert.equal(req.input.cleanTwin?.navigationId, 'nav-twin')
    assert.equal(out.confirmed, true, out.reasonCode)
    assert.equal(out.witnessId, 'nav-probe')
  })

  it('rejects a missing clean twin, reflection only, a firing twin and a foreign run (0 FP)', () => {
    assert.equal(run(custody({ cleanTwin: null })).out.reasonCode, 'xss_missing_clean_twin')
    const reflectedOnly = custody({
      probe: nav('nav-probe', 5_000, attestation(0)),
      reflectedInMarkup: true,
    })
    assert.equal(run(reflectedOnly).out.reasonCode, 'xss_raw_reflection_only')
    // A forged (rejected) binding call is never a witness.
    const forged = custody({ probe: nav('nav-probe', 5_000, attestation(0, 2)) })
    assert.equal(run(forged).out.confirmed, false)
    const firing = custody({ cleanTwin: nav('nav-twin', 6_000, attestation(1)) })
    assert.equal(run(firing).out.reasonCode, 'xss_clean_twin_fired')
    assert.equal(run(custody({ runId: 'other-run' })).out.reasonCode, 'xss_nonce_run_mismatch')
  })
})
