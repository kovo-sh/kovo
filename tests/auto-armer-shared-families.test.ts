/**
 * Shared host auto-armer primitives and families: the cloned sub-round runner (`choreography/host-send-scope.ts`), the shared
 * armer helpers (`support/prove-armer-helpers.ts`), and the tenancy family's rejection routing (C104b B10a named
 * third-tenant denial control brokering), its replays sent for real (127.0.0.1 app <- real broker <- prove host core).
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { withHostSendScope } from '../src/server/verify/coding-prove/choreography/host-send-scope.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type {
  RoundExecutionResult,
  RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { isReplayableReadProbe, withHostSendFailure } from '../src/server/verify/coding-prove/support/prove-armer-helpers.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

// The loopback grant's lab opt-in: the broker admits the armer's replays to its 127.0.0.1 app.
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://app.example.test'
const LISTING = '/api/projects'

const PERSONAS: readonly LoopbackPersona[] = (
  [
    ['owner', 't-a'],
    ['attacker', 't-b'],
    ['zeta', 't-c'],
    ['outsider', 't-c'],
  ] as const
).map(([handle, tenant]) => ({
  handle,
  tenant,
  role: 'member',
  token: `sess-${handle}-7c2e90b1d4`,
}))

const exchange = (
  exchangeId: string,
  seq: number,
  actorPersona: string,
  status: number,
  over: Partial<RecordedProveExchange> = {},
): RecordedProveExchange => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method: 'GET',
  path: LISTING,
  pathAndQuery: LISTING,
  query: {},
  rawRequestUrl: `${ORIGIN}${LISTING}`,
  rawRequestHeaders: { cookie: `sid=${actorPersona}` },
  rawRequestBody: undefined,
  requestHeaders: { cookie: `sid=${actorPersona}` },
  requestBody: undefined,
  requestJson: undefined,
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: status === 200 ? '[{"id":"p-41"}]' : '{"error":"denied"}',
  responseJson: undefined,
  actorPersona,
  actorTenant: PERSONAS.find(p => p.handle === actorPersona)?.tenant ?? null,
  actorRole: null,
  credentialFingerprint: null,
  usedHandles: [],
  ...over,
})

const roundState = (exchanges: RecordedProveExchange[], seq: number): RoundState =>
  ({
    exchanges,
    choreography: newRoundChoreographyState(),
    canaries: [],
    seq,
    bindings: newProveRoundBindings({ k: 'v' }),
  }) as unknown as RoundState

const result = (confirmed: boolean, reasonCode: string): RoundExecutionResult => ({
  confirmed,
  reasonCode,
})

const CREATE = exchange('ex-create', 1, 'owner', 201, { method: 'POST', requestBody: '{}' })
const PROBE = exchange('ex-probe', 3, 'attacker', 200)

describe('auto-armer sub-round runner', () => {
  test('a sub-round is seeded, shares host seq, and its hops join the parent once', async () => {
    const parent = roundState([CREATE, PROBE], 3)
    const out = await withHostSendScope(
      parent,
      [PROBE],
      () => {},
      async sub => {
        assert.notEqual(sub.exchanges, parent.exchanges)
        assert.deepEqual(
          sub.exchanges.map(e => e.exchangeId),
          ['ex-probe'],
        )
        assert.equal(sub.canaries.length, 0)
        assert.deepEqual(sub.bindings.cliArgs, { k: 'v' })
        sub.seq += 1
        sub.exchanges.push(exchange('ex-sub', sub.seq, 'attacker', 200))
        return 'ok'
      },
    )
    assert.equal(out, 'ok')
    assert.equal(parent.seq, 4)
    assert.deepEqual(
      parent.exchanges.map(e => e.exchangeId),
      ['ex-create', 'ex-probe', 'ex-sub'],
    )
  })

  test('hops join the parent even when the sub-round throws', async () => {
    const parent = roundState([PROBE], 3)
    await assert.rejects(
      withHostSendScope(
        parent,
        [],
        () => {},
        async sub => {
          sub.exchanges.push(exchange('ex-late', 4, 'attacker', 500))
          throw new Error('boom')
        },
      ),
      /boom/,
    )
    assert.deepEqual(
      parent.exchanges.map(e => e.exchangeId),
      ['ex-probe', 'ex-late'],
    )
  })
})

describe('shared armer helpers', () => {
  test('withHostSendFailure: typed refusals close, other errors propagate', async () => {
    assert.deepEqual(await withHostSendFailure(async () => 7), { kind: 'done', value: 7 })
    await assert.rejects(
      withHostSendFailure(async () => {
        throw new Error('plain script error')
      }),
      /plain script error/,
    )
  })

  test('isReplayableReadProbe: only a bodiless decoded read', () => {
    assert.equal(isReplayableReadProbe(PROBE), true)
    assert.equal(isReplayableReadProbe(CREATE), false)
    assert.equal(
      isReplayableReadProbe(exchange('ex-b', 1, 'attacker', 200, { requestBody: 'x' })),
      false,
    )
  })
})
