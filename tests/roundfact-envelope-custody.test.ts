/**
 * The authz (C59) kernel view of a sealed round (Rung-1, <2s, $0): a refused-then-done judgment reads the broker wire-auth
 * custody and egress arm identity the run fact log holds when it is judged. Real settlement, kernel and fact log; the
 * whole path over a real broker is `p42-a2-rbac-403-pre-settle.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { HostPersonaSlot } from '../src/server/verify/coding-prove/prove-host-persona-sessions.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { settleRefusedThenDone } from '../src/server/verify/coding-prove/prove-rbac-refused-then-done.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  authzRoundFacts,
  ROUND_ENVELOPE_SEALED,
  sealRoundEnvelope,
} from '../src/server/verify/coding-prove/prove-round-envelope.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { selfGrantLineageOf } from '../src/server/verify/coding-prove/prove-self-grant-session-bridge.ts'
import { brokerWireCustody } from './helpers/broker-wire-auth-custody.ts'
import { bearerArmIdentityStamp, testProveHostCore } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4533'
const PATH = '/api/projects/p1/settings'
const CANARY = 'kovo-mut-5c1e7a90b3d2f468'
const DENIED = '{"error":"forbidden"}'
const JSON_TYPE = { 'content-type': 'application/json' }

/**
 * mia's canary write refused twice, then read back by `reader`, whose hop rode `readerVault`'s vault credential. Each hop
 * is recorded in the run fact log with its real broker custody; the round keeps the script's own headers. `readCustody`:
 * `unbound` is a readback whose credential the broker could no longer tie to the vault (a rotated cookie). A reader label
 * other than its vault's is registered as a host login of that vault persona.
 */
function refusedThenDoneRound(
  reader: string,
  readerVault: string,
  readCustody: 'persona' | 'unbound' = 'persona',
) {
  const log = new HostFactLog()
  const custodyOf = brokerWireCustody('roundfact-custody')
  const identityOf = bearerArmIdentityStamp()
  const write = JSON.stringify({ title: CANARY })
  const hop = (exchangeId: string, seq: number, actor: string, vault: string, tag?: string) => {
    const read = tag === 'afterRead'
    const [method, status] = read ? (['GET', 200] as const) : (['POST', 403] as const)
    const responseBody = read ? JSON.stringify({ id: 'p1', title: CANARY }) : DENIED
    const requestHeaders = read ? {} : JSON_TYPE
    const authorization = `Bearer tok-${actor}`
    const url = new URL(PATH, ORIGIN)
    log.recordExchange({
      ...{ exchangeId, method, status, origin: ORIGIN, pathAndQuery: PATH, url: url.href },
      ...{ requestHeaders, rawRequestBody: read ? null : write },
      ...{ responseHeaders: JSON_TYPE, rawResponseBody: responseBody, actor: vault },
      wireAuthCustody: custodyOf({
        ...{ persona: read && readCustody === 'unbound' ? null : vault, url, setCookie: [] },
        headers: { ...requestHeaders, authorization },
      }),
      armIdentity: identityOf({ persona: { id: vault, tenant: 'org-a' }, authorization }),
    })
    return {
      ...{ exchangeId, seq, method, status, origin: ORIGIN, path: PATH, pathAndQuery: PATH },
      ...{ query: {}, requestHeaders, responseHeaders: JSON_TYPE, responseBody, usedHandles: [] },
      ...(read ? {} : { requestBody: write, requestJson: JSON.parse(write) as unknown }),
      responseJson: JSON.parse(responseBody) as unknown,
      ...{ actorPersona: actor, actorTenant: 'org-a', actorRole: 'member' },
      credentialFingerprint: `fp-${actor}`,
      wireRequest: { hostAddedHeaders: ['authorization'], csrf: 'not_bound' },
      ...(tag ? { roleTag: tag } : {}),
    } as unknown as RecordedProveExchange
  }
  const state = {
    ...newRoundExecLedgers(),
    ...{ canaries: [], seq: 3, bindings: newProveRoundBindings({}) },
    exchanges: [
      hop('d', 1, 'mia', 'mia'),
      hop('r', 2, 'mia', 'mia'),
      hop('rb', 3, reader, readerVault, 'afterRead'),
    ],
  } as unknown as RoundState
  const core = testProveHostCore({
    evidence: { kind: 'recorded', factLog: log, recordedIds: new Set(['d', 'r', 'rb']) },
  })
  if (reader !== readerVault)
    core.hostPersonaSessions.set(reader, {
      ...{ kind: 'registered', rides: { kind: 'vault_persona', persona: readerVault } },
      owner: state,
    } as unknown as HostPersonaSlot)
  return { core, state }
}

function settle(reader: string, readerVault: string, readCustody?: 'persona' | 'unbound') {
  const { core, state } = refusedThenDoneRound(reader, readerVault, readCustody)
  const counters: string[] = []
  const out = settleRefusedThenDone(
    {
      kernel: createKernel(),
      onCounter: name => void counters.push(name),
      originQuiesce: () => ({
        kind: 'run_window',
        proof: {
          ...{ kind: 'broker_origin_quiesced', epochStart: 3, epochEnd: 4 },
          ...{ ownMutatingExchanges: 1, foreignMutationsInWindow: 0, uncertainEpoch: false },
        },
      }),
      sealEnvelope: onCounter => sealRoundEnvelope({ ...core, onCounter }, state),
      lineageOf: selfGrantLineageOf(core, state),
    },
    state.exchanges,
    state.exchanges[0]!,
    CANARY,
    [],
  )
  return { out, counters }
}

describe('refused-then-done over the sealed round envelope', () => {
  test('a readback on another vault principal confirms', () => {
    const { out, counters } = settle('owner', 'owner')
    assert.equal(out.kind, 'confirmed', JSON.stringify(out))
    assert.ok(counters.includes(ROUND_ENVELOPE_SEALED), "sealed on the judgment's own counters")
  })

  test('the round is sealed before the run log answers the origin quiesce, a refused window included', () => {
    const { core, state } = refusedThenDoneRound('owner', 'owner')
    const order: string[] = []
    const out = settleRefusedThenDone(
      {
        kernel: createKernel(),
        onCounter: () => undefined,
        originQuiesce: () => {
          order.push('quiesce')
          return { kind: 'single_worker_transcript', reason: 'test' }
        },
        sealEnvelope: () => {
          order.push('seal')
          return sealRoundEnvelope(core, state)
        },
        lineageOf: selfGrantLineageOf(core, state),
      },
      state.exchanges,
      state.exchanges[0]!,
      CANARY,
      [],
    )
    assert.deepEqual(order, ['seal', 'quiesce'])
    assert.equal(out.kind === 'rejected' && out.code, 'origin_quiesce_unproven')
  })

  test("a readback on the refused principal's own fresh login is no tenant peer (0 FP)", () => {
    // `mia#g1` is a second session of mia's vault: its label and token differ, its sealed persona binding does not.
    const { out } = settle('mia#g1', 'mia')
    assert.equal(out.kind === 'rejected' && out.code, 'readback_unbound', JSON.stringify(out))
  })

  test("the refused principal's own login stays no tenant peer once its custody went unbound (0 FP)", () => {
    const { out } = settle('mia#g1', 'mia', 'unbound')
    assert.equal(out.kind === 'rejected' && out.code, 'readback_unbound', JSON.stringify(out))
  })

  test("another persona's login still confirms once its custody went unbound", () => {
    const { out } = settle('owner#g1', 'owner', 'unbound')
    assert.equal(out.kind, 'confirmed', JSON.stringify(out))
  })
})

describe('authzRoundFacts', () => {
  test('every hop carries its projected custody and attested arm identity', () => {
    const { core, state } = refusedThenDoneRound('owner', 'owner')
    const facts = authzRoundFacts(sealRoundEnvelope(core, state), state.exchanges)
    assert.deepEqual(
      facts.map(f => [f.exchangeId, f.wireAuthCustody.kind, f.armIdentity.kind, f.tenant]),
      ['d', 'r', 'rb'].map(id => [id, 'projected', 'attested', 'org-a']),
    )
  })

  test('a hop sent after the seal is never judged without its custody', () => {
    const { core, state } = refusedThenDoneRound('owner', 'owner')
    const envelope = sealRoundEnvelope(core, state)
    const late = { ...state.exchanges[2]!, exchangeId: 'late' }
    assert.throws(() => authzRoundFacts(envelope, [...state.exchanges, late]), /exchange late/)
  })
})
