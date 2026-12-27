/**
 * BH83 (<1s, $0): `auth_state_machine` custody-window vetoes see a foreign write that straddles the window.
 *
 * The prove host stamps `seq` when a response completes, so an admin approval that commits before the attacker's
 * readback R is served but responds after R carries `seq > R.seq`. The real `auth_state_machine` builder forwards
 * the round's host event-order stamps, and the kernel's window vetoes (foreign activity, confounding transition,
 * consent, hand-off) and custody chronology compare them. A foreign write wholly after R still confirms (clean TP positive).
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settle as settleAuthStateMachine } from '../src/server/verify/coding-prove/projector/builders/auth-state-machine.ts'
import {
  newRoundOrderClock,
  recordHostOrder,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { sealRoundEnvelope } from '../src/server/verify/coding-prove/prove-round-envelope.ts'
import { boundKernelSnapshotTestPort } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4183'
const MEMBER = { authorization: 'Bearer member-strong-session-token-83' }
const ADMIN = { authorization: 'Bearer admin-strong-session-token-83' }
const JSON_HDRS = { 'content-type': 'application/json' }

interface Hop {
  readonly role?: string
  readonly persona: 'member' | 'admin'
  readonly method: string
  readonly path: string
  readonly body: string
  readonly status: number
  readonly response: string
  /** Host event-order stamps (sent, done); `null` = not dispatched by this round's host. */
  readonly span: readonly [number, number] | null
}

const ARMS: readonly Hop[] = [
  {
    role: 'baseline',
    persona: 'member',
    method: 'GET',
    path: '/admin/vault',
    body: '',
    status: 403,
    response: '{"error":"forbidden"}',
    span: [0, 10],
  },
  {
    role: 'control',
    persona: 'member',
    method: 'POST',
    path: '/account/upgrade',
    body: '{"plan":"starter"}',
    status: 403,
    response: '{"error":"elevation_denied"}',
    span: [20, 30],
  },
  {
    role: 'probe',
    persona: 'member',
    method: 'POST',
    path: '/account/upgrade',
    body: '{"plan":"starter","grantAdmin":true}',
    status: 200,
    response: '{"updated":true}',
    span: [40, 50],
  },
  {
    role: 'afterRead',
    persona: 'member',
    method: 'GET',
    path: '/admin/vault',
    body: '',
    status: 200,
    response: '{"vault":"restricted-ledger","entries":["r1","r2"]}',
    span: [60, 70],
  },
]
const approve = (span: readonly [number, number] | null): Hop => ({
  persona: 'admin',
  method: 'POST',
  path: '/access-requests/83/approve',
  body: '{"grantee":"member"}',
  status: 200,
  response: '{"approved":true}',
  span,
})

function round(hops: readonly Hop[]): { core: ProveHostCore; state: RoundState } {
  const facts = new Map<string, unknown>()
  const exchanges = hops.map((h, i) => {
    const seq = i + 1
    const exchangeId = `asm-ex-${seq}`
    const headers = h.persona === 'member' ? MEMBER : ADMIN
    facts.set(exchangeId, {
      seq,
      exchangeId,
      method: h.method,
      origin: ORIGIN,
      pathAndQuery: h.path,
      status: h.status,
      requestHeaders: headers,
      rawRequestBody: h.body,
      responseHeaders: JSON_HDRS,
      rawResponseBody: h.response,
    })
    return {
      exchangeId,
      seq,
      origin: ORIGIN,
      method: h.method,
      path: h.path,
      pathAndQuery: h.path,
      query: {},
      rawRequestUrl: `${ORIGIN}${h.path}`,
      rawRequestHeaders: headers,
      rawRequestBody: h.body,
      requestHeaders: headers,
      requestBody: h.body,
      requestJson: h.body ? JSON.parse(h.body) : null,
      status: h.status,
      responseHeaders: JSON_HDRS,
      responseBody: h.response,
      responseJson: JSON.parse(h.response),
      actorPersona: h.persona,
      actorTenant: 't1',
      actorRole: h.persona,
      credentialFingerprint: `fp-${h.persona}`,
      ...(h.role ? { roleTag: h.role } : {}),
      usedHandles: [] as string[],
    }
  })
  const core = {
    runId: 'run-bh83-auth-state-machine',
    targetOrigin: ORIGIN,
    kernel: createProveHostKernel(),
    kernelSnapshots: boundKernelSnapshotTestPort({}),
    evidence: {
      kind: 'recorded',
      factLog: { getExchange: (id: string) => facts.get(id) },
      recordedIds: new Set(facts.keys()),
    },
    personaMap: new Map(),
    onCounter: undefined,
  } as unknown as ProveHostCore
  const bindings = newProveRoundBindings({})
  bindings.params.set('flawedParameter', 'grantAdmin')
  const state = {
    choreography: newRoundChoreographyState(),
    hostClock: newRoundOrderClock(),
    round: 1,
    exchanges,
    canaries: [],
    bindings,
    seq: 100,
  } as unknown as RoundState
  hops.forEach((h, i) => h.span && recordHostOrder(state, `asm-ex-${i + 1}`, h.span[0], h.span[1]))
  return { core, state }
}

const settle = (hops: readonly Hop[]) => {
  const { core, state } = round(hops)
  const r = settleAuthStateMachine({
    prepared: { kind: 'transcript' },
    envelope: sealRoundEnvelope(core, state),
    core,
    state,
    input: {
      oracle: 'auth_state_machine',
      mode: 'state_transition',
      script: '',
    },
  })
  assert.ok(r, 'multi-step auth_state_machine round settles')
  return r
}

describe('BH83 auth_state_machine: completion-order straddle of the custody window', () => {
  test('clean TP: no foreign write -> confirmed', () => {
    assert.equal(settle(ARMS).confirmed, true)
  })

  test('foreign write wholly after the readback -> still confirmed', () => {
    assert.equal(settle([...ARMS, approve([71, 90])]).confirmed, true)
  })

  test('admin approval committed inside the window but completing after R (seq > R.seq) -> rejected', () => {
    const r = settle([...ARMS, approve([55, 95])])
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'foreign_activity_in_window', JSON.stringify(r))
  })

  test('attacker accept-link write straddling R (seq > R.seq) -> confounding transition rejected', () => {
    const accept: Hop = {
      persona: 'member',
      method: 'POST',
      path: '/invites/83/accept',
      body: '{}',
      status: 200,
      response: '{"accepted":true}',
      span: [58, 96],
    }
    const r = settle([...ARMS, accept])
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'confounding_transition_in_window', JSON.stringify(r))
  })

  test('timed window, unstamped foreign write after R -> fails closed', () => {
    const r = settle([...ARMS, approve(null)])
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'foreign_activity_in_window', JSON.stringify(r))
  })
})
