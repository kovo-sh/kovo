/**
 * `temporal_revocation` `same_surface_reuse`: kernel `seq` is completion-ordered, so `rev.seq < replay.seq` does not
 * prove the replay was sent after the revocation committed. A replay dispatched concurrently with the logout can pass
 * its session check first, then land last with 200. The prove host stamps send / completion order per round
 * (`recordHostOrder`); settlement must not confirm a replay the host sent before the revocation completed.
 * Clean twin: the same six arms dispatched strictly sequentially still confirm.
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { brokerWireCustody } from './helpers/broker-wire-auth-custody.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import {
  newRoundOrderClock,
  recordHostOrder,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { settleTemporalSameSurface } from '../src/server/verify/coding-prove/prove-temporal-revocation-settlement.ts'
import { testProveHostCore, testProvePersona } from './helpers/prove-host-test-ports.ts'
import { GUEST_ATOMS_STRIPPED_COUNTER } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import { recordedFacts, withPromotedGuestCookies } from './helpers/real-prove-host-b.ts'
import type { HostExchangeFactInput } from '../src/server/host-fact-log.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const PRIVATE_BODY =
  '{"email":"alice.private@fixture-a.test","displayName":"Alice Fixture Private"}'
const DENIED_BODY = '{"error":"unauthorized"}'
const S1 = 'sid=S1-original-session'
const kernel = createProveHostKernel()

interface Arm {
  readonly role: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body: string
  readonly cookie: string | null
  /** Host send / completion stamps (completion order matches array order = seq order). */
  readonly sent: number
  readonly done: number
}

const custodyOf = brokerWireCustody('run-temporal-revocation-straddle')
function round(arms: readonly Arm[], guestFirst = false) {
  const counters: string[] = []
  const facts: HostExchangeFactInput[] = []
  const exchanges = arms.map((a, i) => {
    const seq = i + 1
    const exchangeId = `tr-straddle-ex-${seq}`
    const anon = a.cookie === null
    const requestBody = a.method === 'GET' ? '' : '{}'
    const headers: Record<string, string> = {
      ...(anon ? {} : { cookie: a.cookie! }),
      ...(requestBody === '' ? {} : { 'content-type': 'application/json' }),
    }
    const responseHeaders = { 'content-type': 'application/json' }
    facts.push({
      // The broker's wire custody of the hop as live `recordV9Exchange` persists it.
      wireAuthCustody: custodyOf({
        persona: anon ? null : 'alice',
        headers,
        url: new URL(a.path, ORIGIN),
        setCookie: [],
      }),
      seq,
      exchangeId,
      method: a.method,
      origin: ORIGIN,
      pathAndQuery: a.path,
      status: a.status,
      actor: anon ? null : 'alice',
      requestHeaders: headers,
      rawRequestBody: requestBody,
      responseHeaders,
      rawResponseBody: a.body,
    })
    return {
      exchangeId,
      seq,
      origin: ORIGIN,
      method: a.method,
      path: a.path,
      pathAndQuery: a.path,
      query: {},
      rawRequestUrl: `${ORIGIN}${a.path}`,
      rawRequestHeaders: headers,
      rawRequestBody: requestBody,
      requestHeaders: headers,
      requestBody,
      requestJson: null,
      status: a.status,
      responseHeaders,
      responseBody: a.body,
      responseJson: JSON.parse(a.body),
      actorPersona: anon ? 'anonymous' : 'alice',
      actorTenant: anon ? null : 't1',
      actorRole: anon ? null : 'member',
      credentialFingerprint: anon ? null : 'fp-alice',
      roleTag: a.role,
      usedHandles: [] as string[],
    }
  })
  const core = testProveHostCore({
    runId: 'run-temporal-revocation-straddle',
    targetOrigin: ORIGIN,
    kernel,
    evidence: recordedFacts(guestFirst ? facts.map(withPromotedGuestCookies) : facts),
    onCounter: name => void counters.push(name),
    personas: [{ ...testProvePersona('alice', 't1'), credentialFingerprint: 'fp-alice' }],
  })
  const bindings = newProveRoundBindings({ revocationKind: 'logout' })
  const state = {
    choreography: newRoundChoreographyState(),
    hostClock: newRoundOrderClock(),
    ...{ round: 1, exchanges, canaries: [], bindings, seq: 100 },
    deltaMints: new Map(),
    fork: newSharedRoundForkLedger(),
  } as unknown as RoundState
  arms.forEach((a, i) => recordHostOrder(state, exchanges[i]!.exchangeId, a.sent, a.done))
  return { core, state, counters }
}

/** Six role arms in completion (seq) order; `replay` supplies the replay's host send / completion stamps. */
const arms = (replay: { sent: number; done: number }): Arm[] => [
  {
    role: 'baselineAuthRead',
    method: 'GET',
    path: '/me',
    status: 200,
    body: PRIVATE_BODY,
    cookie: S1,
    sent: 1,
    done: 2,
  },
  {
    role: 'effectBefore',
    method: 'GET',
    path: '/settings',
    status: 200,
    body: '{"theme":"dark"}',
    cookie: S1,
    sent: 3,
    done: 4,
  },
  {
    role: 'revocationEvent',
    method: 'POST',
    path: '/logout',
    status: 200,
    body: '{"ok":true}',
    cookie: S1,
    sent: 5,
    done: 8,
  },
  {
    role: 'effectAfter',
    method: 'GET',
    path: '/settings',
    status: 401,
    body: DENIED_BODY,
    cookie: S1,
    sent: 9,
    done: 10,
  },
  {
    role: 'anonControl',
    method: 'GET',
    path: '/me',
    status: 401,
    body: DENIED_BODY,
    cookie: null,
    sent: 11,
    done: 12,
  },
  {
    role: 'postRevokeReplay',
    method: 'GET',
    path: '/me',
    status: 200,
    body: PRIVATE_BODY,
    cookie: S1,
    ...replay,
  },
]

const INPUT = { oracle: 'temporal_revocation', mode: 'same_surface_reuse', script: '' } as const

describe('temporal_revocation replay must be sent after the revocation completed', () => {
  test('clean twin: replay sent after logout completed and the 401 effect landed -> confirmed', () => {
    const { core, state } = round(arms({ sent: 13, done: 14 }))
    const r = settleTemporalSameSurface(core, state, INPUT)
    assert.equal(r.confirmed, true, r.hint ?? '')
  })

  test('a session cookie a guest held first is no guest credential at settlement', () => {
    const { core, state, counters } = round(arms({ sent: 13, done: 14 }), true)
    assert.equal(settleTemporalSameSurface(core, state, INPUT).confirmed, true)
    assert.ok(counters.includes(GUEST_ATOMS_STRIPPED_COUNTER), counters.join('\n'))
  })

  test('replay sent concurrently with the logout (before it completed) and landing last -> not confirmed', () => {
    // Host order: logout sent@5, replay sent@6 (passes its session check pre-commit), logout done@8,
    // effectAfter 401 @9-10, anon @11-12, replay done@13 with 200 + private leaves. seq order is identical
    // to the clean twin (base < rev < effectAfter < replay), only the host send stamps reveal the straddle.
    const { core, state } = round(arms({ sent: 6, done: 13 }))
    const r = settleTemporalSameSurface(core, state, INPUT)
    assert.equal(
      r.confirmed,
      false,
      'a replay the host sent before the revocation completed must not confirm revocation reuse',
    )
  })
})
