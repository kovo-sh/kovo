/**
 * Council c76 W1-A (M2, M3): remediation consumes the canonical unauthenticated-persona table and the domain
 * HTTP-method tuple instead of local copies.
 *
 * - M2: a missing role-shaped persona such as `guest` fails composite precondition setup with `AUTH_SETUP_FAILED`;
 *   only the core unauthenticated aliases may skip the grant check (never an unauthenticated replay of `guest`).
 * - M3: `normalizeReplayHttpMethod` accepts exactly `httpMethods`; `normalizeSlotName` is the one slot fold.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { httpMethods } from '../src/domain.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { CompositeProofReceipt } from '../src/server/composite-receipt.ts'
import { isUnauthenticatedPersonaId } from '../src/server/core/auth/unauthenticated-persona.ts'
import {
  normalizeReplayHttpMethod,
  normalizeSlotName,
} from '../src/server/remediation/patch-workflow-context.ts'
import {
  createBrokerReplayRunnerState,
  prepareBrokerCompositePreconditions,
} from '../src/server/remediation/patch-workflow-replay-state.ts'
import type { BrokerCompositeReplayContext } from '../src/server/remediation/patch-workflow-types.ts'

function receiptFor(): CompositeProofReceipt {
  return {
    chainId: 'chain-c76',
    hops: [{ hopId: 'h1', exchangeIds: [] }],
    causalEdges: [],
    terminalImpact: { preChainControlExchangeIds: [] },
  } as unknown as CompositeProofReceipt
}

async function preconditionsFor(actor: string) {
  const ctx = {
    broker: {} as BrokerCompositeReplayContext['broker'],
    grant: { personas: new Map() } as unknown as Grant,
    hopActors: { h1: actor },
  } satisfies BrokerCompositeReplayContext
  const state = createBrokerReplayRunnerState(ctx, 'k'.repeat(64), () => 1_000)
  return prepareBrokerCompositePreconditions(state, {
    receipt: receiptFor(),
    signal: new AbortController().signal,
  } as Parameters<typeof prepareBrokerCompositePreconditions>[1])
}

describe('c76 M2: canonical unauthenticated persona in composite preconditions', () => {
  for (const actor of ['guest', 'Guest', ' GUEST ']) {
    test(`missing ${JSON.stringify(actor)} persona → AUTH_SETUP_FAILED`, async () => {
      const out = await preconditionsFor(actor)
      assert.equal(out.status, 'auth_setup_failed')
      assert.equal('errorCode' in out ? out.errorCode : undefined, 'AUTH_SETUP_FAILED')
    })
  }

  for (const actor of ['anonymous', 'anon', 'unauthenticated', 'ANON']) {
    test(`unauthenticated alias ${actor} skips the grant check`, async () => {
      assert.equal(isUnauthenticatedPersonaId(actor), true)
      const out = await preconditionsFor(actor)
      assert.notEqual(out.status, 'auth_setup_failed')
    })
  }

  test('role-shaped ids are never unauthenticated aliases', () => {
    assert.equal(isUnauthenticatedPersonaId('guest'), false)
    assert.equal(isUnauthenticatedPersonaId('unauth'), false)
  })
})

describe('c76 M3: domain method tuple + one slot fold', () => {
  test('every domain method round-trips (case/space-insensitive)', () => {
    for (const m of httpMethods) {
      assert.equal(normalizeReplayHttpMethod(m), m)
      assert.equal(normalizeReplayHttpMethod(` ${m.toLowerCase()} `), m)
    }
  })

  test('non-domain or missing methods fall back to GET', () => {
    for (const raw of ['TRACE', 'CONNECT', 'PROPFIND', '', undefined]) {
      assert.equal(normalizeReplayHttpMethod(raw), 'GET')
    }
  })

  test('normalizeSlotName folds case and strips non-alphanumerics', () => {
    assert.equal(normalizeSlotName(' Access_Token '), 'accesstoken')
    assert.equal(normalizeSlotName('X-CSRF-Token'), 'xcsrftoken')
    assert.equal(normalizeSlotName('accessToken'), normalizeSlotName('access-token'))
  })
})
