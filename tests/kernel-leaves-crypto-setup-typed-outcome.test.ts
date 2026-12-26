// @kernel
/**
 * C84-W2-OUTCOME-SWEEP-E: the signature-provenance denied control (`crypto-forgery.ts`), the owner-demotion "may have
 * mutated" read (`capability-lattice.ts`), and the victim-setup denied control / delete readback (`composite-authz-adapter.ts`,
 * pinned by corpus `r305-c84-w2-outcome-e-fp`) classify statuses through the `TypedOutcome` fold instead of raw status
 * literals. The k1 anon-control redirect band (`wire-leaves.ts`, a documented residual: k1 cannot import the k2 fold)
 * is pinned as-is for the follow-up. Pure behavioral suite: zero source reads.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildEvidenceFactGraph,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import { evaluateSignatureProvenanceGuard } from '../src/server/kernel/invariants/crypto-forgery.ts'
import { evaluateSuperiorTargetMutation } from '../src/server/kernel/support/capability-lattice.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  anonControlInconclusive,
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const ORIGIN = 'https://app.example.test'

function anon(status: number | null, location?: string): WitnessedWireExchange {
  return sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(`anon-${String(status)}`),
    seq: 1,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/notes/n1',
    status,
    principal: 'anonymous',
    credentialFingerprint: '',
    responseHeaders: location === undefined ? {} : { location },
    responseBody: '',
  })
}

test('anon control (k1 residual): only a 3xx to a same-site Location is decisive among non-2xx, non-auth answers', () => {
  assert.equal(anonControlInconclusive(anon(302, '/login')), false)
  assert.equal(anonControlInconclusive(anon(307, `${ORIGIN}/signin`)), false)
  assert.equal(anonControlInconclusive(anon(401)), false)
  assert.equal(anonControlInconclusive(anon(200)), false)
  // Cross-site Location, missing Location, and every non-redirect non-auth answer prove nothing.
  assert.equal(anonControlInconclusive(anon(302, 'https://elsewhere.example.org/login')), true)
  assert.equal(anonControlInconclusive(anon(302)), true)
  for (const st of [404, 410, 429, 500, null])
    assert.equal(anonControlInconclusive(anon(st, '/login')), true, String(st))
})

function entry(id: string, step: Partial<HydratableEntry['step']>): HydratableEntry {
  return {
    exchangeId: id,
    seq: 1,
    timestampMs: 1000,
    actorPersona: 'member_a',
    step: {
      arm: 'probe',
      status: 200,
      method: 'PATCH',
      pathAndQuery: '/v1/hooks/h_1',
      route: '/v1/hooks/h_1',
      actor: { handle: 'member_a', role: 'member', tenant: 'org_a' },
      ...step,
    },
  } as HydratableEntry
}

test('signature provenance: a 401/403/non-gone 404 control trips the guard; 410, 409 and 200 never count as denied', () => {
  const term = entry('t', { requestJson: { label: 'x' } })
  const guard = (ctrlStatus: number | null, via: 'terminal' | 'pre_chain') => {
    const ctrl = entry('c', { arm: 'control', status: ctrlStatus })
    return evaluateSignatureProvenanceGuard({
      normCls: 'webhook_forgery',
      hopCount: 1,
      verifiedEdgeCount: 0,
      singleHopProofOk: false,
      termEx: term,
      terminalCtrl: via === 'terminal' ? ctrl : undefined,
      preChainControlIds: via === 'pre_chain' ? ['c'] : [],
      entriesById: new Map([['c', ctrl]]),
      hasTermDerivedCrypto: false,
    })
  }
  for (const via of ['terminal', 'pre_chain'] as const) {
    for (const st of [401, 403, 404])
      assert.match(
        guard(st, via) ?? '',
        /forged_signature_unproven_secret_provenance/,
        `${via} ${st}`,
      )
    for (const st of [410, 409, 200, null])
      assert.equal(guard(st, via), null, `${via} ${String(st)}`)
  }
})

const DENY_BODY = { error: 'forbidden' }
const AUDIT = '/api/admin/audit'
const READ = '/api/org/settings'
const CONFIRMED = { ok: true, reasonCode: 'inferior_actor_revoked_superior_capability' }

function ex(
  id: string,
  seq: number,
  actor: string,
  method: string,
  path: string,
  status: number,
  responseJson: unknown,
  requestBody?: unknown,
): RawFactExchangeInput {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: 'tenant-a',
    status,
    responseJson,
    requestHeaders: { authorization: `Bearer tok-${actor}`, 'content-type': 'application/json' },
    ...(requestBody === undefined ? {} : { requestBody: JSON.stringify(requestBody) }),
  }
}

function demotion(interveningStatus: number | null) {
  const raws = [
    ex('actor-denied', 1, 'p', 'GET', AUDIT, 403, DENY_BODY),
    ex('target-ok', 2, 'q', 'GET', AUDIT, 200, { audit: { id: 'a1', entries: 3 } }),
    ex('before', 3, 'q', 'GET', READ, 200, { settings: { id: 'org-a', name: 'Org A' } }),
    ex(
      'mutation',
      4,
      'p',
      'PATCH',
      '/api/org/members/q',
      200,
      { member: { id: 'q' } },
      { level: 'x1' },
    ),
    ...(interveningStatus === null
      ? []
      : [ex('owner-write', 6, 'o', 'POST', '/api/org/flags', interveningStatus, {}, { on: true })]),
    ex('after', 9, 'q', 'GET', READ, 403, DENY_BODY),
  ]
  return evaluateSuperiorTargetMutation({
    facts: buildEvidenceFactGraph({ exchanges: raws }).exchanges,
    actor: 'p',
    target: 'q',
    mutationExchangeId: 'mutation',
    beforeExchangeId: 'before',
    afterExchangeId: 'after',
  })
}

test('owner demotion: an in-window write counts as intervening unless it folds to a typed client rejection', () => {
  assert.deepEqual(demotion(null), CONFIRMED)
  for (const st of [400, 401, 403, 404, 409, 410, 418, 422, 429])
    assert.deepEqual(demotion(st), CONFIRMED, `clean ${st} refusal changed no state`)
  const intervening = {
    ok: false,
    rejectedBy: 'intervening_mutation',
    failedStage: 'capability_readback',
  }
  for (const st of [200, 201, 204, 302, 500])
    assert.deepEqual(demotion(st), intervening, String(st))
  // A non-integer status is no proven clean refusal: it may have mutated (fail closed), like an absent status.
  assert.deepEqual(demotion(409.5), intervening)
})
