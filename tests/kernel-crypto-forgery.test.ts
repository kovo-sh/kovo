/**
 * BL-Kernel P1 (crypto-forgery / state-witness dedup): pins the three soundness fixes with rejecting cases and
 * clean twins (strict 0-FP), each deterministic and sub-second.
 *
 *  1. One pre-probe baseline-delta implementation: `hasBracketingBaselineDelta` (state-witness re-export) is the
 *     crypto-forgery function consumed by v8-oracle-hydrate; zero-delta and post-target baselines never bracket.
 *  2. `isControlDeniedAction` is monotonic: a denied control only vouches for a probe it strictly precedes.
 *  3. `verifyStateTransitionWitness` enforces ablation credential parity when the toHop is anonymous.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { CausalEdgeBinding, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import * as cryptoForgery from '../src/server/kernel/invariants/crypto-forgery.ts'
import {
  hasBracketingBaselineDelta,
  isZeroDeltaPostMutationReadback,
  verifyStateTransitionWitness,
} from '../src/server/kernel/invariants/state-witness.ts'
import { isControlDeniedAction } from '../src/server/v8-oracle-hydrate.ts'
import { LEGACY_UNSTAMPED } from './helpers/session-custody.ts'

const ORIGIN = 'https://api.example.test'

function ex(
  exchangeId: string,
  o: {
    arm?: 'probe' | 'control' | 'setup'
    method?: string
    path: string
    status: number
    ts?: number
    seq?: number
    actor?: string | null
    json?: unknown
    entityId?: string
    cleanSession?: boolean
  },
): HostTranscriptEntry {
  return {
    exchangeId,
    origin: ORIGIN,
    ...(o.ts !== undefined ? { timestampMs: o.ts } : {}),
    ...(o.seq !== undefined ? { seq: o.seq } : {}),
    ...(o.entityId !== undefined ? { entityId: o.entityId } : {}),
    ...(o.cleanSession !== undefined ? { cleanSession: o.cleanSession } : {}),
    actorPersona: o.actor === undefined ? 'alice' : o.actor,
    step: {
      arm: o.arm ?? 'probe',
      method: o.method ?? 'GET',
      pathAndQuery: o.path,
      status: o.status,
      actor: { handle: o.actor === undefined ? 'alice' : o.actor },
      ...(o.json !== undefined ? { json: o.json } : {}),
    },
  } as HostTranscriptEntry
}
const byId = (...es: HostTranscriptEntry[]) => new Map(es.map(e => [e.exchangeId, e]))

test('@kernel baseline delta: single implementation shared by state-witness and v8-oracle-hydrate', () => {
  assert.equal(hasBracketingBaselineDelta, cryptoForgery.hasBracketingBaselineDelta)
  assert.equal('hasPreProbeBaselineDelta' in cryptoForgery, false, 'duplicate predicate removed')

  const pre = ex('pre', {
    path: '/v1/docs/d1',
    status: 200,
    ts: 500,
    json: { title: 'draft', words: 3 },
  })
  const term = ex('term', { method: 'PATCH', path: '/v1/docs/d1', status: 200, ts: 1000 })
  const rbChanged = ex('rb', {
    path: '/v1/docs/d1',
    status: 200,
    ts: 1200,
    json: { title: 'final', words: 9 },
  })
  const rbSame = ex('rb', {
    path: '/v1/docs/d1',
    status: 200,
    ts: 1200,
    json: { title: 'draft', words: 3 },
  })

  assert.equal(hasBracketingBaselineDelta(rbChanged, term, byId(pre, term, rbChanged)), true)
  // Clean twin: identical pre/post state is zero persisted delta, never a bracketing delta.
  assert.equal(hasBracketingBaselineDelta(rbSame, term, byId(pre, term, rbSame)), false)
  assert.equal(isZeroDeltaPostMutationReadback(rbSame, term, byId(pre, term, rbSame)), true)
  // A "baseline" read after the terminal is not pre-probe evidence.
  const late = ex('pre', {
    path: '/v1/docs/d1',
    status: 200,
    ts: 1100,
    json: { title: 'draft', words: 3 },
  })
  assert.equal(hasBracketingBaselineDelta(rbChanged, term, byId(late, term, rbChanged)), false)
  // A different actor's baseline never brackets this actor's readback.
  const other = ex('pre', {
    path: '/v1/docs/d1',
    status: 200,
    ts: 500,
    actor: 'bob',
    json: { title: 'x' },
  })
  assert.equal(hasBracketingBaselineDelta(rbChanged, term, byId(other, term, rbChanged)), false)
})

test('@kernel isControlDeniedAction: a denied control only vouches for a probe it strictly precedes', () => {
  const path = '/v1/wallets/wal_7/deposit'
  const probe = ex('dep', {
    method: 'POST',
    path,
    status: 200,
    ts: 1000,
    seq: 5,
    json: { amount: 50 },
  })
  const ctl = (ts: number | undefined, seq?: number) =>
    ex('ctl', { arm: 'control', method: 'POST', path, status: 403, ts, seq })

  const before = ctl(800, 2)
  assert.equal(isControlDeniedAction(probe, ['ctl'], byId(before, probe)), true)
  // Rejecting case: a denial recorded AFTER the probe (state already changed) is not a pre-chain control.
  const after = ctl(1200, 9)
  assert.equal(isControlDeniedAction(probe, ['ctl'], byId(after, probe)), false)
  // Same-timestamp ties need a strictly earlier host seq; missing timestamps fail closed.
  assert.equal(isControlDeniedAction(probe, ['ctl'], byId(ctl(1000, 4), probe)), true)
  assert.equal(isControlDeniedAction(probe, ['ctl'], byId(ctl(1000, 6), probe)), false)
  assert.equal(isControlDeniedAction(probe, ['ctl'], byId(ctl(1000), probe)), false)
  assert.equal(isControlDeniedAction(probe, ['ctl'], byId(ctl(undefined, 1), probe)), false)
})

test('@kernel state_transition_binding: anonymous toHop requires an anonymous ablation control', () => {
  const eid = 'doc_77'
  const from = ex('from', {
    method: 'POST',
    path: `/v1/docs/${eid}/publish`,
    status: 200,
    ts: 1000,
    entityId: eid,
  })
  const to = ex('to', {
    path: `/v1/docs/${eid}`,
    status: 200,
    ts: 1200,
    actor: null,
    entityId: eid,
  })
  const ablation = (actor: string | null) =>
    ex('ab', {
      arm: 'control',
      path: `/v1/docs/${eid}`,
      status: 403,
      ts: 800,
      actor,
      entityId: eid,
      cleanSession: true,
    })
  const actorOf = (e: HostTranscriptEntry) => e.actorPersona ?? e.step.actor.handle ?? null
  const run = (ab: HostTranscriptEntry) =>
    verifyStateTransitionWitness({
      edge: {
        kind: 'state_transition_binding',
        fromHopId: 'h1',
        toHopId: 'h2',
        entityId: eid,
        ablationExchangeIds: ['ab'],
      } as Extract<CausalEdgeBinding, { kind: 'state_transition_binding' }>,
      fromHop: { hopId: 'h1', exchangeIds: ['from'] },
      toHop: { hopId: 'h2', exchangeIds: ['to'] },
      termHopId: 'h2',
      entriesById: byId(ab, from, to),
      dagDerivedCaps: new Set(),
      actorOf,
      probeTenantOf: () => null,
      resolveCapActor: () => null,
      isLoginCap: () => false,
      sameCredIdentity: (a, b) => actorOf(a) === actorOf(b),
      sameAccount: (a, b) => actorOf(a) === actorOf(b),
      custodyOf: LEGACY_UNSTAMPED,
      normRouteFam: p => (p ?? '').split('?', 1)[0]!.replace(/\/doc_\w+/g, '/:id'),
    })

  // Rejecting case: a credentialed denial says nothing about whether the anonymous read depends on fromHop.
  const credentialed = run(ablation('alice'))
  assert.equal(credentialed.ok, false)
  assert.match(credentialed.reason, /anonymous toHop.*\[actor_mismatch\]/)
  // Clean twin: same-credential (anonymous) clean-session denial before fromHop verifies the binding.
  const anon = run(ablation(null))
  assert.equal(anon.ok, true, anon.reason)
  assert.equal(run(ablation('anonymous')).ok, true)
})
