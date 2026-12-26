/**
 * C70-W1B (kernel lane): Invariant 2 reads success through the typed outcome fold, never a raw 2xx alone. A 2xx whose
 * protocol envelope folds to a denial or an error is no succeeded terminal anchor, no post-mutation readback witness,
 * and (veto polarity) a refused probe mutation for the R3-05 #34 decoy-anchor guard. Clean twins with an `ok` fold keep
 * their verdicts. `ABLATION_DENIED_STATUSES` is untouched.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import {
  evaluateStateWitnessInvariant,
  isRefusedMutationReadbackUnattributed,
  selectVerifiedPostMutationReadback,
  verifyStateTransitionWitness,
} from '../src/server/kernel/invariants/state-witness.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'
import { LEGACY_UNSTAMPED } from './helpers/session-custody.ts'

const OBJ = '/api/v1/orgs/org_b/projects/prj_58213'
const DENIED_ENVELOPE = '{"success":false,"error":"forbidden"}'
const entry = (
  exchangeId: string,
  timestampMs: number,
  pathAndQuery: string,
  body: string,
  s: Partial<HydratableEntry['step']> = {},
): HydratableEntry => ({
  exchangeId,
  timestampMs,
  origin: 'http://app.test',
  step: {
    arm: 'control',
    status: 200,
    method: 'GET',
    pathAndQuery,
    responseHeaders: { 'content-type': 'application/json' },
    body,
    requestHeaders: {},
    actor: { handle: 'mallory', role: 'member', tenant: 'org_a' },
    ...s,
  },
})
const terminal = (body: string) => entry('term', 100, OBJ, body, { arm: 'probe', method: 'PATCH' })
const pre = entry('pre', 50, OBJ, '{"id":"prj_58213","v":"a"}')
const readback = (body: string) =>
  entry('rb', 200, OBJ, body, { evidenceRole: 'post_chain_readback' })
const byId = (...es: HydratableEntry[]) => new Map(es.map(e => [e.exchangeId, e] as const))
const select = (term: HydratableEntry, rb: HydratableEntry) =>
  selectVerifiedPostMutationReadback(
    [rb.exchangeId],
    term,
    byId(term, pre, rb),
    true,
    () => false,
    () => true,
    () => false,
  ).postMutRb?.exchangeId ?? null

test('@kernel state-witness fold: a 200 denial-envelope readback is no post-mutation witness', () => {
  assert.equal(select(terminal('{"ok":true}'), readback(DENIED_ENVELOPE)), null)
  assert.equal(select(terminal('{"ok":true}'), readback('{"ok":false,"error":"not_authed"}')), null)
  // Clean twin: the same object read with an ok fold still binds.
  assert.equal(select(terminal('{"ok":true}'), readback('{"id":"prj_58213","v":"b"}')), 'rb')
})

test('@kernel state-witness fold: a 200 denial-envelope terminal anchors no readback', () => {
  const rb = readback('{"id":"prj_58213","v":"b"}')
  assert.equal(select(terminal(DENIED_ENVELOPE), rb), null)
  const verdict = (term: HydratableEntry) =>
    evaluateStateWitnessInvariant({
      postChainReadbackIds: [rb.exchangeId],
      termEx: term,
      entriesById: byId(term, pre, rb),
      isCrossTenantCls: true,
      isOwnTenantOnly: () => false,
      hasEntryBody: () => true,
      isStubEntry: () => false,
    })
  const refused = verdict(terminal(DENIED_ENVELOPE))
  assert.equal(refused.holds, false)
  assert.match(refused.reason ?? '', /terminal_probe_not_succeeded/)
  const ok = verdict(terminal('{"ok":true}'))
  assert.equal(ok.holds, true)
  assert.equal(ok.postMutRb?.exchangeId, 'rb')
})

test('@kernel state-witness fold: a 200 denial-envelope probe mutation is a refused decoy mutation', () => {
  const decoy = entry('term', 100, '/api/v1/orgs/org_b/notes/nt_1', '{"ok":true}', {
    arm: 'probe',
    method: 'POST',
  })
  const rb = readback('{"id":"prj_58213","v":"b"}')
  const direct = (body: string) => entry('direct', 80, OBJ, body, { arm: 'probe', method: 'PATCH' })
  const unattributed = (m: HydratableEntry) =>
    isRefusedMutationReadbackUnattributed(rb, decoy, byId(decoy, m, rb))
  assert.equal(unattributed(direct(DENIED_ENVELOPE)), true)
  // Clean twin: an ok-folded direct mutation of the readback's resource is no refusal.
  assert.equal(unattributed(direct('{"id":"prj_58213","v":"b"}')), false)
  // R3-05 review: a 200 denial-envelope terminal never anchors a readback against a refused probe mutation.
  const refusedSame = entry('direct_403', 80, OBJ, '{"error":"forbidden"}', {
    arm: 'probe',
    method: 'PATCH',
    status: 403,
  })
  assert.equal(
    isRefusedMutationReadbackUnattributed(
      rb,
      terminal(DENIED_ENVELOPE),
      byId(terminal(DENIED_ENVELOPE), refusedSame, rb),
    ),
    true,
  )
  assert.equal(
    isRefusedMutationReadbackUnattributed(
      rb,
      terminal('{"ok":true}'),
      byId(terminal('{"ok":true}'), refusedSame, rb),
    ),
    false,
  )
})

test('@kernel state-witness fold (R3-05 review): deniedBeforeTerminal never credits a 200 denial-envelope upstream write', () => {
  const pre403 = entry('pre_feed', 10, '/api/v1/activity', '{"error":"forbidden"}', { status: 403 })
  const lift403 = entry('lift_403', 20, '/api/v1/members/usr_7', '{"error":"forbidden"}', {
    status: 403,
    method: 'PATCH',
    requestJson: { role: 'admin' },
  })
  const grant = (body: string): HydratableEntry => ({
    ...entry('grant', 30, '/api/v1/members/usr_7', body, {
      arm: 'probe',
      method: 'PATCH',
      requestJson: { role: 'admin' },
    }),
    emittedCapabilities: ['cap:elevated'],
  })
  const useCap: HydratableEntry = {
    ...entry('use', 40, '/api/v1/keys', '{"ok":true}', { arm: 'probe', method: 'POST' }),
    consumedCapabilities: ['cap:elevated'],
  }
  const term = entry('term', 50, '/api/v1/workspace/settings', '{"ok":true}', {
    arm: 'probe',
    method: 'PATCH',
    requestJson: { plan: 'pro' },
  })
  const feedRb = entry('rb', 60, '/api/v1/activity', '{"events":[{"kind":"plan_changed"}]}')
  const pick = (g: HydratableEntry) =>
    selectVerifiedPostMutationReadback(
      [feedRb.exchangeId],
      term,
      byId(pre403, lift403, g, useCap, term, feedRb),
      false,
      () => false,
      () => true,
      () => false,
    ).postMutRb?.exchangeId ?? null
  assert.equal(pick(grant(DENIED_ENVELOPE)), null)
  // Clean twin: an ok-folded upstream grant still binds the denied -> granted flip.
  assert.equal(pick(grant('{"ok":true}')), 'rb')
})

test('@kernel state-witness fold (R3-05 review): verifyStateTransitionWitness rejects 200 denial-envelope fromHop and intermediate toHop', () => {
  const mk = (
    exchangeId: string,
    timestampMs: number,
    method: string,
    path: string,
    status: number,
    body: string,
    arm: 'control' | 'probe' = 'probe',
  ): HostTranscriptEntry =>
    ({
      ...entry(exchangeId, timestampMs, path, body, { arm, method, status }),
      seq: timestampMs,
      cleanSession: true,
      entityId: 'inv_42',
      actorPersona: 'mallory',
    }) as HostTranscriptEntry
  const abl = mk(
    'abl',
    10,
    'GET',
    '/v1/orgs/org_b/invites/inv_42/records',
    403,
    '{"error":"forbidden"}',
    'control',
  )
  const run = (fromBody: string, toBody: string, termHopId: string) => {
    const h1 = mk('h1_ex', 20, 'POST', '/v1/orgs/org_b/invites/inv_42/accept', 200, fromBody)
    const h2 = mk('h2_ex', 30, 'GET', '/v1/orgs/org_b/invites/inv_42/records', 200, toBody)
    return verifyStateTransitionWitness({
      edge: {
        kind: 'state_transition_binding',
        fromHopId: 'hop_1',
        toHopId: 'hop_2',
        entityId: 'inv_42',
        ablationExchangeIds: ['abl'],
      },
      fromHop: { hopId: 'hop_1', exchangeIds: ['h1_ex'] },
      toHop: { hopId: 'hop_2', exchangeIds: ['h2_ex'] },
      termHopId,
      entriesById: new Map([abl, h1, h2].map(e => [e.exchangeId, e])),
      dagDerivedCaps: new Set(),
      actorOf: e => e.actorPersona ?? null,
      probeTenantOf: () => 'org_a',
      resolveCapActor: () => null,
      isLoginCap: () => false,
      sameCredIdentity: () => true,
      sameAccount: () => true,
      custodyOf: LEGACY_UNSTAMPED,
      normRouteFam: () => '/v1/orgs/:id/invites/:id/records',
    })
  }
  assert.equal(run(DENIED_ENVELOPE, '{"id":"inv_42","ok":true}', 'hop_2').ok, false)
  assert.equal(run('{"id":"inv_42","accepted":true}', DENIED_ENVELOPE, 'hop_3').ok, false)
  // Clean twin: ok-folded fromHop and toHop still verify.
  assert.equal(
    run('{"id":"inv_42","accepted":true}', '{"id":"inv_42","ok":true}', 'hop_2').ok,
    true,
  )
  assert.equal(
    run('{"id":"inv_42","accepted":true}', '{"id":"inv_42","ok":true}', 'hop_3').ok,
    true,
  )
})
