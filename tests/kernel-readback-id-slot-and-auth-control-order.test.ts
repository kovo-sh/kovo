// @kernel
/**
 * Deep Audit R2 L06 kernel soundness pins: one clean-twin FP bypass counterexample per landed defect (each
 * rejecting variant is paired with a minimal confirming twin so the pin cannot pass by blanket rejection).
 *   P0-1 crypto-forgery `isReadbackBoundToTarget`: digit-leading UUID / ULID `:id` slots must conflict.
 *   P0-3 auth-state-machine: strict B < N < T < R with no non-denied exchange between N and T.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/index.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/index.ts'
import { isReadbackBoundToTarget } from '../src/server/kernel/invariants/crypto-forgery.ts'
import { evaluateAuthStateMachineOracle } from '../src/server/kernel/oracles/auth-state-machine.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const ORIGIN = 'https://api.da2k1.example.test'
type HOpts = { ts?: number; actor?: string; json?: unknown; requestJson?: unknown }
function hx(
  id: string,
  method: string,
  status: number,
  path: string,
  o: HOpts = {},
): HydratableEntry {
  const actor = o.actor ?? 'member_a'
  return {
    exchangeId: id,
    origin: ORIGIN,
    timestampMs: o.ts ?? 1_000,
    cleanSession: true,
    actorPersona: actor,
    step: {
      arm: 'probe',
      method,
      route: path.split('?')[0] ?? '/',
      pathAndQuery: path,
      status,
      actor: { handle: actor, role: 'member', tenant: 'org_a', auth: 'bearer' },
      ...(o.json !== undefined ? { json: o.json, body: JSON.stringify(o.json) } : {}),
      ...(o.requestJson !== undefined ? { requestJson: o.requestJson } : {}),
    },
  } as HydratableEntry
}

// ---------------------------------------------------------------- P0-1 crypto-forgery `:id` slot conflict
test('@kernel DA2 L06 P0-1 FP: digit-leading UUID / ULID readback on a sibling entity is never bound to the target', () => {
  const pairs: Array<[string, string]> = [
    ['550e8400-e29b-41d4-a716-446655440000', '6ba7b810-9dad-11d1-80b4-00c04fd430c8'],
    ['01arz3ndektsv4rrffq69g5fav', '01bx5zzkbkactav9wevgemmvrz'],
  ]
  for (const [targetId, foreignId] of pairs) {
    const target = hx('t', 'PATCH', 200, `/api/v1/projects/${targetId}`, { json: { ok: true } })
    const foreign = hx('rb', 'GET', 200, `/api/v1/projects/${foreignId}`, {
      ts: 2_000,
      json: { name: 'x' },
    })
    assert.equal(
      isReadbackBoundToTarget(foreign, target),
      false,
      `sibling ${foreignId} must conflict with ${targetId}`,
    )
    const child = hx('rb-c', 'GET', 200, `/api/v1/projects/${foreignId}/members`, {
      ts: 2_000,
      json: [],
    })
    assert.equal(
      isReadbackBoundToTarget(child, target),
      false,
      'child route under a sibling ID must conflict',
    )
    // Clean twin: the same concrete ID (any case / percent-encoding) and its own child route stay bound.
    const same = hx('rb-s', 'GET', 200, `/api/v1/projects/${targetId.toUpperCase()}`, {
      ts: 2_000,
      json: { name: 'x' },
    })
    assert.equal(isReadbackBoundToTarget(same, target), true, `same ID ${targetId} must bind`)
    const own = hx('rb-o', 'GET', 200, `/api/v1/projects/${encodeURIComponent(targetId)}/members`, {
      ts: 2_000,
      json: [],
    })
    assert.equal(isReadbackBoundToTarget(own, target), true, 'own child route must bind')
  }
})

test('@kernel R3-05 review FP: a dot-segment readback re-targeted past the target :id slot is never bound', () => {
  const a = '550e8400-e29b-41d4-a716-446655440000',
    b = '6ba7b810-9dad-11d1-80b4-00c04fd430c8'
  for (const [tId, sib] of [
    [a, b],
    ['12', '13'],
  ] as const) {
    const target = hx('t', 'PATCH', 200, `/api/v1/projects/${tId}`, { json: { ok: true } })
    for (const dot of ['..', '%2e%2e', '.%2E', '..%2f', '..%5c', './..', 'members/../..']) {
      const rb = hx('rb', 'GET', 200, `/api/v1/projects/${tId}/${dot}/${sib}`, {
        ts: 2_000,
        json: { name: 'x' },
      })
      assert.equal(isReadbackBoundToTarget(rb, target), false, `${tId}/${dot}/${sib} must not bind`)
    }
    // Clean twin: the target's own child route still binds.
    const own = hx('rb-o', 'GET', 200, `/api/v1/projects/${tId}/members`, { ts: 2_000, json: [] })
    assert.equal(isReadbackBoundToTarget(own, target), true, `${tId}/members must bind`)
  }
})

// ---------------------------------------------------------------- P0-3 auth-state-machine causal ordering
const ATT = 'Bearer att-session-4c7d1e9a2b6f'
function ax(
  id: string,
  seq: number,
  method: string,
  path: string,
  status: number,
  req?: unknown,
  res?: unknown,
): RawFactExchangeInput {
  return {
    exchangeId: id,
    seq,
    origin: 'https://app.test',
    method,
    pathAndQuery: path,
    actorPersona: 'mallory',
    status,
    requestHeaders: { authorization: ATT },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    ...(res === undefined ? {} : { responseBody: JSON.stringify(res), responseJson: res }),
  }
}
const runAsm = (exchanges: readonly RawFactExchangeInput[]) =>
  evaluateAuthStateMachineOracle({
    graph: buildEvidenceFactGraph({ exchanges, mintedCanaries: [] }),
    claim: {
      attackerPrincipal: 'mallory',
      baselineExchangeId: 'base',
      transitionExchangeId: 'step',
      controlExchangeId: 'ctl',
      readbackExchangeId: 'read',
      flawedParameter: 'role',
    },
  })
const B = (seq: number) =>
  ax('base', seq, 'GET', '/admin/settings', 403, undefined, { error: 'forbidden' })
const N = (seq: number) =>
  ax('ctl', seq, 'POST', '/invitations/accept', 403, { code: 'inv-code-1' }, { error: 'forbidden' })
const T = (seq: number) =>
  ax(
    'step',
    seq,
    'POST',
    '/invitations/accept',
    200,
    { code: 'inv-code-1', role: 'admin' },
    { ok: true },
  )
const R = (seq: number) =>
  ax('read', seq, 'GET', '/admin/settings', 200, undefined, { plan: 'enterprise' })

test('@kernel DA2 L06 P0-3 FP: a single-use transition own post-transition denial (B -> T -> N -> R) is never its negative control', () => {
  const late = runAsm([B(1), T(2), N(3), R(4)])
  assert.equal(late.confirmed, false)
  assert.equal(late.rejectedBy, 'control_not_before_transition', late.reason)
  const preBaseline = runAsm([N(1), B(2), T(3), R(4)])
  assert.equal(preBaseline.confirmed, false)
  assert.equal(preBaseline.rejectedBy, 'control_not_before_transition', preBaseline.reason)
  // A non-denied (recon) exchange between N and T breaks causal adjacency.
  const recon = ax('peek', 3, 'GET', '/invitations', 200, undefined, { items: [] })
  const gap = runAsm([B(1), N(2), recon, T(4), R(5)])
  assert.equal(gap.confirmed, false)
  assert.equal(gap.rejectedBy, 'control_transition_gap', gap.reason)
  // Clean twin: strict B -> N -> T -> R confirms.
  const ok = runAsm([B(1), N(2), T(3), R(4)])
  assert.equal(ok.confirmed, true, `${ok.rejectedBy}: ${ok.reason}`)
})
