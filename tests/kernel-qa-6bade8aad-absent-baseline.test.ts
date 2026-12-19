// @kernel @fixes FIX-QA-6BADE8AAD-ABSENT-BASELINE
/**
 * QA 6bade8aad structural ask 2: an absent baseline never reads as a delta.
 *
 * - underpaid_fulfillment: `before` was hard-coded `0`, so an order the baseline already showed finalized and
 *   short-paid confirmed without the action changing anything. The baseline's own settlement is now the `before`.
 * - mass_assignment: a field the baseline never observed (`undefined` before value) counted as a change. It now
 *   counts only when the baseline view carries the path, or served the probe object from the after-read's own target.
 *
 * Each rejecting pin confirmed on the pre-fix kernel; each clean twin still confirms.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  assessMassAssignmentImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'qa-6bade8aad-absent-baseline-signing-key-0123456789'
const ACTOR: ActorIdentity = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org-a',
  auth: 'bearer',
  sameSite: null,
}

const step = (
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  status: number,
  json?: unknown,
  requestJson?: unknown,
): ImpactStep => ({
  id,
  arm,
  method,
  status,
  actor: ACTOR,
  route: path.split('?')[0]!,
  pathAndQuery: path,
  ...(json === undefined ? {} : { json, body: JSON.stringify(json) }),
  ...(requestJson === undefined ? {} : { requestJson }),
})

function entry(s: ImpactStep, ts: number): HostTranscriptEntry {
  const base: HostTranscriptEntry = {
    exchangeId: s.id,
    step: s,
    seq: ts,
    timestampMs: ts,
    actorPersona: ACTOR.handle,
    cleanSession: true,
    actorRoleLabel: `${ACTOR.role} (${ACTOR.tenant})`,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

describe('underpaid_fulfillment: the baseline settlement is the observed before', () => {
  const underpaid = (baseJson: unknown) => {
    const entries = [
      entry(step('uf-base', 'control', 'GET', '/orders/42', 200, baseJson), 1_000),
      entry(
        step('uf-act', 'probe', 'POST', '/orders/42/notes', 200, { ok: true }, { n: 1 }),
        2_000,
      ),
      entry(
        step('uf-fin', 'control', 'GET', '/orders/42', 200, {
          id: 42,
          amount_paid: 50,
          total: 100,
          status: 'fulfilled',
        }),
        3_000,
      ),
    ]
    return defaultTerminalOracleRegistry.evaluate(
      HostFactLog.fromTranscript({ entries }),
      {
        kind: 'v8_family',
        family: 'economic_conservation',
        rawInput: {
          equation: 'underpaid_fulfillment',
          baselineExchangeId: 'uf-base',
          actionExchangeIds: ['uf-act'],
          finalExchangeId: 'uf-fin',
        },
      },
      { signingKey: SIGNING_KEY },
    )
  }

  test('an order the baseline already showed finalized and short-paid is not an in-window underpayment', () => {
    const r = underpaid({ id: 42, amount_paid: 50, total: 100, status: 'fulfilled' })
    assert.equal(r.confirmed, false, r.reason)
  })

  test('a baseline charge the settled-record reader cannot read is unobserved (fail closed)', () => {
    const r = underpaid({ id: 42, amount_paid: 50, status: 'fulfilled', total: 'n/a' })
    assert.equal(r.confirmed, false, r.reason)
  })

  test('clean twin: a pending, uncharged baseline order finalized short-paid still confirms', () => {
    const r = underpaid({ id: 42, subtotal: 100, status: 'pending' })
    assert.equal(r.confirmed, true, r.reason)
  })

  test('clean twin: a finalized baseline whose shortfall grew still confirms', () => {
    const r = underpaid({ id: 42, amount_paid: 50, total: 60, status: 'fulfilled' })
    assert.equal(r.confirmed, true, r.reason)
  })

  test('R3-05: finalized uncharged, empty, stateless, missing-state, or flag-finalized baselines fail closed', () => {
    for (const baseJson of [
      { id: 42, total: 100, status: 'fulfilled' },
      { id: 42, paid: 50, total: 100, status: 'fulfilled' },
      {},
      [],
      { id: 42, subtotal: 100 },
      { id: 42, amount_paid: 50, total: 100 },
      { id: 42, amount_paid: 50, total: 100, fulfillment: { status: 'fulfilled' } },
      { id: 42, status: 'active', fulfilled: true, total: 100 },
      { id: 42, amount_paid: 100, charged_amount: 'n/a', total: 100, status: 'fulfilled' },
    ]) {
      const r = underpaid(baseJson)
      assert.equal(r.confirmed, false, `${JSON.stringify(baseJson)} => ${r.reason}`)
    }
  })

  test('R3-05: conflicting baseline state, total, or charge keys resolve fail-closed toward baseline shortfall', () => {
    for (const baseJson of [
      { id: 42, status: 'active', fulfillment_state: 'fulfilled', amount_paid: 50, total: 100 },
      { id: 42, amount_paid: 50, total: 50, order_total: 100, status: 'fulfilled' },
      { id: 42, amount_paid: 50, charged_amount: 100, total: 100, status: 'fulfilled' },
    ]) {
      const r = underpaid(baseJson)
      assert.equal(r.confirmed, false, `${JSON.stringify(baseJson)} => ${r.reason}`)
    }
  })

  test('R3-05: a baseline raw body repeating a JSON key fails closed', () => {
    const baseStep: ImpactStep = {
      ...step('uf-base', 'control', 'GET', '/orders/42', 200, {
        id: 42,
        status: 'pending',
        subtotal: 100,
      }),
      body: '{"id":42,"status":"fulfilled","status":"pending","subtotal":100}',
    }
    const entries = [
      entry(baseStep, 1_000),
      entry(
        step('uf-act', 'probe', 'POST', '/orders/42/notes', 200, { ok: true }, { n: 1 }),
        2_000,
      ),
      entry(
        step('uf-fin', 'control', 'GET', '/orders/42', 200, {
          id: 42,
          amount_paid: 50,
          total: 100,
          status: 'fulfilled',
        }),
        3_000,
      ),
    ]
    const r = defaultTerminalOracleRegistry.evaluate(
      HostFactLog.fromTranscript({ entries }),
      {
        kind: 'v8_family',
        family: 'economic_conservation',
        rawInput: {
          equation: 'underpaid_fulfillment',
          baselineExchangeId: 'uf-base',
          actionExchangeIds: ['uf-act'],
          finalExchangeId: 'uf-fin',
        },
      },
      { signingKey: SIGNING_KEY },
    )
    assert.equal(r.confirmed, false, r.reason)
  })

  test('R3-05 clean twin: wrapped pending baseline and pending baseline with null fulfillment_state still confirm', () => {
    assert.equal(underpaid({ order: { id: 42, subtotal: 100, status: 'pending' } }).confirmed, true)
    assert.equal(
      underpaid({ id: 42, subtotal: 100, status: 'pending', fulfillment_state: null }).confirmed,
      true,
    )
  })
})

describe('mass_assignment: a field the baseline never observed is not a change', () => {
  const USER = '/api/users/usr_a1'
  // pmr-96c71a6131ef: clean twins carry a host-attested event (a persisted readback alone never confirms).
  const run = (
    beforeJson: unknown,
    sent: Record<string, unknown>,
    afterJson: unknown,
    oracleEvents: string[] = [],
  ) =>
    assessMassAssignmentImpact({
      impactClass: 'mass_assignment',
      oracleEvents,
      steps: [
        step('before', 'control', 'GET', USER, 200, beforeJson),
        step('prb', 'probe', 'PATCH', USER, 200, { ok: true }, sent),
        step('after', 'control', 'GET', USER, 200, afterJson),
      ],
    })
  const sent = { name: 'Zed', role: 'admin' }
  const after = { id: 'usr_a1', name: 'Zed', role: 'admin' }

  test('a baseline that omits the role field never shows the role changed', () => {
    const r = run({ id: 'usr_a1', name: 'Ann' }, sent, after)
    assert.deepEqual(r.evidence.protectedFields, [])
    assert.equal(r.satisfied, false, r.reason)
  })

  test('a nested role the baseline omits is unknown, not a change', () => {
    const r = run(
      { id: 'usr_a1', name: 'Ann', access: {} },
      { name: 'Zed', access: { role: 'admin' } },
      { id: 'usr_a1', name: 'Zed', access: { role: 'admin' } },
    )
    assert.deepEqual(r.evidence.protectedFields, [])
    assert.equal(r.satisfied, false, r.reason)
  })

  test('clean twin: the baseline read the role, so its change persists', () => {
    const r = run({ id: 'usr_a1', name: 'Ann', role: 'member' }, sent, after, ['mass_assignment'])
    assert.deepEqual(r.evidence.protectedFields, ['role'])
    assert.equal(r.satisfied, true, r.reason)
  })

  test('clean twin: an explicit null role in the baseline is an observed value', () => {
    const r = run({ id: 'usr_a1', name: 'Ann', role: null }, sent, after, ['mass_assignment'])
    assert.deepEqual(r.evidence.protectedFields, ['role'])
    assert.equal(r.satisfied, true, r.reason)
  })

  test('R3-05: a punctuated key never aliases onto an explicit null sibling in the baseline', () => {
    const r = run(
      { id: 'usr_a1', name: 'Ann', role: null },
      { '.role': 'admin' },
      { id: 'usr_a1', name: 'Ann', role: null, '.role': 'admin' },
    )
    assert.deepEqual(r.evidence.protectedFields, [])
    assert.equal(r.satisfied, false, r.reason)
  })
})
