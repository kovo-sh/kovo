// @kernel @fixes QA-B5CBADA71-ORDER-AND-ECON
/**
 * QA-B5CBADA71-ORDER-AND-ECON: completion-order straddles and unbound economic operands fail closed.
 *   - n8 anon denied control: a control -> probe pair ordered only by completion stamps (a straddle), or an in-flight
 *     writer straddling the control -> probe window, never binds; a clean host-span-ordered twin still binds.
 *   - n7 `findCapValue`: disagreeing cap-named siblings or a substring-only cap name bind no cap.
 *   - n1 `webhookReadbackBound`: a short id, an untimed / straddling / off-origin readback, or a pure echo never binds.
 *   - n4 `exactReadKey`: reads aimed at different accounts by selector header never share a read key.
 *   - n14 `settledOrderCeiling`: split tenders sum; n15 `discountScopedThreshold`: only the applied discount's own threshold.
 *   - n5 R3-05 revision: clocked `hydratable_entries` stay seq-ordered (a same-ms back-to-back or straddling pair is
 *     never `concurrent`, which would skip strict-order vetoes such as `isStrictlyAfter` anchors).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { CompositeProofReceipt, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  canAllowCredentiallessRootWithoutAuthHop,
  KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL,
} from '../src/server/kernel/invariants/credential-provenance.ts'
import {
  findCapValue,
  webhookReadbackBound,
} from '../src/server/kernel/receipts/proof-receipt-2.ts'
import { exactReadKey } from '../src/server/kernel/support/resource-identity.ts'
import { discountScopedThreshold } from '../src/server/kernel/support/hydrate-2.ts'
import { settledOrderCeiling } from '../src/server/kernel/support/settled-order-ceiling.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { HydratableEntry } from '../src/server/kernel/ir/transcript-entry.ts'
import { citedSteps } from './helpers/webhook-delivery-readback.ts'

const ORIGIN = 'https://portal.acme.test'
const T0 = 1_700_000_000_000

type Span = readonly [number, number]

function anonEntry(id: 'ctl' | 'prb', span: Span): HostTranscriptEntry {
  const probe = id === 'prb'
  const json = probe ? { records: [{ id: 'rec-1', email: 'ops@acme.test' }] } : { error: 'denied' }
  return {
    exchangeId: id,
    origin: ORIGIN,
    timestampMs: T0 + span[1],
    startedAt: T0 + span[0],
    endedAt: T0 + span[1],
    actorPersona: null,
    cleanSession: true,
    step: {
      id,
      arm: probe ? 'probe' : 'control',
      method: 'GET',
      route: '/api/admin/records',
      pathAndQuery: '/api/admin/records',
      status: probe ? 200 : 401,
      actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
      json,
      body: JSON.stringify(json),
      responseHeaders: { 'content-type': 'application/json' },
      requestHeaders: probe
        ? { authorization: `Bearer ${KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL}` }
        : {},
    },
  } as unknown as HostTranscriptEntry
}

/** A member-session write (credentialed, mutating) recorded with its host span. */
function writer(span: Span): HostTranscriptEntry {
  return {
    exchangeId: 'w',
    origin: ORIGIN,
    timestampMs: T0 + span[1],
    startedAt: T0 + span[0],
    endedAt: T0 + span[1],
    actorPersona: 'member_a',
    step: {
      id: 'w',
      arm: 'setup',
      method: 'POST',
      route: '/api/admin/settings',
      pathAndQuery: '/api/admin/settings',
      status: 200,
      actor: {
        handle: 'member_a',
        role: 'member',
        tenant: 'org_a',
        auth: 'bearer',
        sameSite: null,
      },
      requestHeaders: {
        authorization: 'Bearer member-a-session',
        'content-type': 'application/json',
      },
      requestJson: { visibility: 'public' },
      json: { ok: true },
      body: '{"ok":true}',
    },
  } as unknown as HostTranscriptEntry
}

function anonBinds(ctl: Span, prb: Span, extra: readonly HostTranscriptEntry[] = []): boolean {
  const [c, p] = [anonEntry('ctl', ctl), anonEntry('prb', prb)]
  const receipt = {
    hops: [{ hopId: 'hop_1' }],
    terminalImpact: { preChainControlExchangeIds: ['ctl'] },
  } as unknown as CompositeProofReceipt
  return canAllowCredentiallessRootWithoutAuthHop({
    receipt,
    execEntries: [p],
    termHopExchangeIds: ['prb'],
    termEx: p,
    termContract: 'access_control',
    isCrossTenantCls: false,
    entriesById: new Map([c, p, ...extra].map(e => [e.exchangeId, e] as const)),
    options: {},
  })
}

describe('n8 anon denied control binds only on host-span order', () => {
  it('clean twin: a control done before the probe was sent binds', () => {
    assert.equal(anonBinds([0, 10], [400, 500]), true)
    assert.equal(anonBinds([0, 10], [400, 500], [writer([600, 700])]), true, 'post-probe writer')
  })
  it('a control still in flight when the probe was sent never binds (completion stamps ordered it)', () => {
    assert.equal(anonBinds([0, 450], [400, 500]), false)
  })
  it('a writer straddling the control -> probe window vetoes (its completion stamp is after the probe)', () => {
    assert.equal(anonBinds([0, 10], [400, 500], [writer([50, 600])]), false)
    assert.equal(anonBinds([0, 10], [400, 500], [writer([5, 30])]), false, 'overlaps the control')
  })
})

const step = (overrides: Partial<ImpactStep>): ImpactStep => ({
  id: 's',
  arm: 'control',
  method: 'GET',
  status: 200,
  actor: { handle: 'member_a', role: 'member', tenant: 'org_a', auth: 'bearer', sameSite: null },
  origin: ORIGIN,
  ...overrides,
})

describe('n7 findCapValue binds one anchored, agreeing cap', () => {
  it('disagreeing cap-named siblings bind no cap', () => {
    const base = step({ json: { wallet: { balance: 2, limit: 3, max_uses: 9 } } })
    const post = step({ json: { wallet: { balance: 4, limit: 3, max_uses: 9 } } })
    assert.equal(findCapValue(base, post, 'wallet.balance'), null)
  })
  it('a cap name matched only as a substring binds no cap', () => {
    const base = step({ json: { wallet: { balance: 2, max_per_request: 3 } } })
    const post = step({ json: { wallet: { balance: 4, max_per_request: 3 } } })
    assert.equal(findCapValue(base, post, 'wallet.balance'), null)
  })
  it('positive control: agreeing whole-name caps bind', () => {
    const base = step({ json: { wallet: { balance: 2, limit: 3, max_uses: 3 } } })
    const post = step({ json: { wallet: { balance: 4, limit: 3, max_uses: 3 } } })
    assert.equal(findCapValue(base, post, 'wallet.balance')?.value, 3)
  })
})

describe('n1 webhookReadbackBound requires a bindable id, host-span order, origin and a held value', () => {
  const EVT = 'evt_9f3k2m7q'
  const request = { event_id: EVT, reference: 'invoice-77-settled' }
  const probe = step({
    arm: 'probe',
    method: 'POST',
    pathAndQuery: '/webhooks/settlement',
    startedAt: 100,
    endedAt: 110,
  })
  const readback = (o: Partial<ImpactStep> = {}): ImpactStep =>
    step({
      requestHeaders: {}, // recorded and empty: an unrecorded plane never binds a readback
      pathAndQuery: `/api/events/${EVT}`,
      startedAt: 200,
      endedAt: 210,
      json: { id: EVT, reference: 'invoice-77-settled' },
      ...o,
    })
  const control = step({
    method: 'POST',
    pathAndQuery: '/webhooks/settlement',
    status: 401,
    startedAt: 20,
    endedAt: 30,
  })
  // c60-08da60764a: the identical readback served without the id, after the refused control and before the delivery.
  const baseline = step({
    requestHeaders: {}, // recorded and empty: an unrecorded plane never binds a readback
    pathAndQuery: `/api/events/${EVT}`,
    startedAt: 50,
    endedAt: 60,
    json: {},
  })
  const bound = (rb: ImpactStep, req: unknown = request) =>
    webhookReadbackBound(citedSteps([control, baseline, probe, rb]), 0, 2, req)
  it('positive control: a later same-origin readback serving the held delivery binds', () => {
    assert.equal(bound(readback()), true)
  })
  it('a short or repetitive id never binds', () => {
    const shortReq = { event_id: 'e1', reference: 'invoice-77-settled' }
    assert.equal(
      bound(readback({ json: { id: 'e1', reference: 'invoice-77-settled' } }), shortReq),
      false,
    )
  })
  it('an untimed, straddling or pre-probe readback never binds (receipt position never orders)', () => {
    assert.equal(bound(readback({ startedAt: undefined, endedAt: undefined })), false)
    assert.equal(bound(readback({ startedAt: 105, endedAt: 210 })), false)
    assert.equal(
      webhookReadbackBound(
        citedSteps([control, baseline, readback({ startedAt: 70, endedAt: 80 }), probe]),
        0,
        3,
        request,
      ),
      false,
    )
  })
  it('an off-origin readback or a pure id echo never binds', () => {
    assert.equal(bound(readback({ origin: 'https://other.acme.test' })), false)
    assert.equal(bound(readback({ json: { id: EVT } })), false)
  })
})

describe('n4 exactReadKey binds the account selector header', () => {
  const key = (headers: Record<string, string>) =>
    exactReadKey(
      {
        exchangeId: 'r',
        step: {
          method: 'GET',
          pathAndQuery: '/api/balance',
          actor: { handle: 'member_a' },
          requestHeaders: headers,
        },
      },
      () => null,
    )
  it('two accounts selected by header never share a read key', () => {
    assert.notEqual(key({ 'x-account-id': 'acct-1' }), key({ 'x-account-id': 'acct-2' }))
    assert.notEqual(key({ 'X-Tenant-Id': 't1' }), key({}))
  })
  it('the same selector (any header case) keeps one key', () => {
    assert.equal(key({ 'x-account-id': 'acct-1' }), key({ 'X-Account-Id': 'acct-1' }))
  })
  it('an unlisted selector header still splits two reads (inverted polarity)', () => {
    assert.notEqual(key({ 'x-wallet-ref': 'w-1' }), key({ 'x-wallet-ref': 'w-2' }))
    assert.notEqual(key({ 'account-selector': 'a1' }), key({}))
  })
  it('a per-request anti-forgery nonce never splits one read', () => {
    assert.equal(key({ 'x-csrf-token': 'n1' }), key({ 'x-csrf-token': 'n2' }))
  })
})

describe('n14 / n15 economic operands bind their own scope', () => {
  it('n14: a split tender sums instead of reading the first row as the paid ceiling', () => {
    const order = { paid: true, payments: [{ amount: 30 }, { amount: 70 }] }
    const keys = { paid: ['amount'], paidFlags: ['paid'], orderTotals: [], refunds: [] }
    assert.deepEqual(settledOrderCeiling(order, { equation: 'underpaid_fulfillment', keys }), {
      amount: 100,
      holdsPaid: true,
    })
  })
  it('n15: only the applied discount object threshold binds; disagreeing thresholds bind none', () => {
    const ok = { shipping: { min_subtotal: 500 }, discount: { amount: 10, min_subtotal: 100 } }
    assert.equal(discountScopedThreshold(ok, ['amount'], ['min_subtotal']), 100)
    const two = {
      promos: [
        { amount: 5, min_subtotal: 50 },
        { amount: 10, min_subtotal: 100 },
      ],
    }
    assert.equal(discountScopedThreshold(two, ['amount'], ['min_subtotal']), undefined)
    // R3-05 review: an upsell tier's threshold never binds to the applied discount that names none of its own.
    const upsell = {
      min_subtotal: 20,
      applied: { amount: 5 },
      upsell: { amount: 10, min_subtotal: 100 },
    }
    assert.equal(discountScopedThreshold(upsell, ['amount'], ['min_subtotal']), undefined)
  })
})

describe('n5 clocked hydratable entries keep the seq order strict-order vetoes need', () => {
  const clocked = (exchangeId: string, seq: number, span: Span): HydratableEntry =>
    ({
      exchangeId,
      seq,
      timestampMs: T0 + span[1],
      startedAt: T0 + span[0],
      endedAt: T0 + span[1],
      step: { id: exchangeId, method: 'POST', pathAndQuery: '/api/me/role', status: 200, json: {} },
    }) as unknown as HydratableEntry
  const order = (a: Span, b: Span): string => {
    const view = sealLiveEvidenceView({
      kind: 'hydratable_entries',
      epoch: Object.freeze({ id: 'b5cbada71-n5' }),
      custody: 'legacy_host_window',
      entries: [clocked('a', 1, a), clocked('b', 2, b)],
    })
    const [x, y] = [view.ref('a'), view.ref('b')]
    if ('kind' in x || 'kind' in y) throw new Error('clocked hydratable entry left unsealed')
    return view.order(x, y)
  }
  it('a pair ending and starting in the same millisecond is host-seq ordered, never concurrent', () => {
    assert.equal(order([0, 5], [5, 9]), 'before')
  })
  it('a tied or straddling clocked pair keeps the seq order too', () => {
    assert.equal(order([5, 5], [5, 5]), 'before')
    assert.equal(order([0, 8], [3, 9]), 'before')
  })
})
