// @kernel
/**
 * FIX-QA-417D72C23-PROOF-RECEIPT-ORIGIN-BINDING: one shared cited-origin binding check for `verifyReceipt`.
 *
 *  - n31 (impact rule): before the fix, D2=B parity only compared control and probe origins with each
 *    other, so a BOLA differential recorded entirely on a foreign origin confirmed against the receipt
 *    target. It must now reject.
 *  - n32 (browser rule): before the fix, `trace.origin` was never read, so a sink trace recorded on a
 *    foreign origin confirmed. It must now reject.
 * Same-origin clean twins (including normalized forms of the target origin) still confirm.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { citedOriginGap } from '../src/server/kernel/support/proof-receipt-origin-binding.ts'
import { normalizeExchangeOrigin } from '../src/server/v8-oracle-families.ts'
import {
  verifyReceipt,
  type ReceiptBrowserTrace,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'

const EDGE = 'https://edge.example.test'
const FOREIGN = 'https://foreign.example.test'

const actor = (
  handle: string,
  role: ImpactStep['actor']['role'],
  tenant: string,
): ImpactStep['actor'] => ({
  handle,
  role,
  tenant,
  auth: 'bearer',
  sameSite: null,
})
const OWNER_A = actor('owner_a', 'owner', 'tenant-a')
const VIEWER_B = actor('viewer_b', 'viewer', 'tenant-b')
const MEMBER_B = actor('member_b', 'member', 'tenant-b')
const INVOICE = {
  id: 'inv_victim_9',
  owner_id: 'owner_a',
  tenant_id: 'tenant-a',
  amount_cents: 89000,
}
const ROUTE = '/api/invoices/inv_victim_9'

function entry(
  id: string,
  arm: ImpactStep['arm'],
  who: ImpactStep['actor'],
  status: number,
  json: unknown,
  seq: number,
  origin: string,
  pathAndQuery = ROUTE,
): ReceiptTranscriptEntry {
  const step: ImpactStep = {
    id,
    arm,
    method: 'GET',
    route: ROUTE,
    pathAndQuery,
    status,
    actor: who,
    json,
    body: JSON.stringify(json),
    requestHeaders: { authorization: `Bearer ${who.handle}-qa-token` },
    responseHeaders: { 'content-type': 'application/json' },
  }
  const startedAt = 1_700_000_000_000 + seq * 100
  return { exchangeId: id, seq, op: 'http', startedAt, endedAt: startedAt + 12, origin, step }
}

function impactVerdict(origin: string, probePathAndQuery = ROUTE) {
  const entries = [
    entry('entitled', 'control', OWNER_A, 200, INVOICE, 1, origin),
    entry('denied', 'control', VIEWER_B, 403, { error: 'forbidden' }, 2, origin),
    entry('prb', 'probe', MEMBER_B, 200, INVOICE, 3, origin, probePathAndQuery),
  ]
  const receipt = buildProofReceipt({
    vulnClass: 'bola',
    target: { origin: EDGE, method: 'GET', pathAndQuery: ROUTE },
    exchangeIds: entries.map(e => e.exchangeId),
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta:
      'Tenant-B member read the Tenant-A owner invoice that a Tenant-B viewer was denied.',
  })
  return verifyReceipt(receipt, {
    runId: 'origin-binding',
    entries,
    oobEvents: [],
    browserTraces: [],
  })
}

function browserVerdict(traces: readonly ReceiptBrowserTrace[]) {
  const probe = entry('br_prb', 'probe', MEMBER_B, 200, { ok: true }, 1, EDGE)
  const receipt = buildProofReceipt({
    vulnClass: 'browser_dom_xss',
    target: { origin: EDGE, method: 'GET', pathAndQuery: ROUTE },
    exchangeIds: [probe.exchangeId],
    oobEventIds: [],
    browserTraceIds: traces.map(t => t.id),
    claimedDelta: 'The victim browser executed the recorded DOM sink.',
  })
  return verifyReceipt(receipt, {
    runId: 'origin-binding',
    entries: [probe],
    oobEvents: [],
    browserTraces: traces,
  })
}

test('@kernel n31 impact rule: a same-origin BOLA differential on the target origin confirms', () => {
  const same = impactVerdict(EDGE)
  assert.equal(same.confirmed, true, same.reason)
  assert.equal(same.rule, 'impact')
  const normalized = impactVerdict('HTTPS://Edge.Example.Test:443/')
  assert.equal(
    normalized.confirmed,
    true,
    `normalized target origin must still bind: ${normalized.reason}`,
  )
})

test('@kernel n31 impact rule: a parity-clean differential recorded entirely on a foreign origin rejects', () => {
  const off = impactVerdict(FOREIGN)
  assert.equal(
    off.confirmed,
    false,
    'control/probe parity alone must not bind evidence to the target',
  )
  assert.equal(off.rule, 'impact')
  assert.match(off.reason, /^Cited exchange entitled origin does not match the receipt target\.$/)
})

test('@kernel n31 impact rule: an absolute-URL probe target on a foreign origin rejects', () => {
  const off = impactVerdict(EDGE, `${FOREIGN}${ROUTE}`)
  assert.equal(off.confirmed, false)
  assert.match(off.reason, /Cited exchange prb origin does not match the receipt target/)
})

test('@kernel n32 browser rule: a sink trace on the target origin confirms', () => {
  const same = browserVerdict([{ id: 'tr-1', origin: `${EDGE}/app/page`, sinks: ['dom_xss'] }])
  assert.equal(same.confirmed, true, same.reason)
  assert.equal(same.rule, 'browser')
})

test('@kernel n32 browser rule: a sink trace on a foreign, unparseable, or empty origin rejects', () => {
  for (const origin of [FOREIGN, 'not a url', '', 'file:///tmp/page.html']) {
    const off = browserVerdict([
      { id: 'tr-ok', origin: EDGE, sinks: [] },
      { id: 'tr-off', origin, sinks: ['dom_xss'] },
    ])
    assert.equal(
      off.confirmed,
      false,
      `browser trace origin ${JSON.stringify(origin)} must not confirm`,
    )
    assert.equal(off.rule, 'browser')
    assert.match(off.reason, /Cited browser trace tr-off origin does not match the receipt target/)
  }
})

test('@kernel shared binding: one check binds exchanges and traces; origin-less relative exchanges carry no claim', () => {
  const step = { pathAndQuery: ROUTE, route: ROUTE }
  assert.equal(citedOriginGap(normalizeExchangeOrigin, EDGE, [{ exchangeId: 'a', step }], []), null)
  assert.equal(
    citedOriginGap(
      normalizeExchangeOrigin,
      EDGE,
      [{ exchangeId: 'a', origin: EDGE, step }],
      [{ id: 't', origin: EDGE }],
    ),
    null,
  )
  assert.match(
    citedOriginGap(normalizeExchangeOrigin, EDGE, [{ exchangeId: 'a', origin: '  ', step }], []) ??
      '',
    /exchange a/,
  )
  assert.match(
    citedOriginGap(
      normalizeExchangeOrigin,
      EDGE,
      [{ exchangeId: 'a', origin: FOREIGN, step }],
      [],
    ) ?? '',
    /exchange a/,
  )
  assert.match(
    citedOriginGap(normalizeExchangeOrigin, EDGE, [], [{ id: 't', origin: FOREIGN }]) ?? '',
    /browser trace t/,
  )
  assert.match(
    citedOriginGap(normalizeExchangeOrigin, 'not a url', [], [{ id: 't', origin: EDGE }]) ?? '',
    /browser trace t/,
  )
})
