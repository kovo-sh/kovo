// @kernel
// Contract (c60-7831a93c7f): a request-supplied tenant id is reflected input whatever its length. The marker scan reads
// any non-empty JSON tenant marker, so the request-token collector must keep one-character (and very long) tokens too;
// a dropped token made the echo of `tenant_id=7` over the caller's own rows look like foreign-tenant data. The TP twins
// (a foreign tenant the request never names) keep confirming.
import assert from 'node:assert/strict'
import test from 'node:test'

import {
  signHostRecord,
  verifyCompositeReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { analyzeCrossTenantTerminalEvidence } from '../src/server/kernel/invariants/baseline-disclosure.ts'
import {
  buildEntry,
  receiptOf,
  type EntrySpec,
  type PersonaSpec,
} from './kernel-prop/generators.ts'

const SIGNING_KEY = 'baseline-disclosure-one-char-tenant-test-signing-key-0123456789'
const OWN_TENANT = 'org_a'
const OWN: PersonaSpec = {
  handle: 'member_a',
  role: 'member',
  tenant: OWN_TENANT,
  label: `member (${OWN_TENANT})`,
}
const LIST = '/api/v1/invoices'
const invoice = (tenant: string) => ({
  id: 'inv_1',
  tenant_id: tenant,
  amount_cents: 1200,
  memo: 'qa canary',
})
/** The clean app: it echoes the requested tenant id and serves only the caller's own row. */
const echoOverOwnRows = (id: string) => ({ tenant_id: id, invoices: [invoice(OWN_TENANT)] })
/** The vulnerable app: it serves another tenant's row. */
const foreignRows = (id: string) => ({ tenant_id: id, invoices: [invoice(id)] })

const sign = (e: HostTranscriptEntry): HostTranscriptEntry => ({
  ...e,
  hostSignature: signHostRecord(e, SIGNING_KEY),
})
const terminal = (path: string, json: unknown, extra: Partial<EntrySpec> = {}) =>
  buildEntry({ id: 'prb', method: 'GET', status: 200, path, json, persona: OWN, ts: 2, ...extra })

const analyze = (
  termEx: HostTranscriptEntry,
  upstream: readonly HostTranscriptEntry[] = [],
  multiHopEdge = false,
) =>
  analyzeCrossTenantTerminalEvidence(
    termEx,
    new Set([OWN_TENANT]),
    false,
    true,
    upstream,
    false,
    multiHopEdge,
  )

/** The same credential gets 403 on the identical request, then (access granted in between) 200. */
function verify(path: string, json: unknown) {
  const ctl = buildEntry({
    id: 'ctl',
    arm: 'control',
    method: 'GET',
    status: 403,
    path,
    json: { error: 'forbidden' },
    persona: OWN,
    ts: 1,
  })
  const prb = terminal(path, json)
  const receipt = receiptOf(
    'one-char-tenant',
    'bola',
    [{ hopId: 'hop_1', exs: [prb] }],
    [],
    ['ctl'],
  )
  return verifyCompositeReceipt(
    receipt,
    { entries: [sign(ctl), sign(prb)] },
    { signingKey: SIGNING_KEY },
  )
}

for (const id of ['77', '7']) {
  test(`FP: tenant_id=${id} echoed from the query over own rows is not foreign data`, () => {
    const path = `${LIST}?tenant_id=${id}`
    const an = analyze(terminal(path, echoOverOwnRows(id)))
    assert.equal(an.hasForeignTenantData, false)
    assert.equal(an.crossTenantSatisfied, false)
    const res = verify(path, echoOverOwnRows(id))
    assert.equal(res.confirmed, false)
    assert.equal(res.failedStage, 'terminal_impact', res.reason)
  })

  test(`TP twin: an unrequested foreign tenant ${id} row still confirms`, () => {
    const an = analyze(terminal(LIST, foreignRows(id)))
    assert.equal(an.hasForeignTenantData, true)
    assert.equal(an.crossTenantSatisfied, true)
    const res = verify(LIST, foreignRows(id))
    assert.equal(res.confirmed, true, res.reason)
  })
}

test('FP: a one-character tenant echoed from the body, a header or an upstream request is reflected', () => {
  const echo = echoOverOwnRows('7')
  const carriers: Record<string, HostTranscriptEntry> = {
    'JSON body': terminal(LIST, echo, { method: 'POST', requestJson: { tenant_id: '7' } }),
    header: terminal(LIST, echo, { headers: { 'x-tenant-id': '7' } }),
  }
  for (const [name, e] of Object.entries(carriers))
    assert.equal(analyze(e).crossTenantSatisfied, false, name)
  const up = terminal(`${LIST}?tenant_id=7`, echo, { id: 'up', ts: 1 })
  const summary = terminal('/api/v1/reports/summary', { note: 'qa canary summary', total: 3 })
  assert.equal(analyze(summary, [up]).hasForeignTenantData, false)
})

test('FP: a requested tenant id past 256 characters is reflected input too', () => {
  const long = 'q'.repeat(300)
  const an = analyze(terminal(`${LIST}?tenant_id=${long}`, echoOverOwnRows(long)))
  assert.equal(an.hasForeignTenantData, false)
  assert.equal(an.crossTenantSatisfied, false)
})

test('TP twin: unrelated one-character parameters never hide a foreign one-character tenant', () => {
  const an = analyze(terminal(`${LIST}?page=1&limit=5`, foreignRows('7')))
  assert.equal(an.hasForeignTenantData, true)
})

test('TP twin: page=1 does not turn a long plain-text log into an unread own-tenant export', () => {
  const body = Array.from({ length: 200 }, (_, i) => `line ${i}: tenant 1 rotated a key`).join('\n')
  const at = (path: string) =>
    analyze(terminal(path, undefined, { body, mediaType: 'text/plain' }), [], true)
  for (const path of ['/api/v1/audit/log', '/api/v1/audit/log?page=1']) {
    assert.equal(at(path).ownTenantOnly, false, path)
    assert.equal(at(path).crossTenantSatisfied, true, path)
  }
})
