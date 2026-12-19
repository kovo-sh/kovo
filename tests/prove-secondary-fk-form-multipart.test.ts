/**
 * `secondary_fk_write` settlement resolves `fkLeafPath` in url-encoded and multipart form bodies (not only JSON): the
 * probe body is decoded by the shared wire decoder the kernel fact graph runs, keys stay verbatim, and multipart file
 * parts are never candidate FK values.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  planSecondaryFkSettlement,
  type SecondaryFkBindingRejection,
  type SecondaryFkSettlementPlan,
} from '../src/server/verify/coding-prove/prove-secondary-fk-settlement.ts'
import { hopCustody } from './helpers/prior-grant-custody.ts'

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'x',
  seq: 1,
  origin: 'http://127.0.0.1:1',
  method: 'GET',
  path: '/',
  pathAndQuery: '/',
  query: {},
  rawRequestUrl: '/',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: over.responseJson === undefined ? '' : JSON.stringify(over.responseJson),
  responseJson: undefined,
  actorPersona: 'anonymous',
  actorTenant: null,
  actorRole: null,
  credentialFingerprint: null,
  usedHandles: [],
  ...over,
})

const FORM = 'application/x-www-form-urlencoded'
const BOUNDARY = 'kovoTestBoundary7f3a'
const MULTIPART = `multipart/form-data; boundary=${BOUNDARY}`

const multipartBody = (
  parts: readonly { name: string; value: string; filename?: string }[],
): string =>
  parts
    .map(
      p =>
        `--${BOUNDARY}\r\nContent-Disposition: form-data; name="${p.name}"` +
        (p.filename ? `; filename="${p.filename}"\r\nContent-Type: application/octet-stream` : '') +
        `\r\n\r\n${p.value}\r\n`,
    )
    .join('') + `--${BOUNDARY}--\r\n`

const isPlan = (
  r: SecondaryFkSettlementPlan | SecondaryFkBindingRejection,
): r is SecondaryFkSettlementPlan => 'kernelInput' in r

const outcomeOf = (r: SecondaryFkSettlementPlan | SecondaryFkBindingRejection): string =>
  isPlan(r)
    ? `plan:${r.kernelInput([], { kind: 'single_worker_transcript', reason: 'unit' }).victimCanary}`
    : r.reasonCode

/**
 * Victim setup (tenant b) returning opaque ids (the kernel's baseline-id gate refuses small integers, and the planner
 * pre-checks it); the tenant-a probe sends `probeOver`.
 */
function planFor(probeOver: Partial<RecordedProveExchange>, fkLeafPath: readonly string[]) {
  const setup = ex({
    exchangeId: 'setup',
    seq: 1,
    method: 'POST',
    path: '/orgs',
    roleTag: 'victimSetup',
    actorPersona: 'owner-b',
    actorTenant: 'tenant-b',
    credentialFingerprint: 'fp-b',
    responseJson: {
      org: { id: 'org_9f2c41a7' },
      location: { id: 'loc_7b3e95d2' },
      contact: { id: 'ct_4a8f1e63' },
      blob: { id: 'blob_2c9d7a51' },
    },
  })
  const probe = ex({
    exchangeId: 'probe',
    seq: 2,
    method: 'POST',
    path: '/items',
    pathAndQuery: '/items',
    roleTag: 'probe',
    actorPersona: 'owner-a',
    actorTenant: 'tenant-a',
    credentialFingerprint: 'fp-a',
    ...probeOver,
  })
  return planSecondaryFkSettlement({
    credentialCustodyOf: hopCustody,
    exchanges: [setup, probe],
    canaries: [],
    adopted: [],
    fkLeafPath,
  })
}

const form = (body: string): Partial<RecordedProveExchange> => ({
  requestHeaders: { 'Content-Type': FORM },
  requestBody: body,
})

describe('secondary_fk_write fkLeafPath in form-encoded probe bodies', () => {
  it('resolves flat and verbatim bracketed url-encoded keys', () => {
    const body = 'organization_id=org_9f2c41a7&request%5Bstorage_location_id%5D=loc_7b3e95d2&note=x'
    assert.equal(outcomeOf(planFor(form(body), ['organization_id'])), 'plan:org_9f2c41a7')
    assert.equal(
      outcomeOf(planFor(form(body), ['request[storage_location_id]'])),
      'plan:loc_7b3e95d2',
    )
    // Keys are never split on brackets: a host-invented nesting resolves nothing.
    assert.equal(
      outcomeOf(planFor(form(body), ['request', 'storage_location_id'])),
      'fk_leaf_path_unresolved',
    )
  })

  it('resolves a multipart text field and never offers a file part as an FK value', () => {
    const body = multipartBody([
      { name: 'contact_id', value: 'ct_4a8f1e63' },
      { name: 'attachment', value: 'blob_2c9d7a51', filename: 'a.bin' },
    ])
    const mp = { requestHeaders: { 'content-type': MULTIPART }, requestBody: body }
    assert.equal(outcomeOf(planFor(mp, ['contact_id'])), 'plan:ct_4a8f1e63')
    assert.equal(outcomeOf(planFor(mp, ['attachment'])), 'fk_leaf_path_unresolved')
  })

  it('keeps JSON body extraction unchanged (requestJson wins over the raw text)', () => {
    const json = { item: { partner_id: 'org_9f2c41a7' } }
    const r = planFor(
      {
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: JSON.stringify(json),
        requestJson: json,
      },
      ['item', 'partner_id'],
    )
    assert.equal(outcomeOf(r), 'plan:org_9f2c41a7')
  })

  it('fails closed without throwing on empty or malformed bodies', () => {
    const cases: readonly Partial<RecordedProveExchange>[] = [
      {},
      form(''),
      form('   '),
      form('%%%'),
      { requestHeaders: { 'content-type': MULTIPART }, requestBody: `--${BOUNDARY}\r\ngarbage` },
      { requestHeaders: { 'content-type': MULTIPART }, requestBody: 'contact_id=19' },
      { requestHeaders: {}, requestBody: 'contact_id=19' },
    ]
    for (const c of cases)
      assert.equal(
        outcomeOf(planFor(c, ['contact_id'])),
        'fk_leaf_path_unresolved',
        String(c.requestBody),
      )
  })
})
