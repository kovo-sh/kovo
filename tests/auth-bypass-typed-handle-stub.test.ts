/**
 * @kernel c60-0118a13d3b: a typed handle, alone or beside values the caller itself sent, never names the object behind
 * it; every guard reads the same caller-echo plane, whichever way the shared stub scan reads the body.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  settleAuthBypassLedger,
  type AuthBypassCausalReject,
  type AuthBypassCausalVerdict,
} from '../src/server/kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { isJobOrHandleStub } from '../src/server/v8-oracle-families.ts'

const ORIGIN = 'https://app-a.example.test'
const ROUTE = '/fixture-a/admin'
const JSON_TYPE = { 'content-type': 'application/json' }
const ACCEPT = { accept: 'application/json' }

type Hop = Partial<RawFactExchangeInput> & { readonly exchangeId: string }
/** One recorded anonymous exchange; its place in the ledger is its host order. */
const seat = (hop: Hop, i: number): RawFactExchangeInput => ({
  seq: i + 1,
  sentOrder: i * 2 + 1,
  doneOrder: i * 2 + 2,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: ROUTE,
  status: 200,
  actorPersona: 'anonymous',
  requestHeaders: ACCEPT,
  responseHeaders: JSON_TYPE,
  requestBody: '',
  responseBody: '{"records":[{"id":"rec-7f3a91","email":"owner@tenant-a.example"}]}',
  ...hop,
})
const DENIED: Hop = {
  exchangeId: 'ctl',
  status: 401,
  responseBody: '{"error":"authentication required"}',
}
const judge = (...hops: readonly Hop[]): AuthBypassCausalVerdict =>
  settleAuthBypassLedger({
    targetOrigin: ORIGIN,
    priorRun: [],
    ledger: hops.map(seat),
    controls: ['ctl'],
    probes: ['prb'],
  })
const codeOf = (v: AuthBypassCausalVerdict): AuthBypassCausalReject | 'confirmed' =>
  v.confirmed ? 'confirmed' : v.rejectedBy
/** The verdict on a forwarded-identity probe served `body`. */
const served = (body: unknown) =>
  codeOf(
    judge(DENIED, {
      exchangeId: 'prb',
      requestHeaders: { ...ACCEPT, 'x-forwarded-user': 'qa-reviewer' },
      responseBody: JSON.stringify(body),
    }),
  )

const REFUSED = ['auth_bypass_handle_stub', 'auth_bypass_no_private_data']
const HANDLES = ['export_id', 'report_id', 'exportId', 'reportId', 'job_id', 'id']

describe('@kernel auth_bypass: typed handles and caller echoes describe nothing', () => {
  for (const key of HANDLES)
    test(`FP: a bare ${key}, and one beside the caller's own name, rejects`, () => {
      const handle = { [key]: 'exp-81f2c9', status: 'created' }
      for (const body of [
        handle,
        { ...handle, actor: 'qa-reviewer' },
        { ...handle, actor: ' QA-Reviewer ', viewer: 'qa-reviewer' },
      ])
        assert.ok(REFUSED.includes(served(body)), `${JSON.stringify(body)}: ${served(body)}`)
    })

  test('the stub scan reads these bodies both ways, and each rejects', () => {
    const acknowledged = { job_id: 'job-81f2c9', status: 'queued', actor: 'qa-reviewer' }
    const unread = { export_id: 'exp-81f2c9', status: 'created', actor: 'qa-reviewer' }
    const isStub = (body: unknown) =>
      isJobOrHandleStub(body, JSON.stringify(body), 200, 'GET', ROUTE)
    assert.deepEqual([isStub(acknowledged), isStub(unread)], [true, false])
    for (const body of [acknowledged, unread]) assert.equal(served(body), 'auth_bypass_handle_stub')
  })
  test('FP: an echoed address is matched in any case and percent-encoded, whole or inside a value', () => {
    for (const sent of ['QA@app-a.example', 'qa%40app-a.example', 'Reviewer <qa@app-a.example>']) {
      const v = judge(DENIED, {
        exchangeId: 'prb',
        requestHeaders: { ...ACCEPT, 'x-forwarded-email': sent },
        responseBody: '{"export_id":"exp-81f2c9","requested_by":"Qa@App-a.example"}',
      })
      assert.equal(codeOf(v), 'auth_bypass_handle_stub', sent)
    }
  })
  test("FP: an empty page of the caller's own values, in another case, holds no data", () => {
    const body = { items: [], viewer: 'QA-Reviewer', total: 0 }
    assert.equal(served(body), 'auth_bypass_no_private_data')
  })
  test('TP twin: the same handle beside a value the caller never sent confirms', () => {
    const handle = { export_id: 'exp-81f2c9', status: 'created' }
    assert.equal(served({ ...handle, actor: 'Dana Reyes' }), 'confirmed')
    assert.equal(served({ ...handle, actor: 'qa-reviewer', balance: 1250 }), 'confirmed')
    assert.equal(served({ items: [], viewer: 'Dana Reyes', total: 0 }), 'confirmed')
  })
})
