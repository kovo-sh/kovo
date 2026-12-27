/**
 * @kernel recall-126fe387db: an envelope slot name (`title`, `path`, `detail`, ...) on an identified record of a served
 * collection is a field of that record; on the root, or on one wrapped object, it still only acknowledges.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  settleAuthBypassLedger,
  type AuthBypassCausalReject,
  type AuthBypassCausalVerdict,
} from '../src/server/kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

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

const DOC = { id: 'doc-1', title: 'Q4 Payroll', path: '/vault/q4.pdf' }

describe('@kernel auth_bypass: envelope slot names are record fields inside a collection', () => {
  for (const [name, body] of [
    ['a listed record', { items: [DOC] }],
    ['a root array', [DOC]],
    ['a list under the data member', { status: 'ok', data: { items: [DOC] } }],
    ['one free-text field', { tickets: [{ id: 'tic-1', reason: 'Salary dispute with manager' }] }],
  ] as const)
    test(`TP: ${name} confirms`, () => assert.equal(served(body), 'confirmed'))

  test('TP: records past the walk ceiling are conclusive', () => {
    const items = Array.from({ length: 3000 }, (_, i) => ({ ...DOC, id: `doc-${i}` }))
    assert.equal(served({ items }), 'confirmed')
  })
  test('FP: past the walk ceiling, the caller’s own words are not conclusive', () => {
    const owner = 'Quality Reviewer'
    const items = Array.from({ length: 3000 }, (_, i) => ({ id: `doc-${i}`, owner }))
    const probe = (user: string): Hop => ({
      exchangeId: 'prb',
      requestHeaders: { ...ACCEPT, 'x-forwarded-user': user },
      responseBody: JSON.stringify({ items }),
    })
    assert.equal(codeOf(judge(DENIED, probe('quality reviewer'))), 'auth_bypass_body_unread')
    assert.equal(codeOf(judge(DENIED, probe('someone else'))), 'confirmed')
  })

  const stub = 'auth_bypass_handle_stub'
  const empty = 'auth_bypass_no_private_data'
  for (const [name, code, body] of [
    ['a root title and path', empty, { title: 'Service status page', path: '/admin' }],
    ['a bare handle', stub, { id: 'exp-81f2c9', status: 'created' }],
    ['a listed bare handle', stub, { items: [{ id: 'exp-81f2c9', status: 'created' }] }],
    ['a listed typed job', stub, { jobs: [{ id: 'j-81f2', type: 'export', status: 'queued' }] }],
    ['a listed job state', stub, { jobs: [{ id: 'j-81f2', status: 'IN_PROGRESS', code: 201 }] }],
    [
      'a listed handle and link',
      stub,
      { exports: [{ id: 'exp-81f2c9', path: '/exports/81f2c9' }] },
    ],
    ['a wrapped job', stub, { job: { id: 'j-81f2', type: 'export', status: 'queued' } }],
    [
      'a wrapped acknowledgement sentence',
      stub,
      { data: { id: 'exp-81f2c9', status: 'created', message: 'Export was created' } },
    ],
    [
      'health notes that name no record',
      empty,
      { status: 'ok', checks: [{ name: 'db', status: 'up', message: 'Connection OK' }] },
    ],
    [
      'listed volatile metadata and clocks',
      stub,
      { items: [{ id: 'exp-81f2c9', version: '1.4.2 beta', since: '2026-01-01T00:00:00Z' }] },
    ],
    [
      'a nested error envelope',
      empty,
      { items: [{ id: 'exp-81f2c9', error: { code: 'E_DENIED', message: 'Not your export' } }] },
    ],
  ] as const)
    test(`FP: ${name} rejects`, () => assert.equal(served(body), code))
})
