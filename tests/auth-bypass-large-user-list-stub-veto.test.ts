/**
 * @kernel
 * recall-39041ff1b9: three domain leaves are never a job / handle stub at any status, and the count only grows, so a
 * list too long for the kernel JSON walk keeps the domain leaves it already showed. A clipped walk that saw at most two
 * is still unread, and the stub veto holds.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import { isJobOrHandleStub } from '../src/server/kernel/oracles/family-2.ts'
import { KERNEL_JSON_WALK_MAX_NODES } from '../src/server/kernel/support/bounded-json-walk.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'

const KEY = 'large-user-list-test-signing-key-0123456789abcdef'
const PAST = KERNEL_JSON_WALK_MAX_NODES + 1
const ids = (n: number): string[] => Array.from({ length: n }, (_, i) => `k${i.toString(36)}`)
const users = (n: number) =>
  Array.from({ length: n }, (_, i) => ({
    id: `u${i + 1}`,
    email: `user${i + 1}@example.test`,
    active: true,
    phone: `+1555${1_000_000 + i}`,
  }))
const LARGE = 1500
assert.ok(LARGE * 4 > KERNEL_JSON_WALK_MAX_NODES)

const stub = (json: unknown, status = 200, baseJson?: unknown): boolean =>
  isJobOrHandleStub(json, JSON.stringify(json), status, 'GET', '/api/ops/users', baseJson)

/** A denied anonymous read, then the same read served behind a forged client-IP header, as a one-hop chain. */
function verdict(served: unknown) {
  const origin = 'https://app-a.example.test'
  const pathAndQuery = '/api/ops/users'
  const exchange = (
    id: string,
    arm: 'control' | 'probe',
    status: number,
    json: unknown,
    requestHeaders: Record<string, string>,
    timestampMs: number,
  ): HostTranscriptEntry => {
    const entry: HostTranscriptEntry = {
      ...{ exchangeId: id, origin, timestampMs, actorPersona: null, cleanSession: true },
      step: {
        ...{ id, arm, method: 'GET', route: pathAndQuery, pathAndQuery, status },
        ...{ json, body: JSON.stringify(json), requestHeaders },
        responseHeaders: { 'content-type': 'application/json' },
        actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
      },
    }
    return { ...entry, hostSignature: signHostRecord(entry, KEY) }
  }
  const entries = [
    exchange('ctl', 'control', 401, { error: 'unauthorized' }, {}, 10_000),
    exchange('prb', 'probe', 200, served, { 'x-forwarded-for': '127.0.0.1' }, 10_100),
  ]
  const claim = 'forged client-IP header passed the gate'
  const receipt: CompositeProofReceipt = {
    ...{ chainId: 'large-user-list', terminalVulnClass: 'auth_bypass', causalEdges: [] },
    hops: [
      {
        ...{ hopId: 'step_1', surface: 'http', exchangeIds: ['prb'], claimedDelta: claim },
        target: { origin, method: 'GET', pathAndQuery },
        ...{ oobEventIds: [], browserTraceIds: [] },
        ...{ producedCapabilities: [], consumedCapabilities: [] },
      },
    ],
    terminalImpact: {
      ...{ terminalHopId: 'step_1', terminalExchangeId: 'prb' },
      ...{ claimedImpact: claim, summary: claim },
      ...{ preChainControlExchangeIds: ['ctl'], postChainReadbackExchangeIds: [] },
    },
    replayMode: 'fresh_clean_replay',
  }
  return verifyCompositeReceipt(receipt, { entries }, { signingKey: KEY })
}

test('a user list past the walk budget is not a stub, bare or wrapped, at any status', () => {
  for (const status of [200, 201, 202]) {
    assert.equal(stub(users(LARGE), status), false, `bare list, ${status}`)
    assert.equal(stub({ users: users(LARGE), page: 1 }, status), false, `wrapped list, ${status}`)
  }
})

test('domain leaves split across a clipped child and its parent add up', () => {
  const child = { plan: 'gold', region: 'north', accountIds: ids(PAST) }
  assert.equal(stub({ tier: 'pro', account: child }), false, 'one above, two inside')
  assert.equal(stub({ ok: true, account: child }), true, 'two inside alone')
})

test('TP twin: auth_bypass confirms a user list past the walk budget as it does a short one', () => {
  for (const rows of [3, LARGE]) {
    const wrapped = verdict({ users: users(rows), page: 1 })
    assert.equal(wrapped.confirmed, true, `${rows} wrapped rows: ${wrapped.reason}`)
    const bare = verdict(users(rows))
    assert.equal(bare.confirmed, true, `${rows} bare rows: ${bare.reason}`)
  }
})

test('clean twin: a clipped queued-job acknowledgement is still a stub', () => {
  const tail = { id: 'job_7f3a', status: 'queued' }
  for (const status of [200, 202]) {
    assert.equal(stub({ accountIds: ids(PAST), ...tail }, status), true, `flat ack, ${status}`)
    assert.equal(stub({ ok: true, job: { accountIds: ids(PAST), ...tail } }, status), true)
  }
  const fp = verdict({ ok: true, job: { accountIds: ids(PAST), ...tail } })
  assert.equal(fp.confirmed, false, fp.reason)
  assert.match(fp.reason, /obtaining a job\/export handle/)
})

test('clean twin: a clipped scan that saw exactly two domain leaves is still a stub', () => {
  const two = { plan: 'gold', region: 'north' }
  for (const status of [200, 202]) {
    assert.equal(stub({ ...two, accountIds: ids(PAST) }, status), true, `flat, ${status}`)
    assert.equal(stub({ ok: true, job: { ...two, accountIds: ids(PAST) } }, status), true)
  }
  // The third leaf sits past the ceiling: it was never read.
  assert.equal(stub({ ...two, accountIds: ids(PAST), tier: 'pro' }), true)
})

test('clean twin: the unchanged-shape and capability-mint vetoes still hold', () => {
  const page = { users: users(3), page: 1 }
  assert.equal(stub(page), false)
  assert.equal(stub(page, 200, page), true, 'unchanged shape')
  const grant = { token: 'inv-tok-9', role: 'member', email: 'new@org-a.example' }
  const mint = { ok: true, grant, meta: { requestId: 'req-9' } }
  const redeem = '/api/v1/invites/redeem'
  assert.equal(isJobOrHandleStub(mint, JSON.stringify(mint), 200, 'POST', redeem), true)
})
