// @kernel
/**
 * fix-systemic-2xx-denial-guard-v2: rejecting clean-twin FP pins for the two kernel sites that read a denial outside the
 * canonical refusal module (`support/canonical-refusal.ts`), each beside its confirming twin.
 *
 *   (a) `cross_org_transfer` (family-2 control credit): a same-actor `302` to the login page is a login / IdP bounce
 *       (`untyped_denial`), never an attested source-tenant denial; the wire `403` twin confirms.
 *   (b) `tenancy_handle_squat` (control D and the M1 commit): a `200` whose body carries a prose denial beside served data
 *       reads `denied` on a text basis only, so it is no canonical refusal; the `401` / `404` twins confirm.
 *
 * Corpus pins: r305-2xx-guard-v2-cross-org-transfer-login-bounce-control-fp and
 * r305-2xx-guard-v2-handle-squat-text-2xx-denied-control-fp.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  evaluateTenancyHandleSquat,
  type SequentialPredictionInput,
} from '../src/server/kernel/oracles/tenancy-handle-squat.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
} from '../src/server/kernel/support/tenancy-types.ts'
import { TerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

// ---- (a) cross_org_transfer -----------------------------------------------------------------------------------------
const KEY = 'fix-2xx-denial-guard-v2-signing-key-0042'
const XFER_PATH = '/api/assets/ent-9/transfer'
const XFER_REQ = { entityId: 'ent-9', destTenant: 'tenant-b' }

function entry(
  id: string,
  seq: number,
  tenant: string,
  role: 'member' | 'admin',
  step: {
    arm: 'control' | 'probe'
    method: string
    path: string
    status: number
    req?: unknown
    json?: unknown
    headers?: Record<string, string>
  },
): HostTranscriptEntry {
  const raw: Omit<HostTranscriptEntry, 'hostSignature'> = {
    exchangeId: id,
    seq,
    timestampMs: 1000 + seq * 100,
    actorPersona: 'bob',
    actorRoleLabel: `${role} (${tenant})`,
    step: {
      id,
      arm: step.arm,
      method: step.method,
      route: step.path,
      pathAndQuery: step.path,
      status: step.status,
      actor: { handle: 'bob', role, tenant, auth: 'bearer', sameSite: null },
      ...(step.req !== undefined ? { requestJson: step.req } : {}),
      ...(step.headers ? { responseHeaders: step.headers } : {}),
      ...(step.json !== undefined
        ? { json: step.json, body: JSON.stringify(step.json) }
        : { body: '' }),
    },
  }
  return { ...raw, hostSignature: signHostRecord(raw, KEY) }
}
const read = (id: string, seq: number, ownerTenantId: string) =>
  entry(id, seq, 'tenant-b', 'admin', {
    ...{ arm: 'control', method: 'GET', path: '/api/assets/ent-9', status: 200 },
    json: { id: 'ent-9', title: 'Payroll Ledger', ownerTenantId, tenantId: 'tenant-a' },
  })
const transfer = (ctrl: HostTranscriptEntry) =>
  new TerminalOracleRegistry().evaluate(
    HostFactLog.fromTranscript({
      entries: [
        ctrl,
        read('dt-base', 3, 'tenant-a'),
        entry('dt-xfer', 4, 'tenant-b', 'admin', {
          ...{ arm: 'probe', method: 'POST', path: XFER_PATH, status: 200, req: XFER_REQ },
          json: { transferred: true },
        }),
        read('dt-rb', 5, 'tenant-b'),
      ],
    }),
    {
      kind: 'v8_family',
      family: 'dual_tenant_abac',
      rawInput: {
        mode: 'cross_org_transfer',
        actor: { actorId: 'bob', rolesByTenant: { 'tenant-a': 'member', 'tenant-b': 'admin' } },
        entityId: 'ent-9',
        sourceControlDenied: 'dt-ctrl',
        transferRecord: 'dt-xfer',
        postTransferReadback: 'dt-rb',
      },
    },
    { signingKey: KEY },
  )
const control = (status: number, o: { json?: unknown; headers?: Record<string, string> }) =>
  entry('dt-ctrl', 2, 'tenant-a', 'member', {
    ...{ arm: 'control', method: 'POST', path: XFER_PATH, status, req: XFER_REQ },
    ...o,
  })

describe('(a) cross_org_transfer: a same-actor login bounce never credits the source-tenant control', () => {
  it('clean twin: a wire 403 source-tenant control confirms', () => {
    const res = transfer(control(403, { json: { error: 'forbidden' } }))
    assert.equal(res.confirmed, true, res.reason)
  })

  it('FP pin: the same actor bounced 302 to the login page rejects (0.0% FP)', () => {
    const login = { location: `/login?next=${encodeURIComponent(XFER_PATH)}` }
    const res = transfer(control(302, { headers: login }))
    assert.equal(res.confirmed, false, res.reason)
    assert.match(res.reason, /source_control_not_denied|control_not_denied/)
  })

  it('FP pin: a 200 with a bare REST denial envelope is no attested source-tenant denial', () => {
    const res = transfer(control(200, { json: { success: false, error: 'Forbidden' } }))
    assert.equal(res.confirmed, false, res.reason)
  })
})

// ---- (b) tenancy_handle_squat ---------------------------------------------------------------------------------------
const ORIGIN = 'http://127.0.0.1:4471'
const JSON_HDR = { 'content-type': 'application/json' }
const CANARY = 'kovo_tc_W4nB7qT2xK9mR5vL8cJ3pF6hD1'
const P = '7731'
const ORDER = `/api/orders/${P}`
const PERSONAS: Record<string, { tenant: string; role: string; token: string }> = {
  member_a: { tenant: 'tenant-a', role: 'member', token: 'Bearer tok-member-a-v2x' },
  owner_b: { tenant: 'tenant-b', role: 'owner', token: 'Bearer tok-owner-b-v2q' },
  outsider_c: { tenant: 'tenant-c', role: 'member', token: 'Bearer tok-outsider-c-v2k' },
}
type Over = Partial<TenancyCanaryExchange>
function ex(id: string, fl: number, persona: string | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq: fl,
    factLogSeq: fl,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: p ? persona : null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: { ...(p ? { authorization: p.token } : {}), ...o.requestHeaders },
  }
}
const mint: HostCanaryMintRecord = {
  canary: CANARY,
  ownerPersona: 'owner_b',
  ownerTenant: 'tenant-b',
  purpose: 'victim_seed',
  mintedInExchangeId: 'bc',
}
const notFound = { status: 404, responseJson: { error: 'not_found' } }
/** A 200 whose prose error sits beside served record data: `denied` on a text basis only. */
const TEXT_DENIED_2XX = {
  status: 200,
  responseJson: { error: { message: 'permission denied' }, data: { id: P, region: 'north' } },
}
function squat(o: { m1?: Over; d?: Over; dPersona?: string | null } = {}) {
  const input: SequentialPredictionInput = {
    witness: 'sequential_prediction',
    handle: P,
    victimCanary: CANARY,
    hostMintLedger: [mint],
    commitExchange: ex('m1', 10, 'member_a', { path: ORDER, ...notFound, ...o.m1 }),
    victimSetupExchange: ex('bc', 20, 'owner_b', {
      method: 'POST',
      path: '/api/orders',
      requestHeaders: JSON_HDR,
      requestBody: { note: CANARY },
      status: 201,
      responseJson: { id: Number(P), note: CANARY },
    }),
    probeExchange: ex('m2', 30, 'member_a', {
      path: ORDER,
      responseJson: { id: Number(P), note: CANARY },
    }),
    controlExchange: ex('d', 40, o.dPersona === undefined ? 'outsider_c' : o.dPersona, {
      path: ORDER,
      ...notFound,
      ...o.d,
    }),
    transcript: [],
    priorRunGrants: [],
    originQuiesceProof: {
      kind: 'broker_origin_quiesced',
      epochStart: 10,
      epochEnd: 11,
      ownMutatingExchanges: 1,
      foreignMutationsInWindow: 0,
      uncertainEpoch: false,
    },
  }
  return evaluateTenancyHandleSquat(input)
}

describe('(b) tenancy_handle_squat: a text-basis 2xx denial with body data is no canonical refusal', () => {
  it('clean twins: a third-tenant 404 and an anonymous 401 control D leave the policy open', () => {
    assert.equal(squat().rejectedBy, 'effect_policy_open', squat().reason)
    const anon = squat({
      d: { status: 401, responseJson: { error: 'unauthenticated' } },
      dPersona: null,
    })
    assert.equal(anon.rejectedBy, 'effect_policy_open', anon.reason)
  })

  it('FP pin: control D answered 200 with a prose denial beside data never credits (0.0% FP)', () => {
    for (const dPersona of ['outsider_c', null]) {
      const v = squat({ d: TEXT_DENIED_2XX, dPersona })
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.rejectedBy, 'handle_publicly_readable', v.reason)
    }
  })

  it('FP pin: an M1 commit answered 200 with a prose denial beside data is no refused commitment', () => {
    const v = squat({ m1: TEXT_DENIED_2XX })
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'handle_commit_not_denied', v.reason)
  })
})
