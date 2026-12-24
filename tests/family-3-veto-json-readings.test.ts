/**
 * R3-05 P0 89e8a512d8 / dd156a7955: a body that repeats a JSON key is `unread` (no one value), but a veto never lapses
 * on it. `vetoJsonReadings` keeps every reading a client may take (recorded `json`, last-wins, first-wins), so the
 * own-session-mint veto (`selfMintedCapabilityError`) and the zero-delta readback veto
 * (`isZeroDeltaPostMutationReadback`) still fire when ANY reading carries the vetoed shape. Clean twins: a repeated key
 * whose every reading is foreign (or differs from every baseline) keeps the veto off.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  selfMintedCapabilityError,
  vetoJsonReadings,
  type OwnScopeGuardParams,
} from '../src/server/kernel/oracles/family-3.ts'
import { isZeroDeltaPostMutationReadback } from '../src/server/kernel/invariants/state-witness.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

test('@kernel vetoJsonReadings: a repeated key keeps its last-wins and first-wins readings', () => {
  assert.deepEqual(vetoJsonReadings({ body: '{"a":1,"a":2}' }), [{ a: 2 }, { a: 1 }])
  assert.deepEqual(vetoJsonReadings({ json: { a: 2 }, body: '{"a":1,"a":2}' }), [{ a: 2 }, { a: 2 }, { a: 1 }])
  assert.deepEqual(vetoJsonReadings({ body: '{"a":1}' }), [{ a: 1 }])
  assert.deepEqual(vetoJsonReadings({ body: 'plain text' }), [])
  assert.deepEqual(vetoJsonReadings({ body: '{"a":' }), [])
})

// --- Own-session-mint veto (`selfMintedCapabilityError`) ------------------------------------------------------------

const mintEntry = (body: string): HydratableEntry => ({
  exchangeId: 'accept',
  timestampMs: 100,
  origin: 'http://app.test',
  step: {
    arm: 'probe',
    status: 201,
    method: 'POST',
    pathAndQuery: '/api/v1/orgs/org_c/invitations/inv_1/accept',
    body,
    actor: { handle: 'member_c', role: 'member', tenant: 'org_c' },
  },
})
const mintErr = (body: string): string | null => {
  const termEx = mintEntry(body)
  const p: OwnScopeGuardParams = {
    normCls: 'privilege_escalation',
    contract: null,
    isPrivEscCls: true,
    isCrossTenantCls: false,
    termEx,
    terminalCtrl: undefined,
    attackerTenants: new Set(['org_c']),
    ownTenantOnly: true,
    hasForeignTenantData: false,
    hasPostMutation: false,
    hasV8Oracle: false,
    isReadOnlyDir: false,
    hasTermDerivedCrypto: false,
    hasVerifiedTermStateTransition: false,
    hasVerifiedTermValueBinding: false,
    hopCount: 2,
    upstreamEntries: [],
    entriesById: new Map([[termEx.exchangeId, termEx]]),
  }
  return selfMintedCapabilityError(p, new Set(['org_c']), true, new Set(['org_z']))
}
const OWN_MINT = '"sessionToken":"tok_own_4f1a","role":"viewer","tenantId":"org_c"'

test('@kernel own-session-mint veto holds on a response that repeats an identical key', () => {
  assert.match(String(mintErr(`{${OWN_MINT}}`)), /self-minted session terminal/)
  assert.match(String(mintErr(`{${OWN_MINT},"tenantId":"org_c"}`)), /self-minted session terminal/)
  // Either reading of a repeated `tenantId` naming the own tenant is an own mint.
  assert.match(String(mintErr(`{${OWN_MINT},"tenantId":"org_z"}`)), /self-minted session terminal/)
})

test('@kernel own-session-mint veto clean twin: a repeated key whose every reading is foreign stays off', () => {
  const foreign = '"sessionToken":"tok_f_9a2b","role":"viewer","tenantId":"org_z"'
  assert.equal(mintErr(`{${foreign},"tenantId":"org_z"}`), null)
})

// --- Zero-delta readback veto (`isZeroDeltaPostMutationReadback`) ---------------------------------------------------

const OBJ = '/api/v1/orgs/org_b/projects/prj_58213'
const entry = (
  exchangeId: string,
  timestampMs: number,
  body: string,
  s: Partial<HydratableEntry['step']> = {},
): HydratableEntry => ({
  exchangeId,
  timestampMs,
  origin: 'http://app.test',
  step: {
    arm: 'control',
    status: 200,
    method: 'GET',
    pathAndQuery: OBJ,
    body,
    actor: { handle: 'mallory', role: 'member', tenant: 'org_a' },
    ...s,
  },
})
const term = entry('term', 100, '{"ok":true}', { arm: 'probe', method: 'PATCH' })
const zero = (pre: string, after: string): boolean => {
  const base = entry('pre', 50, pre),
    rb = entry('rb', 200, after, { evidenceRole: 'post_chain_readback' })
  return isZeroDeltaPostMutationReadback(rb, term, new Map([term, base, rb].map(e => [e.exchangeId, e] as const)))
}
const AFTER = '{"id":"prj_58213","v":"b"}'

test('@kernel zero-delta veto holds when the baseline or readback repeats an identical key', () => {
  assert.equal(zero(AFTER, AFTER), true)
  assert.equal(zero('{"id":"prj_58213","v":"b","v":"b"}', AFTER), true)
  assert.equal(zero(AFTER, '{"id":"prj_58213","v":"b","v":"b"}'), true)
  assert.equal(zero('{"id":"prj_58213","v":"a","v":"b"}', AFTER), true)
})

test('@kernel zero-delta veto clean twin: a repeated key whose every reading differs is no zero delta', () => {
  assert.equal(zero('{"id":"prj_58213","v":"a","v":"c"}', AFTER), false)
  assert.equal(zero('{"id":"prj_58213","v":"a"}', AFTER), false)
})
