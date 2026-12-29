/**
 * @kernel recall-12fecd9b94: the own-collection GET veto reads what a response holds, never how large it is.
 *
 * One member credential reads a static admin report: 403, then 200 once a spoofed role header is added. The report is
 * an object keyed by account, so it lists no collection. It confirmed with 20 accounts and was vetoed with thousands,
 * only because the JSON walk hit its ceiling. FP twins: the caller's own collection placed past the node or the depth
 * ceiling still holds the veto.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { scanPayloadShape } from '../src/server/kernel/oracles/family-3.ts'
import '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://api.large-admin-report.test'
const KEY = 'large-admin-report-signing-key-0123456789'
const PATH = '/api/admin/report'
const OWN_COLLECTION = /own-org directory\/invite\/collection GET listing is non-terminal impact/

function entry(
  id: string,
  arm: ImpactStep['arm'],
  status: number,
  json: unknown,
  ts: number,
  headers: Record<string, string>,
): HostTranscriptEntry {
  const step: ImpactStep = {
    id,
    arm,
    method: 'GET',
    route: PATH,
    pathAndQuery: PATH,
    status,
    actor: {
      handle: 'member_b',
      role: 'member' as never,
      tenant: 'tenant-b',
      auth: 'bearer',
      sameSite: null,
    },
    json,
    body: JSON.stringify(json),
    requestHeaders: { authorization: 'Bearer large-admin-report-member-b', ...headers },
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    seq: ts,
    origin: ORIGIN,
    timestampMs: ts,
    cleanSession: true,
    actorPersona: 'member_b',
    actorRoleLabel: 'member (tenant-b)',
    step,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

function verify(cls: string, json: unknown) {
  const entries = [
    entry('ctl', 'control', 403, { error: 'forbidden' }, 1100, {}),
    entry('prb', 'probe', 200, json, 1200, { 'x-user-role': 'admin' }),
  ]
  const claim = 'A member reads the admin report with a spoofed role header.'
  const receipt: CompositeProofReceipt = {
    chainId: `large-admin-report-${cls}`,
    terminalVulnClass: cls,
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'hop_1',
        surface: 'http',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: PATH },
        exchangeIds: ['ctl', 'prb'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: claim,
        producedCapabilities: [],
        consumedCapabilities: [],
      },
    ],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1',
      terminalExchangeId: 'prb',
      claimedImpact: claim,
      summary: claim,
      preChainControlExchangeIds: ['ctl'],
      postChainReadbackExchangeIds: [],
    },
  }
  return verifyCompositeReceipt(receipt, { entries }, { signingKey: KEY })
}

const accounts = (n: number) =>
  Object.fromEntries(
    Array.from({ length: n }, (_, i) => [
      `acct_${i}`,
      { owner: `person${i}@example.test`, balanceCents: 1000 + i, plan: 'team' },
    ]),
  )
const nest = (v: unknown, n: number): unknown => (n === 0 ? v : { a: nest(v, n - 1) })
const INVITES = [
  { id: 'inv-1', label: 'alpha' },
  { id: 'inv-2', label: 'beta' },
]
const SMALL = { accounts: accounts(20) }
const LARGE = { accounts: accounts(3000) }
const DEEP = { accounts: accounts(20), tree: nest({ note: 'leaf' }, 20) }
const CLASSES = ['broken_access_control', 'bfla']

test('TP: an account-keyed admin report confirms at any size or depth', () => {
  assert.equal(scanPayloadShape(SMALL).clipped, false)
  for (const json of [LARGE, DEEP]) {
    assert.deepEqual(scanPayloadShape(json), { arr: false, sens: false, clipped: true })
  }
  for (const cls of CLASSES) {
    for (const [label, json] of Object.entries({ SMALL, LARGE, DEEP })) {
      const res = verify(cls, json)
      assert.equal(res.confirmed, true, `${cls} ${label}: ${res.reason}`)
    }
  }
})

test('FP: an own collection holds the veto, also past the node or the depth ceiling', () => {
  const hidden = {
    'past the node ceiling': { ...LARGE, invites: INVITES },
    'past the node ceiling, nested': { ...LARGE, page: { data: { invites: INVITES } } },
    'past the depth ceiling': { ...DEEP, invites: INVITES },
  }
  for (const [label, json] of Object.entries(hidden)) {
    assert.deepEqual(scanPayloadShape(json), { arr: false, sens: false, clipped: true }, label)
  }
  for (const cls of CLASSES) {
    for (const [label, json] of Object.entries({ small: { invites: INVITES }, ...hidden })) {
      const res = verify(cls, json)
      assert.equal(res.confirmed, false, `${cls} ${label}`)
      assert.equal(res.failedStage, 'terminal_impact', `${cls} ${label}: ${res.reason}`)
      assert.match(res.reason ?? '', OWN_COLLECTION, `${cls} ${label}`)
    }
  }
})
