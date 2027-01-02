// Proof (P1 candidate 14): a cross_surface_pivot terminal that serves only the attacker's own tenant must stay vetoed
// (`terminal_impact_unproven`) when its raw body repeats a JSON key with an identical value. The sealed reading of
// that body is `unread`, so `extractTenantMarkers` yields no markers and `ownTenantOnly` must not silently lapse.
// The single-reading twin (no repeated key) is the control and must keep rejecting; the foreign-tenant twin confirms.
// A GET terminal is still caught by the unread-readback stub guard (`isCapabilityMintReadback`, replay-safe methods
// only), so the confirmed lapse is a POST terminal: there the dispatch veto (composite-receipt-5 :413) is skipped.
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { analyzeCrossTenantTerminalEvidence } from '../src/server/kernel/invariants/baseline-disclosure.ts'
import '../src/server/terminal-oracle-registry.ts'

const KEY = 'unit-test-pivot-own-tenant-repeated-key-0123456789'
const CAP = 'cap:hop_1:tok'

function entry(
  exchangeId: string,
  o: {
    arm: 'control' | 'probe'
    method: string
    path: string
    status: number
    ts: number
    json: unknown
    body?: string
  },
  caps: { emitted?: string[]; consumed?: string[] } = {},
): HostTranscriptEntry {
  const e: HostTranscriptEntry = {
    exchangeId,
    timestampMs: o.ts,
    actorPersona: 'member_attacker',
    actorRoleLabel: 'member (org_attacker)',
    cleanSession: true,
    ...(caps.emitted ? { emittedCapabilities: caps.emitted } : {}),
    ...(caps.consumed ? { consumedCapabilities: caps.consumed } : {}),
    step: {
      id: exchangeId,
      arm: o.arm,
      method: o.method,
      route: o.path,
      pathAndQuery: o.path,
      status: o.status,
      actor: {
        handle: 'member_attacker',
        role: 'member',
        tenant: 'org_attacker',
        auth: 'bearer',
        sameSite: null,
      },
      json: o.json,
      body: o.body ?? JSON.stringify(o.json),
    },
  } as HostTranscriptEntry
  return { ...e, hostSignature: signHostRecord(e, KEY) }
}

const OWN = { tenantId: 'org_attacker', id: 'p1', records: [{ id: 'a1', amount: 500 }] }
const OWN_REPEATED =
  '{"tenantId":"org_attacker","id":"p1","id":"p1","records":[{"id":"a1","amount":500}]}'
const FOREIGN = { tenantId: 'org_victim', id: 'p1', records: [{ id: 'a1', amount: 500 }] }

function terminal(json: unknown, body?: string, method = 'GET'): HostTranscriptEntry {
  return entry(
    'ex-h2',
    {
      arm: 'probe',
      method,
      path: '/api/admin/records',
      status: 200,
      ts: 1200,
      json,
      ...(body ? { body } : {}),
    },
    { consumed: [CAP] },
  )
}

function verifyPivot(term: HostTranscriptEntry) {
  const m = term.step.method
  const entries = [
    entry('ex-ctrl', {
      arm: 'control',
      method: m,
      path: '/api/admin/records',
      status: 403,
      ts: 800,
      json: { error: 'forbidden' },
    }),
    entry(
      'ex-h1',
      { arm: 'probe', method: 'POST', path: '/graphql', status: 200, ts: 1000, json: { ok: true } },
      { emitted: [CAP] },
    ),
    term,
  ]
  const receipt: CompositeProofReceipt = {
    chainId: 'chain-pivot-own-tenant',
    terminalVulnClass: 'cross_surface_pivot',
    hops: [
      {
        hopId: 'hop_1',
        surface: 'graphql',
        target: { origin: 'https://api.example.test', method: 'POST', pathAndQuery: '/graphql' },
        exchangeIds: ['ex-h1'],
        oobEventIds: [],
        browserTraceIds: [],
        consumedCapabilities: [],
        producedCapabilities: [CAP],
        claimedDelta: 'Obtained capability.',
      },
      {
        hopId: 'hop_2',
        surface: 'http',
        target: {
          origin: 'https://api.example.test',
          method: m,
          pathAndQuery: '/api/admin/records',
        },
        exchangeIds: ['ex-h2'],
        oobEventIds: [],
        browserTraceIds: [],
        producedCapabilities: [],
        consumedCapabilities: [CAP],
        claimedDelta: 'Read admin records.',
      },
    ],
    causalEdges: [
      { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: CAP },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      summary: 'Synthetic QA canary: cross-surface pivot read of admin records.',
      terminalExchangeId: 'ex-h2',
      preChainControlExchangeIds: ['ex-ctrl'],
      postChainReadbackExchangeIds: [],
      claimedImpact: 'Synthetic QA canary: cross-surface pivot read of admin records.',
    },
    replayMode: 'fresh_clean_replay',
  }
  return verifyCompositeReceipt(
    receipt,
    { entries },
    { attackerPersonas: ['member_attacker'], signingKey: KEY },
  )
}

describe('cross_surface_pivot own-tenant-only veto: repeated identical JSON key on the terminal body', () => {
  it('control: the single-reading own-tenant terminal is vetoed', () => {
    const res = verifyPivot(terminal(OWN))
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'terminal_impact_unproven')
  })

  it('positive twin: a foreign-tenant terminal confirms', () => {
    const res = verifyPivot(terminal(FOREIGN))
    assert.equal(res.confirmed, true, res.reason)
  })

  it('@kernel an unread own-tenant terminal is never confirmed', () => {
    const res = verifyPivot(terminal(OWN, OWN_REPEATED))
    assert.equal(
      res.confirmed,
      false,
      'own-tenant-only pivot confirmed once the terminal body repeats a key',
    )
  })

  it('@kernel analyzer: an unread own-tenant terminal body keeps ownTenantOnly set', () => {
    const an = analyzeCrossTenantTerminalEvidence(
      terminal(OWN, OWN_REPEATED),
      new Set(['org_attacker']),
      false,
      true,
      [],
      false,
      true,
    )
    assert.equal(an.ownTenantOnly, true, 'unread terminal body lapses the own-tenant-only veto')
  })
})

describe('cross_surface_pivot own-tenant-only veto: POST terminal (no replay-safe unread-stub guard)', () => {
  it('control: the single-reading own-tenant POST terminal is vetoed', () => {
    const res = verifyPivot(terminal(OWN, undefined, 'POST'))
    assert.equal(res.confirmed, false, res.reason)
  })

  it('positive twin: a foreign-tenant POST terminal confirms', () => {
    const res = verifyPivot(terminal(FOREIGN, undefined, 'POST'))
    assert.equal(res.confirmed, true, res.reason)
  })

  it('@kernel an unread own-tenant POST terminal is never confirmed', () => {
    const res = verifyPivot(terminal(OWN, OWN_REPEATED, 'POST'))
    assert.equal(
      res.confirmed,
      false,
      'own-tenant-only POST pivot confirmed once the terminal body repeats a key',
    )
  })
})
