// @kernel @fixes c60-ed3e973280
/**
 * A submitted receipt may set `terminalImpact.oracleFamily = 'cross_surface_pivot'` on any class. Story: a member's own
 * profile answers 403 until they step up on the GraphQL surface, then 200 with their own row. That is a working step-up
 * gate, not a pivot. The family claim proves the shape of the chain only, so it never stands in for foreign data and never
 * switches off the cross-tenant and own-scope vetoes the class would face without the claim.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  signHostRecord,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'own-data-step-up-pivot-signing-key-0123456789'
const ORIGIN = 'https://api.example.test'
const CAP = 'cap:hop_1:step_up_tok'
const TERMINAL = '/api/v1/profiles/prf_7731'
const PIVOT = 'cross_surface_pivot'

function entry(
  id: string,
  timestampMs: number,
  step: Partial<ImpactStep>,
  extra: Partial<HostTranscriptEntry> = {},
): HostTranscriptEntry {
  const path = step.pathAndQuery ?? TERMINAL
  const base: HostTranscriptEntry = {
    exchangeId: id,
    origin: ORIGIN,
    seq: timestampMs,
    timestampMs,
    actorPersona: 'member_a',
    cleanSession: true,
    step: {
      id,
      arm: 'probe',
      method: 'GET',
      route: path,
      pathAndQuery: path,
      status: 200,
      actor: {
        handle: 'member_a',
        role: 'member',
        tenant: 'org_a',
        auth: 'bearer',
        sameSite: 'lax',
      },
      requestHeaders: {},
      responseHeaders: { 'content-type': 'application/json' },
      durationMs: 5,
      ...step,
      body: JSON.stringify(step.json),
    },
    ...extra,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

/** The row a terminal read serves. Only the tenant marker differs between the clean twin and the TP twin. */
const profile = (tenant: Record<string, string>) => ({
  ...tenant,
  id: 'prf_7731',
  legalName: 'Ada Example',
  billingContactEmail: 'ada@example.test',
  retentionDays: 365,
})
const OWN_UNMARKED = profile({})
const OWN_MARKED = profile({ tenantId: 'org_a' })
const FOREIGN = profile({ tenantId: 'org_b' })

/** The host-recorded create of the terminal profile, by the prober or by another tenant's member. */
function creation(creator: 'member_a' | 'member_b'): HostTranscriptEntry {
  const tenant = creator === 'member_a' ? 'org_a' : 'org_b'
  const actor = {
    handle: creator,
    role: 'member',
    tenant,
    auth: 'bearer',
    sameSite: 'lax',
  } as const
  const step = { method: 'POST', pathAndQuery: '/api/v1/profiles', status: 201, actor }
  return entry('create', 950, { ...step, json: OWN_UNMARKED }, { actorPersona: creator })
}

function evaluate(
  vulnClass: string,
  row: object,
  oracleFamily: typeof PIVOT | undefined,
  readback?: { creator: 'member_a' | 'member_b' },
) {
  const write = readback ? { method: 'PATCH' } : {}
  const entries = [
    entry('ctl', 900, {
      ...write,
      arm: 'control',
      status: 403,
      json: { error: 'step_up_required' },
    }),
    ...(readback ? [creation(readback.creator)] : []),
    entry(
      'up',
      1_000,
      { method: 'POST', pathAndQuery: '/graphql', json: { data: { stepUp: 'ok' } } },
      { emittedCapabilities: [CAP] },
    ),
    entry('term', 1_200, { ...write, json: row }, { consumedCapabilities: [CAP] }),
    ...(readback ? [entry('rb', 1_300, { evidenceRole: 'post_chain_readback', json: row })] : []),
  ]
  const receipt: CompositeProofReceipt = {
    chainId: 'chain-step-up',
    terminalVulnClass: vulnClass,
    hops: [
      {
        hopId: 'hop_1',
        surface: 'graphql',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/graphql' },
        exchangeIds: ['up'],
        oobEventIds: [],
        browserTraceIds: [],
        producedCapabilities: [CAP],
        consumedCapabilities: [],
        claimedDelta: 'Obtained the step-up token on the GraphQL surface.',
      },
      {
        hopId: 'hop_2',
        surface: 'http',
        target: { origin: ORIGIN, method: readback ? 'PATCH' : 'GET', pathAndQuery: TERMINAL },
        exchangeIds: ['term'],
        oobEventIds: [],
        browserTraceIds: [],
        producedCapabilities: [],
        consumedCapabilities: [CAP],
        claimedDelta: 'Read the profile on the REST surface.',
      },
    ],
    causalEdges: [
      { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: CAP },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'term',
      claimedImpact: 'Read a restricted profile after a cross-surface token exchange.',
      summary: 'Read a restricted profile after a cross-surface token exchange.',
      preChainControlExchangeIds: ['ctl'],
      postChainReadbackExchangeIds: readback ? ['rb'] : [],
      ...(oracleFamily ? { oracleFamily } : {}),
    },
    replayMode: 'fresh_clean_replay',
  }
  return defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries }),
    { kind: 'composite', receipt },
    { signingKey: SIGNING_KEY, attackerPersonas: ['member_a'] },
  )
}

const CLASSES = ['bola', 'idor', 'bfla', 'dual_tenant_abac', PIVOT] as const

describe('c60-ed3e973280: cross_surface_pivot needs foreign data on every class', () => {
  for (const cls of CLASSES) {
    test(`FP: ${cls} own data after a step-up never confirms under a pivot family claim`, () => {
      for (const row of [OWN_UNMARKED, OWN_MARKED]) {
        const res = evaluate(cls, row, PIVOT)
        assert.equal(res.confirmed, false, `${cls}: ${res.reason}`)
        assert.match(res.reason, /terminal_impact_unproven/)
      }
    })

    test(`TP twin: ${cls} foreign-tenant data after the same chain still confirms as a pivot`, () => {
      const res = evaluate(cls, FOREIGN, PIVOT)
      assert.equal(res.confirmed, true, `${cls}: ${res.reason}`)
      assert.equal(res.familyOrRule, PIVOT)
    })
  }

  test('FP: the pivot class itself needs foreign data without an explicit family claim', () => {
    assert.equal(evaluate(PIVOT, OWN_UNMARKED, undefined).confirmed, false)
    assert.equal(evaluate(PIVOT, FOREIGN, undefined).confirmed, true)
  })

  test('FP: a readback of a self-created object keeps the own-lifecycle veto under a pivot family claim', () => {
    const res = evaluate('bfla', OWN_UNMARKED, PIVOT, { creator: 'member_a' })
    assert.equal(res.confirmed, false, res.reason)
    assert.equal(
      res.reason,
      evaluate('bfla', OWN_UNMARKED, undefined, { creator: 'member_a' }).reason,
    )
  })

  test("TP twin: a persisted write to another tenant's object still confirms under a pivot family claim", () => {
    const res = evaluate('bfla', OWN_UNMARKED, PIVOT, { creator: 'member_b' })
    assert.equal(res.confirmed, true, res.reason)
  })
})
