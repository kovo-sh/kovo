// @kernel
/**
 * R3-05 post-merge P0 (RSR-W1 fix-forward, Rung-1, < 5s, defensive clean-twin QA over offline kernel inputs): an earlier
 * round's prober read is the same claimed leak as the settling probe only when its request target LEAF addresses an
 * object an earlier run-owner write freshly minted. A run-owner minted id riding a query filter, a navigation header or
 * a request body of the prober's read of ANOTHER object (its own pre-run shared workspace) never exempts that read's
 * values from prober identity (H1) nor from the unattested cross-tenant link rule (H2).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  causalGrantProvenanceVeto,
  FRESH_TENANTS_UNATTESTED,
  type ProvenanceExchange,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo_tc_5c2e8a0f6d3b9e1a7c4f2d8b0e6a3c91'
const WS = 'ws_Rk7Tn2Qx9Lm4'
const D4 = 'doc_Vq3Hm8Zp2Kw6'
const D5 = 'doc_Km8Px3Vn6Rz2'
const DX = 'doc_Wt5Bc9Nh3Jy7'
const DOC5 = { id: D5, title: CANARY, workspace: WS }

// ---- causal primitive ----
interface PSpec {
  readonly role?: ProvenanceExchange['role']
  readonly scope?: ProvenanceExchange['scope']
  readonly principal: ProvenanceExchange['principal']
  readonly write?: boolean
  readonly sameOp?: boolean
  readonly target: string
  readonly extra?: readonly string[]
  readonly res: unknown
}
const SEQ = new WeakMap<ProvenanceExchange, number>()
function px(id: string, seq: number, s: PSpec): ProvenanceExchange {
  const port: ProvenanceExchange = Object.freeze({
    id,
    role: s.role ?? 'timeline',
    scope: s.scope ?? 'run',
    sameOperationAsProbe: s.sameOp ?? false,
    sameTargetAsRunOwner: false,
    principal: s.principal,
    refused: false,
    committedWrite: s.write ?? false,
    requestText: [s.target, ...(s.extra ?? [])].join('\n'),
    responseJson: s.res,
    responseText: JSON.stringify(s.res),
  })
  SEQ.set(port, seq)
  return port
}
const before = (a: ProvenanceExchange, b: ProvenanceExchange): boolean =>
  a.scope === b.scope && SEQ.get(a)! < SEQ.get(b)!
const provenance = (xs: readonly ProvenanceExchange[]) =>
  causalGrantProvenanceVeto({
    exchanges: xs,
    before,
    attestation: FRESH_TENANTS_UNATTESTED,
    hostMinted: new Set([CANARY]),
    probedObjectIds: new Set([D5.toLowerCase()]),
  })
const round2 = (): readonly ProvenanceExchange[] => [
  px('setup', 10, {
    role: 'anchor',
    scope: 'proof',
    principal: 'owner',
    write: true,
    target: '/api/docs',
    extra: [JSON.stringify({ title: CANARY })],
    res: DOC5,
  }),
  px('prb', 11, {
    role: 'probe',
    scope: 'proof',
    principal: 'prober',
    sameOp: true,
    target: `/api/docs/${D5}`,
    res: DOC5,
  }),
]
const r1Create = px('r_create', 1, {
  principal: 'owner',
  write: true,
  target: '/api/docs',
  extra: [JSON.stringify({ title: 'q1' })],
  res: { id: D4 },
})
const proberRead = (
  target: string,
  extra: readonly string[] = [],
  sameOp = false,
  res: unknown = { id: WS },
) => px('r_read', 2, { principal: 'prober', sameOp, target, extra, res })

describe('RSR-W1 target-leaf binding (causal primitive)', () => {
  it('clean recall twin: an earlier round read addressing the owner-minted doc stays exempt', () => {
    const r1Probe = px('r_prb', 2, {
      principal: 'prober',
      sameOp: true,
      target: `/api/docs/${D4}`,
      res: { id: D4, workspace: WS },
    })
    assert.equal(provenance([r1Create, r1Probe, ...round2()]), null)
  })
  it('control: the prober own workspace read with no incidental id vetoes', () => {
    assert.notEqual(provenance([r1Create, proberRead('/api/workspaces/mine'), ...round2()]), null)
  })
  const bypasses: readonly (readonly [string, ProvenanceExchange])[] = [
    ['query filter', proberRead(`/api/workspaces/mine?doc=${D4}`)],
    ['navigation header', proberRead('/api/workspaces/mine', [`http://127.0.0.1/app/docs/${D4}`])],
    ['request body', proberRead('/api/workspaces/mine', [JSON.stringify({ lastDoc: D4 })])],
    ['ancestor segment', proberRead(`/api/docs/${D4}/workspace`)],
    [
      'same-operation query filter',
      proberRead(`/api/docs/${DX}?ref=${D4}`, [], true, { id: DX, workspace: WS }),
    ],
  ]
  for (const [label, read] of bypasses)
    it(`FP: a minted id in a ${label} of a read of another object never exempts it`, () => {
      const v = provenance([r1Create, read, ...round2()])
      assert.ok(v !== null && v.kind !== 'unsealable', `${label}: ${JSON.stringify(v)}`)
    })
})

// ---- end to end through the tenancy kernel (run-wide `priorRunGrants`) ----
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  admin_a: { tenant: 'tenant-a', role: 'admin' },
} as const
type Over = Partial<TenancyCanaryExchange>
function ex(id: string, fl: number, persona: keyof typeof PERSONAS | null, o: Over) {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq: fl,
    origin: 'http://127.0.0.1:4493',
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    factLogSeq: fl,
    ...o,
    requestHeaders: {
      ...(persona ? { authorization: `kovo-credential:persona:${persona}` } : {}),
      ...o.requestHeaders,
    },
  } satisfies TenancyCanaryExchange
}
const json = (v: unknown): Over => ({ responseJson: v, responseBody: JSON.stringify(v) })
const post = (body: unknown, res: unknown): Over => ({
  method: 'POST',
  path: '/api/docs',
  status: 201,
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: body,
  ...json(res),
})
function verdict(prior: readonly TenancyCanaryExchange[]) {
  const input: TenancyCanaryInput = {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: ex('setup', 10, 'owner_b', post({ title: CANARY }, DOC5)),
    probeExchange: ex('prb', 30, 'admin_a', { path: `/api/docs/${D5}`, ...json(DOC5) }),
    anonExchanges: [
      ex('anon', 31, null, { path: `/api/docs/${D5}`, status: 401, ...json({ error: 'auth' }) }),
    ],
    controlExchanges: [],
    transcript: [],
    priorRunGrants: prior,
  }
  return judgeRecordedTenancy(input)
}
const e2eCreate = ex('r_create', 1, 'owner_b', post({ title: 'q1' }, { id: D4 }))

describe('RSR-W1 target-leaf binding end to end: tenancy_canary read', () => {
  it('recall twin: an earlier round probe addressing the owner-minted doc confirms (now an open policy, Tier 2)', () => {
    const r1prb = ex('r_prb', 2, 'admin_a', {
      path: `/api/docs/${D4}`,
      ...json({ id: D4, workspace: WS }),
    })
    const v = verdict([e2eCreate, r1prb])
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })
  const reads: readonly (readonly [string, Over])[] = [
    ['no incidental id', { path: '/api/workspaces/mine' }],
    ['query filter', { path: `/api/workspaces/mine?doc=${D4}` }],
    [
      'navigation header',
      {
        path: '/api/workspaces/mine',
        requestHeaders: { referer: `http://127.0.0.1:4493/app/docs/${D4}` },
      },
    ],
  ]
  for (const [label, o] of reads)
    it(`FP: the prober own shared-workspace read (${label}) rejects`, () => {
      const own = ex('ws_read', 2, 'admin_a', { ...o, ...json({ id: WS }) })
      const v = verdict([e2eCreate, own])
      assert.equal(v.confirmed, false, label)
    })
})
