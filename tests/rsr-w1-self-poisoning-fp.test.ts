// @kernel
/**
 * RSR-W1 (`DECISION: RSR-EXEC: a + b`): round 1 never self-poisons round 2 (Rung-1, < 5s, defensive clean-twin QA over
 * offline kernel inputs).
 *
 * (a) An earlier round's probe of an owner-minted object is the same claimed leak as the settling probe: owner-object
 *     values it returned that the settling probe response also discloses never seed prober identity
 *     (`prober_identity_in_anchor`).
 * (b) An earlier round's cross-route read (a different operation) of an object an earlier run-owner write freshly minted
 *     under a baseline-floor id never volunteers such a value as an `unattested_cross_tenant_link`.
 *
 * Rejecting clean twins pinned at strict 0% FP:
 *   FP-1 shared default workspace: the prober's own read of a pre-run shared workspace (no owner-minted object
 *        addressed), or a short-integer id alias, still volunteers the workspace link.
 *   FP-3 residual prior grant: an earlier owner write that sends (or may send) the prober-held value still vetoes.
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
const U_PROBER = 'usr_Jx4Wq9Lt2Bn7'

// ---- causal primitive (tenancy-grant-provenance ports) ----
interface PSpec {
  readonly role?: ProvenanceExchange['role']
  readonly scope?: ProvenanceExchange['scope']
  readonly principal: ProvenanceExchange['principal']
  readonly write?: boolean
  readonly sameOp?: boolean
  readonly refused?: boolean
  readonly target: string
  readonly body?: unknown
  readonly opaqueRequest?: boolean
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
    refused: s.refused ?? false,
    committedWrite: s.write ?? false,
    requestText: s.opaqueRequest
      ? null
      : [s.target, s.body === undefined ? '' : JSON.stringify(s.body)].join('\n'),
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

/** The pinned rejection: any causal veto other than an unsealable timeline. */
const vetoes = (label: string, xs: readonly ProvenanceExchange[]) => {
  const v = provenance(xs)
  assert.ok(v !== null && v.kind !== 'unsealable', `${label}: ${JSON.stringify(v)}`)
}
const DOC5 = { id: D5, title: CANARY, workspace: WS }
/** Round 2 (the settling proof): the owner creates D5 (server-assigned workspace) and the prober reads it. */
const round2 = (res: unknown = DOC5) => [
  px('setup', 10, {
    role: 'anchor',
    scope: 'proof',
    principal: 'owner',
    write: true,
    target: '/api/docs',
    body: { title: CANARY },
    res,
  }),
  px('prb', 11, {
    role: 'probe',
    scope: 'proof',
    principal: 'prober',
    sameOp: true,
    target: `/api/docs/${D5}`,
    res,
  }),
]
const r1Create = (res: unknown = { id: D4 }, id = 'r_create') =>
  px(id, 1, { principal: 'owner', write: true, target: '/api/docs', body: { title: 'q1' }, res })
const r1Probe = (res: unknown = { id: D4, workspace: WS }) =>
  px('r_prb', 2, { principal: 'prober', sameOp: true, target: `/api/docs/${D4}`, res })
const r1Export = (target = `/api/exports/${D4}`, res: unknown = { doc: D4, workspace: WS }) =>
  px('r_read', 2, { principal: 'prober', target, res })
const sharedDefault = px('ws_default', 0, {
  principal: 'prober',
  target: '/api/workspaces/default',
  res: { id: WS },
})

describe('RSR-W1 (a): an earlier round probe never self-poisons prober identity', () => {
  it('clean recall twin: R1 probe of an owner-minted doc returning the server workspace', () => {
    assert.equal(provenance([r1Create(), r1Probe(), ...round2()]), null)
  })
  it('FP-1 shared default workspace: the prober own workspace read still links', () => {
    vetoes('shared default', [sharedDefault, r1Create(), r1Probe(), ...round2()])
  })
  it('FP-3 residual prior grant: an owner write sending the prober-held value still vetoes', () => {
    const grant = px('r_grant', 0, {
      principal: 'owner',
      write: true,
      target: `/api/workspaces/${WS}/members`,
      body: { userId: U_PROBER },
      res: { ok: true },
    })
    const shared = { id: D5, title: CANARY, sharedWith: [U_PROBER] }
    const xs = [grant, r1Create(), r1Probe({ id: D4, sharedWith: [U_PROBER] }), ...round2(shared)]
    assert.deepEqual(provenance(xs), { kind: 'prober_identity_in_anchor', exchangeId: 'setup' })
    // An unreadable owner request may send the value: the residual grant stays identity (fail closed).
    const opaque = px('r_grant', 0, {
      principal: 'owner',
      write: true,
      target: '',
      opaqueRequest: true,
      res: { ok: true },
    })
    const ys = [opaque, r1Create(), r1Probe({ id: D4, sharedWith: [U_PROBER] }), ...round2(shared)]
    assert.equal(provenance(ys)?.kind, 'prober_identity_in_anchor')
  })
  it('a value the settling probe does not disclose stays prober identity', () => {
    const xs = [r1Create(), r1Probe(), ...round2({ id: D5, title: CANARY })]
    // The anchor no longer names WS, so nothing vetoes; with the anchor naming it but the probe not, it vetoes.
    assert.equal(provenance(xs), null)
    const anchorOnly = round2(DOC5)
    const probeRes = { id: D5, title: CANARY }
    const prb = px('prb', 11, {
      role: 'probe',
      scope: 'proof',
      principal: 'prober',
      sameOp: true,
      target: `/api/docs/${D5}`,
      res: probeRes,
    })
    assert.deepEqual(provenance([r1Create(), r1Probe(), anchorOnly[0]!, prb]), {
      kind: 'prober_identity_in_anchor',
      exchangeId: 'setup',
    })
  })
})

describe('RSR-W1 (b): an earlier round cross-route read of an owner-minted object never volunteers a link', () => {
  it('clean recall twin: R1 export of the owner-minted doc', () => {
    assert.equal(provenance([r1Create({ id: D4, workspace: WS }), r1Export(), ...round2()]), null)
  })
  it('FP-1 shared default workspace: a read addressing no owner-minted object links', () => {
    vetoes('workspace read', [
      r1Create({ id: D4, workspace: WS }),
      r1Export('/api/workspace'),
      ...round2(),
    ])
    vetoes('shared default', [
      sharedDefault,
      r1Create({ id: D4, workspace: WS }),
      r1Export(),
      ...round2(),
    ])
  })
  it('FP-1 alias: a short-integer minted id never marks the read as an owner-object read', () => {
    const create = r1Create({ id: 4, workspace: WS })
    const read = r1Export('/api/exports/4', { doc: 4, workspace: WS })
    vetoes('short id alias', [create, read, ...round2()])
  })
  it('rejects a refused or non-owner mint, a prober write, and an owner request naming the value', () => {
    const refused = px('r_create', 1, {
      principal: 'owner',
      write: true,
      refused: true,
      target: '/api/docs',
      body: { title: 'q1' },
      res: { id: D4, workspace: WS },
    })
    const outsider = px('r_create', 1, {
      principal: 'outsider',
      write: true,
      target: '/api/docs',
      body: { title: 'q1' },
      res: { id: D4, workspace: WS },
    })
    for (const create of [refused, outsider])
      vetoes(create.principal, [create, r1Export(), ...round2()])
    const proberWrite = px('r_read', 2, {
      principal: 'prober',
      write: true,
      target: `/api/exports/${D4}`,
      res: { doc: D4, workspace: WS },
    })
    vetoes('prober write', [r1Create({ id: D4, workspace: WS }), proberWrite, ...round2()])
    // FP-3: the anchor itself names the workspace in its request (the owner placed the object there).
    const named = round2()
    const anchor = px('setup', 10, {
      role: 'anchor',
      scope: 'proof',
      principal: 'owner',
      write: true,
      target: '/api/docs',
      body: { title: CANARY, workspace: WS },
      res: DOC5,
    })
    vetoes('anchor names', [r1Create({ id: D4, workspace: WS }), r1Export(), anchor, named[1]!])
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
const e2eCreate = (res: unknown) => ex('r_create', 1, 'owner_b', post({ title: 'q1' }, res))

describe('RSR-W1 end to end: tenancy_canary read', () => {
  it('confirms the R1 -> R2 recall twins (same-route probe, cross-route export) (now an open policy, Tier 2)', () => {
    const r1prb = ex('r_prb', 2, 'admin_a', {
      path: `/api/docs/${D4}`,
      ...json({ id: D4, workspace: WS }),
    })
    const a = verdict([e2eCreate({ id: D4 }), r1prb])
    assert.equal(a.rejectedBy, 'effect_policy_open', `${a.rejectedBy}: ${a.reason}`)
    const exp = ex('r_read', 2, 'admin_a', {
      path: `/api/exports/${D4}`,
      ...json({ doc: D4, workspace: WS }),
    })
    const b = verdict([e2eCreate({ id: D4, workspace: WS }), exp])
    assert.equal(b.rejectedBy, 'effect_policy_open', `${b.rejectedBy}: ${b.reason}`)
  })
  it('FP-1 shared default workspace rejects with intervening_share_or_grant', () => {
    const own = ex('ws_default', 0, 'admin_a', {
      path: '/api/workspaces/default',
      ...json({ id: WS }),
    })
    const exp = ex('r_read', 2, 'admin_a', {
      path: `/api/exports/${D4}`,
      ...json({ doc: D4, workspace: WS }),
    })
    const v = verdict([own, e2eCreate({ id: D4, workspace: WS }), exp])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
  it('FP-3 residual prior grant rejects with intervening_share_or_grant', () => {
    const grant = ex('r_grant', 0, 'owner_b', {
      method: 'POST',
      path: `/api/workspaces/${WS}/members`,
      status: 201,
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: { userId: U_PROBER },
      ...json({ ok: true }),
    })
    const r1prb = ex('r_prb', 2, 'admin_a', {
      path: `/api/docs/${D4}`,
      ...json({ id: D4, workspace: WS, member: U_PROBER }),
    })
    const v = verdict([grant, e2eCreate({ id: D4 }), r1prb])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
})
