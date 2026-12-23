// @kernel
/**
 * Cycle2 L3 PR-1 (R3-05): the echo-immune CE-01 create mint and the `same_singleton_write` object seal of the KU-2
 * `wire_role_dominance` premise, end to end through the untouched production oracle (`evaluateIntraTenantRbac`), the
 * kernel's own sealer (`sealWireDominanceTranscript`) and the live producer (`resolveLiveWireRoleDominance`). No
 * internal mocks: every world is a recorded exchange list.
 *
 * Synthetic `app-a` projects API, opaque `founder` / `steward` / `curator` role tokens. Every served read echoes the
 * project id as an exact JSON leaf (what real REST APIs answer). Before this PR the steward's echo made a founder's
 * create mint `multi_principal` on the strict first-sight reading, so the object read `unbound` and the producer fell
 * back to `same_singleton_write`, whose arm never checks the minter:
 *   - recall: a founder-minted project the curator may not read but can DELETE now binds `same_object` and confirms;
 *   - FP seal: a steward-minted or pre-existing (off-transcript) project cited as a singleton now rejects
 *     `wire_dominance_object_mismatch` (a path value a response showed at an exact slot is a wire object);
 *   - the echo immunity never transfers across objects (`/projects/prj_b`) or resource routers (`/<id>/void`), and a
 *     second principal's un-requested sighting (a list read) or a credential-free echo still vetoes the mint.
 * The four rejecting shapes are also pinned as `tests/parity/corpus/r305-cycle2-l3-pr1-*.json` (live parity harness).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { sealWireDominanceTranscript } from '../src/server/kernel/causal/adapters/rbac-role-order-sealer.ts'
import type { WireRoleDominancePremise } from '../src/server/kernel/causal/wire-role-dominance-premise.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { resolveLiveWireRoleDominance } from '../src/server/verify/inline/live-wire-role-dominance.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const TENANT = 'tenant-a'
const BASE = '/api/v1/projects'
const P = (id: string): string => `${BASE}/${id}`
type Who = 'founder' | 'steward' | 'curator' | null
interface Row {
  readonly id: string
  readonly who: Who
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body: unknown
  readonly json?: unknown
}
const r = (
  id: string,
  who: Who,
  method: string,
  path: string,
  status: number,
  body: unknown,
  json?: unknown,
): Row => ({ id, who, method, path, status, body, ...(json === undefined ? {} : { json }) })

const DENY = { error: 'forbidden' }
const UNAUTH = { error: 'unauthenticated' }
const PROFILE = { plan: 'team', seats: 4 }
const view = (id: string) => ({ id, title: 'Q3', status: 'open' })

interface Shape {
  /** Who mints the target(s) inside the transcript (`null`: a pre-existing id never minted here). */
  readonly minter: Who
  readonly mints?: readonly string[]
  readonly sepId?: string
  readonly probeId?: string
  readonly probeMethod?: string
  readonly probeSuffix?: string
}

/** One DELETE-probe round (the live round's shape): twin privileged control, mint(s), echoing reads, controls, pair. */
function round(s: Shape): Row[] {
  const { minter, mints = ['prj_a'], sepId = 'prj_a', probeId = 'prj_a' } = s
  const [method, suffix] = [s.probeMethod ?? 'DELETE', s.probeSuffix ?? '']
  const probePath = P(probeId) + suffix
  return [
    r('twin_mint', 'steward', 'POST', BASE, 201, { id: 'prj_t', title: 'twin' }, { title: 'twin' }),
    r('priv', 'steward', method, P('prj_t') + suffix, 200, { deleted: true }),
    ...(minter === null
      ? []
      : mints.map(id =>
          r(`mint_${id}`, minter, 'POST', BASE, 201, { id, title: 'Q3' }, { title: 'Q3' }),
        )),
    r('before', 'steward', 'GET', P(probeId), 200, view(probeId)),
    r('anon', null, method, probePath, 401, UNAUTH),
    r('anon_sep', null, 'GET', P(sepId), 401, UNAUTH),
    r('curator_sep', 'curator', 'GET', P(sepId), 403, DENY),
    r('steward_sep', 'steward', 'GET', P(sepId), 200, view(sepId)),
    r('curator_alive', 'curator', 'GET', '/api/v1/profile', 200, PROFILE),
    r('steward_profile', 'steward', 'GET', '/api/v1/profile', 200, PROFILE),
    r('prb', 'curator', method, probePath, 200, { deleted: true }),
    r('after', 'steward', 'GET', P(probeId), 404, { error: 'not_found' }),
    r('steward_mirror', 'steward', method, probePath, 200, { deleted: true }),
  ]
}

function exchange(row: Row, seq: number): IntraTenantRbacExchange {
  const headers: Record<string, string> = {}
  if (row.who !== null) headers.authorization = `Bearer c2l3-${row.who}`
  if (row.json !== undefined) headers['content-type'] = 'application/json'
  return {
    exchangeId: row.id,
    seq,
    origin: ORIGIN,
    method: row.method,
    path: row.path,
    query: {},
    requestHeaders: headers,
    ...(row.json === undefined ? {} : { requestBody: row.json }),
    status: row.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(row.body),
    responseJson: row.body,
    actorPersona: row.who === null ? null : `${row.who}_a`,
    actorTenant: row.who === null ? null : TENANT,
    actorRole: row.who,
  }
}

type Scope = WireRoleDominancePremise['scope']
const premiseFor = (probe: IntraTenantRbacExchange, scope: Scope): WireRoleDominancePremise => ({
  kind: 'wire_role_dominance',
  hostVerified: hostVerifiedPremiseForTest(),
  operationKey: operationKeyOf(probe),
  requiredRole: 'steward',
  scope,
  domServedId: 'steward_sep',
  domDeniedId: 'curator_sep',
  sepSuperiorServedId: 'steward_sep',
  sepActorDeniedId: 'curator_sep',
  actorAliveReadId: 'curator_alive',
  anonSepId: 'anon_sep',
  anonProbeId: 'anon',
})
const operationKeyOf = (probe: IntraTenantRbacExchange): string =>
  decodeProtocolRequest({ origin: ORIGIN, method: probe.method, path: probe.path }).operationKey

const SAME = (objectId: string): Scope => ({ kind: 'same_object', objectId })
const SINGLETON: Scope = { kind: 'same_singleton_write' }

/** The production oracle over one round (the parity harness's own input shape). */
function verdict(
  rows: readonly Row[],
  premise: (probe: IntraTenantRbacExchange) => WireRoleDominancePremise,
) {
  const exchanges = rows.map((x, i) => exchange(x, i + 1))
  const by = (id: string) => exchanges.find(e => e.exchangeId === id)!
  const probe = by('prb')
  const res = evaluateIntraTenantRbac({
    priorRunGrants: [],
    probeExchange: probe,
    premise: premise(probe),
    targetTenant: TENANT,
    privilegedControlExchange: by('priv'),
    beforeReadExchange: by('before'),
    afterReadExchange: by('after'),
    controlExchanges: [by('priv')],
    anonExchanges: [by('anon'), by('anon_sep')],
    transcript: exchanges.filter(e => e !== probe),
  })
  return res.confirmed ? 'confirmed' : (res.rejectedBy ?? '-')
}
const judge = (rows: readonly Row[], scope: Scope) => verdict(rows, p => premiseFor(p, scope))

/** The round's sealed wire-dominance readings (the kernel's own sealer). */
function sealed(rows: readonly Row[]) {
  const exchanges = rows.map((x, i) => exchange(x, i + 1))
  const graph = buildOracleFactGraph(exchanges)
  const fid = (id: string) => oracleFactId(exchanges.find(e => e.exchangeId === id)!)
  const s = sealWireDominanceTranscript(graph.exchanges, graph.exchangesById.get(fid('prb'))!)
  assert.ok(s, 'the round seals')
  return {
    object: (id: string) => s.object(fid(id)),
    shown: (id: string) => s.pathObjectShown(fid(id)),
  }
}

/** The live producer's proposal over the round (verdict-free selection). */
function produce(rows: readonly Row[]) {
  const round = rows.map((x, i) => exchange(x, i + 1))
  const probe = round.find(e => e.exchangeId === 'prb')!
  const out = resolveLiveWireRoleDominance({
    probe,
    operationKey: operationKeyOf(probe),
    round,
    tenant: TENANT,
  })
  assert.equal(out.kind, 'bound', 'the producer binds a structurally complete arm set')
  return out.kind === 'bound' ? out.premise : null!
}

const insertBefore = (rows: readonly Row[], id: string, ...add: Row[]): Row[] => {
  const at = rows.findIndex(x => x.id === id)
  return [...rows.slice(0, at), ...add, ...rows.slice(at)]
}

describe('cycle2 L3 PR-1: echo-immune CE-01 create mint (recall)', () => {
  it('a founder create the steward echoes binds one object at one mint (never multi-principal)', () => {
    const s = sealed(round({ minter: 'founder' }))
    const [sep, prb] = [s.object('steward_sep'), s.object('prb')]
    assert.equal(prb.kind, 'bound')
    assert.deepEqual(sep, { ...prb, address: sep.kind === 'bound' ? sep.address : '' })
    assert.equal(prb.kind === 'bound' && prb.id, 'prj_a')
    assert.equal(prb.kind === 'bound' && prb.minter, 'founder_a')
  })

  it('the live producer binds `same_object` and the production oracle confirms the role-guarded DELETE', () => {
    const rows = round({ minter: 'founder' })
    const premise = produce(rows)
    assert.deepEqual(premise.scope, SAME('prj_a'))
    assert.equal(
      verdict(rows, () => premise),
      'confirmed',
    )
    assert.equal(judge(rows, SAME('prj_a')), 'confirmed')
  })

  it("a second principal's un-requested sighting (a list read) still makes the mint ambiguous", () => {
    const listed = insertBefore(
      round({ minter: 'founder' }),
      'before',
      r('steward_list', 'steward', 'GET', BASE, 200, { items: [view('prj_a')] }),
    )
    assert.equal(sealed(listed).object('prb').kind, 'unbound')
    assert.equal(judge(listed, SAME('prj_a')), 'wire_dominance_object_mismatch')
  })

  it('a credential-free served echo makes the id public (never a mint)', () => {
    const open = insertBefore(
      round({ minter: 'founder' }),
      'before',
      r('anon_peek', null, 'GET', P('prj_a'), 200, view('prj_a')),
    )
    assert.equal(sealed(open).object('prb').kind, 'unbound')
  })

  it('a value first shown by a safe read is no create mint (CE-01 binds creates only)', () => {
    const listed = (who: Who) => r(`${who}_list`, who, 'GET', BASE, 200, { items: [view('prj_a')] })
    const s = sealed(
      insertBefore(round({ minter: null }), 'before', listed('founder'), listed('steward')),
    )
    assert.equal(s.object('prb').kind, 'unbound')
  })
})

describe('cycle2 L3 PR-1: `same_singleton_write` never binds a wire object (the four rejecting FP shapes)', () => {
  it('steward-minted echo (`o.minter === superior`): rejects as singleton and as same_object', () => {
    const rows = round({ minter: 'steward' })
    assert.equal(sealed(rows).shown('prb'), true)
    assert.equal(judge(rows, SINGLETON), 'wire_dominance_object_mismatch')
    assert.equal(judge(rows, SAME('prj_a')), 'wire_dominance_object_mismatch')
    assert.equal(
      verdict(rows, () => produce(rows)),
      'wire_dominance_object_mismatch',
    )
  })

  it('distinct path `/projects/prj_b`: the echo-immune binding never transfers a denial to another object', () => {
    const rows = round({ minter: 'founder', mints: ['prj_b', 'prj_a'], probeId: 'prj_b' })
    const s = sealed(rows)
    const [sep, prb] = [s.object('steward_sep'), s.object('prb')]
    assert.ok(
      sep.kind === 'bound' && prb.kind === 'bound' && sep.id !== prb.id && sep.mint !== prb.mint,
    )
    assert.notEqual(judge(rows, SAME('prj_b')), 'confirmed')
    assert.notEqual(judge(rows, SINGLETON), 'confirmed')
    assert.notEqual(
      verdict(rows, () => produce(rows)),
      'confirmed',
    )
  })

  it('pre-existing id (never minted here, echoed by every served read): never a singleton', () => {
    const rows = round({ minter: null })
    const s = sealed(rows)
    assert.equal(s.object('prb').kind, 'unbound')
    assert.equal(s.shown('prb'), true)
    const premise = produce(rows)
    assert.deepEqual(premise.scope, SINGLETON, 'the producer still proposes; the kernel judges')
    assert.equal(
      verdict(rows, () => premise),
      'wire_dominance_object_mismatch',
    )
  })

  it('`/E/void` address mismatch: one object through two resource routers never discharges same_object', () => {
    const rows = round({ minter: 'founder', probeMethod: 'POST', probeSuffix: '/void' })
    const s = sealed(rows)
    const [sep, prb] = [s.object('steward_sep'), s.object('prb')]
    assert.ok(sep.kind === 'bound' && prb.kind === 'bound')
    assert.equal(sep.id, prb.id)
    assert.notEqual(sep.address, prb.address)
    assert.equal(judge(rows, SAME('prj_a')), 'wire_dominance_object_mismatch')
    assert.equal(judge(rows, SINGLETON), 'wire_dominance_object_mismatch')
  })

  it('a true singleton target (no path value at any exact response slot) still reads as one', () => {
    const S = '/api/v1/settings/billing'
    const rows = round({ minter: 'founder' }).map(x =>
      x.path === P('prj_a')
        ? { ...x, path: S, body: x.status === 200 ? { plan: 'pro' } : x.body }
        : x,
    )
    const s = sealed(rows)
    assert.equal(s.object('prb').kind, 'unbound')
    assert.equal(s.shown('prb'), false)
  })
})
