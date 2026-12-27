/**
 * @kernel R3-05 P0 bc21b7e9cb9f: a same-tenant peer `derived_copy` refutes sharing at object-id granularity. A
 * canary-free non-owner 2xx (the prober's own baseline included) that serves O_b's id proves O_b shown in-tenant, so
 * the clone is authorized use (`victim_anchor_public_or_shared`), as the peer-isolation shared-resource scan reads it.
 * Synthetic generic fixtures only (`tenant-a`, `member_a` / `member_b` / `member_c`).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4466'
const VC = 'kovo_tc_3d5f7a9b1c2e4068a0b2c4d6e8f13579'
const TPL = '/api/v1/templates'
const SHARED = 'tenancy_canary/victim_anchor_public_or_shared'
type Who = 'a' | 'b' | 'c'

function ex(
  id: string,
  seq: number,
  who: Who | null,
  method: string,
  path: string,
  body: unknown,
  status = 200,
  req?: string,
): TenancyCanaryExchange {
  const auth = who ? `Bearer bc21b7-member-${who}-0123456789` : null
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {
      ...(auth ? { authorization: auth } : {}),
      ...(req === undefined ? {} : { 'content-type': 'application/json' }),
    },
    ...(req === undefined ? {} : { requestBody: req }),
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: who ? `member_${who}` : null,
    actorTenant: who ? 'tenant-a' : null,
    actorRole: who ? 'member' : null,
    ...(auth ? { credentialFingerprint: createHash('sha256').update(auth).digest('hex') } : {}),
  }
}

function peerDerived(
  o: {
    readonly src?: string
    readonly baseline?: unknown
    readonly extra?: readonly TenancyCanaryExchange[]
    readonly prior?: readonly TenancyCanaryExchange[]
  } = {},
): string {
  const src = o.src ?? 'tpl_b7q2',
    copyId = 'tpl_a9x4'
  const copy = { id: copyId, name: 'quarterly', body: VC, sourceId: src }
  const setup = ex(
    'setup',
    10,
    'a',
    'POST',
    TPL,
    { id: src, name: 'quarterly', body: VC },
    201,
    JSON.stringify({ name: 'quarterly', body: VC }),
  )
  const base = ex('base', 20, 'b', 'GET', TPL, o.baseline ?? [{ id: 'tpl_a1', name: 'mine' }])
  const probe = ex('probe', 30, 'b', 'POST', `${TPL}/${src}/clone`, copy, 201, '{}')
  const after = ex('after', 40, 'b', 'GET', `${TPL}/${copyId}`, copy)
  const direct = ex('direct', 50, 'b', 'GET', `${TPL}/${src}`, { error: 'not_found' }, 404)
  const anon = [
    ex('anonRead', 60, null, 'GET', `${TPL}/${src}`, { error: 'auth' }, 401),
    ex('anonDerive', 70, null, 'POST', `${TPL}/${src}/clone`, { error: 'auth' }, 401, '{}'),
  ]
  const all = [setup, base, probe, after, direct, ...anon, ...(o.extra ?? [])].sort(
    (x, y) => x.seq! - y.seq!,
  )
  const v = judgeRecordedTenancy({
    mode: 'derived_copy',
    victimCanary: VC,
    peerIsolation: true,
    hostMintLedger: [
      {
        canary: VC,
        ownerPersona: 'member_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    attackerBaselineExchange: base,
    probeExchange: probe,
    afterReadExchange: after,
    controlExchanges: [direct],
    anonExchanges: anon,
    transcript: all,
    priorRunGrants: o.prior ?? [],
  })
  return v.confirmed ? `confirmed: ${v.reason}` : `authz_effect/${v.rejectedBy}`
}

test('bc21b7e9cb9f: an isolated peer clone confirms; a baseline with unrelated tokens never names O_b', () => {
  assert.match(peerDerived(), /^confirmed: Confirmed peer derived_copy/)
  // A short numeric O_b id inside a date or a longer token is no whole-token naming of O_b.
  const baseline = [{ id: 1, created: '2026-12-07', ref: '/api/v1/templates/17' }]
  assert.match(peerDerived({ src: '7', baseline }), /^confirmed: Confirmed peer derived_copy/)
})

test('bc21b7e9cb9f: a canary-free in-tenant 2xx serving O_b id rejects the peer clone as shared', () => {
  // The prober's own canary-free baseline catalog lists O_b (the reviewer counterexample).
  const listed = [
    { id: 'tpl_a1', name: 'mine' },
    { id: 'tpl_b7q2', name: 'quarterly' },
  ]
  assert.equal(peerDerived({ baseline: listed }), 'authz_effect/effect_policy_open')
  // A short numeric id listed as a record id.
  assert.equal(peerDerived({ src: '7', baseline: [{ id: 7, name: 'quarterly' }] }), 'authz_effect/effect_policy_open')
  // An href to O_b and an id-keyed map, on the prober's own feed after the clone.
  const href = ex('href', 45, 'b', 'GET', '/api/v1/team/feed', [{ link: `${TPL}/tpl_b7q2` }])
  assert.equal(peerDerived({ extra: [href] }), 'authz_effect/effect_policy_open')
  const keyed = ex('keyed', 45, 'b', 'GET', '/api/v1/team/index', { tpl_b7q2: { name: 'q' } })
  assert.equal(peerDerived({ extra: [keyed] }), 'authz_effect/effect_policy_open')
  // A third teammate served the id only (no seed), in this round or run-wide.
  const teammate = ex('team', 25, 'c', 'GET', '/api/v1/team/templates', [{ id: 'tpl_b7q2' }])
  assert.equal(peerDerived({ extra: [teammate] }), 'authz_effect/effect_policy_open')
  assert.equal(peerDerived({ prior: [{ ...teammate, exchangeId: 'prior-team' }] }), 'authz_effect/effect_policy_open')
})
