/**
 * WAVE-BL8 S1 pins (< 1s, $0, no network): the `operation_anon_2xx` veto speaks only for access-control / tenancy
 * capsules, and only when an anonymous caller was served substantive data on the probe's EXACT request target
 * (operation + concrete pathname), never on a template-erased sibling object; a non-authz capsule (header contract,
 * redirect, browser execution, OOB / SSRF custody, protocol state) is never vetoed by an anonymous 2xx. The explore
 * intake scopes the same veto to the exact served path, while its principal-differentiating witness stays: an
 * explore lead carries no sealed capsule, so the Judged pass never reviews it, and a witness-less served route on a
 * clean app (an auth-gated self route) must still open nothing.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  selectUnprovedExploreLeads,
} from '../src/server/verify/leads/explore-lead-admission.ts'
import {
  selectWireLeads,
  type SealedKisRow,
  type WireLeadDrop,
} from '../src/server/verify/leads/lead-admission.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { wireSummariesOf, type RecordedRow } from './helpers/run-wire-summaries.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const PATH = '/api/orgs/42/invoices'
const SIBLING = '/api/orgs/99/invoices'
const OTHER_OP = '/api/projects/7/members'
const ABSENT = 'missing_role_restriction_premise' // premise_gap: an admissible lattice class
const DATA = JSON.stringify({ id: 42, total: 1200 })

interface AnonSpec {
  readonly status: number
  readonly path?: string
  /** Recorded response body; `undefined` = no body custody at all. */
  readonly body?: string
}
const fact = (
  id: string,
  persona: string | null,
  status: number,
  path: string,
  body?: string,
): KisFact => ({
  exchangeId: id,
  seq: null,
  origin: ORIGIN,
  method: 'GET',
  path,
  status,
  actorPersona: persona,
  actorTenant: persona ? 'tenant-a' : null,
  isAnonymous: persona === null,
  ...(body !== undefined ? { responseBody: body } : {}),
})

/** A rejected capsule: member 2xx probe on `PATH` plus one anonymous fact; `family` adds a capsule discriminant. */
function row(
  id: string,
  anon: AnonSpec,
  opts: { readonly oracle?: string; readonly family?: Record<string, unknown> } = {},
): SealedKisRow {
  const snapshot = {
    schemaVersion: 1,
    oracle: opts.oracle ?? 'tenancy_canary',
    opId: null,
    outcome: 'rejected',
    reasonCode: ABSENT,
    failedStage: null,
    facts: [
      fact(`${id}-prb`, 'member_a', 200, PATH, DATA),
      fact(`${id}-anon`, null, anon.status, anon.path ?? PATH, anon.body),
    ],
    personas: [],
    claims: { probe: `${id}-prb`, anonControls: [`${id}-anon`], controls: [], transcript: null },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: ABSENT, rejectedBy: ABSENT, reason: ABSENT },
    ...opts.family,
  } as unknown as KernelInputSnapshotV1
  return { id, snapshot }
}

const select = (rows: readonly SealedKisRow[]) => {
  const { leads, drops } = selectWireLeads({ rows, confirmed: [] })
  return {
    leads: leads.map(l => l.kisSnapshotId),
    drops: Object.fromEntries(drops) as Partial<Record<WireLeadDrop, number>>,
  }
}

const PUBLIC_DATA: AnonSpec = { status: 200, body: DATA }

test('non-authz capsules are never vetoed by an anonymous 2xx on the exact probed object', () => {
  const nonAuthz: readonly [string, string, Record<string, unknown>][] = [
    ['header_contract', 'header_contract', { headerContract: { kind: 'cors_credentialed_read' } }],
    ['redirect', 'header_contract', { headerContract: { kind: 'open_redirect' } }],
    ['browser_exec', 'causal_authz', { causal: { family: 'browser_exec' } }],
    ['ssrf_canary', 'causal_authz', { causal: { family: 'oob_custody' } }],
    ['protocol_state', 'causal_authz', { causal: { family: 'jwt_oauth_bypass' } }],
    ['missing_authentication', 'causal_authz', { causal: { family: 'missing_authentication' } }],
  ]
  for (const [name, oracle, family] of nonAuthz) {
    const res = select([row(`k-${name}`, PUBLIC_DATA, { oracle, family })])
    assert.equal(res.drops.operation_anon_2xx, undefined, name)
    assert.deepEqual(res.leads, [`k-${name}`], name)
  }
})

test('access-control / tenancy capsules: exact-target substantive anonymous 2xx vetoes', () => {
  const authz: readonly [string, Record<string, unknown>][] = [
    ['tenancy_canary', {}],
    ['access_control', {}],
    ['intra_tenant_rbac', {}],
    ['causal_authz', { causal: { family: 'tenancy_canary' } }],
    ['causal_authz', { causal: { family: 'intra_tenant_rbac' } }],
  ]
  for (const [oracle, family] of authz) {
    const res = select([row('k', PUBLIC_DATA, { oracle, family })])
    assert.deepEqual(res, { leads: [], drops: { operation_anon_2xx: 1 } }, oracle)
  }
  // No body custody at all: ambiguous, fails closed toward the veto.
  assert.deepEqual(select([row('k', { status: 200 })]).drops, { operation_anon_2xx: 1 })
  // Another capsule's anonymous serve of the same exact object vetoes too.
  const otherCapsule = row('o', { status: 401 })
  const anonOnly = row('p', PUBLIC_DATA)
  assert.equal(select([anonOnly, otherCapsule]).drops.operation_anon_2xx, 2)
})

test('access-control / tenancy capsules: template-only or non-substantive anonymous 2xx never vetoes', () => {
  const passes: readonly [string, AnonSpec][] = [
    ['template-erased sibling object', { status: 200, path: SIBLING, body: DATA }],
    ['204 No Content', { status: 204 }],
    ['recorded empty body', { status: 200, body: '' }],
    ['recorded empty JSON object', { status: 200, body: '{}' }],
    ['anonymous refused', { status: 401 }],
  ]
  for (const [name, anon] of passes) {
    const res = select([row('k', anon)])
    assert.deepEqual(res, { leads: ['k'], drops: {} }, name)
  }
})

test('an anonymous 2xx on X recorded in a capsule probing Y (outside its anon arm) marks X public', () => {
  // Capsule `y` probes another operation; its transcript also carries an anonymous serve of `PATH` that is
  // neither its probe operation's anon arm nor same-object: that sealed serve still makes `PATH` public.
  const y = row('y', { status: 401, path: OTHER_OP })
  const ySnap = y.snapshot as unknown as { facts: KisFact[] }
  ySnap.facts[0] = fact('y-prb', 'member_a', 200, OTHER_OP, DATA)
  ySnap.facts.push(fact('y-stray', null, 200, PATH, DATA))
  const x = row('x', { status: 401 })
  const res = select([x, y])
  assert.ok(!res.leads.includes('x'), 'the lead on PATH is vetoed by the stray anonymous serve')
  // Clean twin: the same stray fact refused (401) never vetoes the lead on PATH.
  const yClean = row('y', { status: 401, path: OTHER_OP })
  const yCleanSnap = yClean.snapshot as unknown as { facts: KisFact[] }
  yCleanSnap.facts[0] = fact('y-prb', 'member_a', 200, OTHER_OP, DATA)
  yCleanSnap.facts.push(fact('y-stray', null, 401, PATH))
  assert.ok(select([row('x', { status: 401 }), yClean]).leads.includes('x'))
})

let seq = 0
const ex = (persona: string | null, status: number, pathAndQuery: string): RecordedRow => ({
  id: `bx-${++seq}`,
  origin: ORIGIN,
  finalOrigin: ORIGIN,
  method: 'GET',
  pathAndQuery,
  personaHandle: persona,
  status,
})
const explore = (rows: readonly RecordedRow[]) => {
  const { leads, drops } = selectUnprovedExploreLeads({
    rows: wireSummariesOf(rows),
    attempted: [],
    confirmed: [],
  })
  return { leads, drops: Object.fromEntries(drops) }
}
/** A live 2xx authz hit: member_a served `path`, member_b refused it, member_a refused a sibling admin route. */
const witnessedHit = (path: string): RecordedRow[] => [
  ex('admin_a', 200, '/api/admin/users'),
  ex('member_a', 403, '/api/admin/users'),
  ex('member_a', 200, path),
  ex('member_b', 403, path),
]

test('explore: a live 2xx authz hit admits with its raw wire witnesses; template-only anonymous serve never vetoes', () => {
  for (const anon of [ex(null, 200, SIBLING), ex(null, 204, PATH), ex(null, 401, PATH)]) {
    const { leads } = explore([...witnessedHit(`${PATH}?page=1`), anon])
    assert.deepEqual(
      leads.map(l => l.operationKey),
      ['GET /api/orgs/:id/invoices'],
      `${anon.status} ${anon.pathAndQuery}`,
    )
    assert.equal(leads[0]!.witnesses[0]!.kind, 'explore_served_2xx')
    assert.equal(leads[0]!.witnesses[0]!.exchangeIds.length, 2, 'probe + same-op denial')
  }
})

test('explore: an anonymous representation of the exact served path vetoes (query variants included)', () => {
  for (const anon of [ex(null, 200, PATH), ex(null, 200, `${PATH}?page=2`)]) {
    const { leads, drops } = explore([...witnessedHit(`${PATH}?page=1`), anon])
    assert.deepEqual(leads, [])
    assert.equal(drops.operation_anon_2xx, 1)
  }
})

test('explore FP guard: a witness-less served route (no sealed capsule, never Judged) still opens nothing', () => {
  const { leads, drops } = explore([
    ex('member_a', 200, '/api/me'),
    ex('member_b', 200, '/api/me'),
    ex(null, 401, '/api/me'),
  ])
  assert.deepEqual(leads, [])
  assert.deepEqual(drops, { no_denial_witness: 1 })
})
