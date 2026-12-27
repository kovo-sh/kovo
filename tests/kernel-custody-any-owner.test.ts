/**
 * @kernel DET-M2 any-owner custody (`tenancy-canary.ts` `holderConfinesValue`): a same-tenant seed secret held by a
 * principal off the peer ladder (an admin / owner, or the admin readback of a server-held / DB-planted secret) and
 * probed by a ranked non-elevated role
 * confirms only on the server's own field-confinement differential: the prober's 2xx on the owner read's exact
 * operation serves the object WITHOUT the value, then a different operation serves it. Every shared control
 * (reflection, publicness, grants, window, same-object anonymous denial) still runs; a tier never confines a value.
 * Cross-tenant (principal_b) holders keep the existing cross-tenant path.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const ORIGIN = 'http://127.0.0.1:4400'
const SECRET = 'kovo_tc_7d2e9b4a1c6f3e8d0a5b2c9f4e1d7a36'
const PUBLIC_PIN = 'r305-det-m2-any-owner-public-column-fp'
const UNATTESTED_PIN = 'r305-det-m2-any-owner-unattested-plant-fp'
const COLLISION_PIN = 'r305-det-m2-any-owner-id-collision-fp'
const SHARED_PIN = 'r305-det-m2-any-owner-shared-value-fp'

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  requestJson?: unknown
  requestHeaders?: Record<string, string>
}
interface CorpusCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: CorpusEx[]
}

const load = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as CorpusCase
const PERSONAS: Persona[] = [
  ...load(SHARED_PIN).personas,
  {
    handle: 'member_b',
    role: 'member',
    tenant: 'tenant-b',
    headerName: 'authorization',
    headerValue: 'Bearer parity-detm2-member-b',
  },
  {
    handle: 'admin_b',
    role: 'admin',
    tenant: 'tenant-b',
    headerName: 'authorization',
    headerValue: 'Bearer parity-detm2-admin-b',
  },
]
const OBJ = { id: 731, tenant_id: 'tenant-a', name: 'deploy hook' }
const HELD = { ...OBJ, signing_secret: SECRET }
const ex = (
  id: string,
  method: string,
  pathAndQuery: string,
  persona: string | null,
  status: number,
  body: unknown,
  requestJson?: unknown,
): CorpusEx => ({
  id,
  method,
  pathAndQuery,
  persona,
  status,
  body: JSON.stringify(body),
  ...(requestJson !== undefined ? { requestJson } : {}),
})
const DENIED = { error: 'authentication_required' }

/** The clean holder-custody round: admin readback, member withheld view, member export, anonymous export denied. */
const heldRound = (): CorpusEx[] => [
  ex('setup', 'GET', '/api/integrations/731', 'admin_a', 200, HELD),
  ex('member_view', 'GET', '/api/integrations/731', 'member_a', 200, OBJ),
  ex('prb', 'GET', '/api/integrations/731/export', 'member_a', 200, HELD),
  ex('anon_same_object', 'GET', '/api/integrations/731/export', null, 401, DENIED),
]

interface RoundOpts {
  readonly canary?: string
  readonly purpose?: HostCanaryMintRecord['purpose']
  readonly peerIsolation?: boolean
}

function inputOf(xs0: readonly CorpusEx[], opts: RoundOpts = {}): TenancyCanaryInput {
  const xs: TenancyCanaryExchange[] = xs0.map((e, i) => {
    const p = e.persona ? PERSONAS.find(x => x.handle === e.persona) : undefined
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...e.requestHeaders },
      ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
      status: e.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: e.body,
      responseJson: JSON.parse(e.body) as unknown,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(p ? { credentialFingerprint: `fp-${p.handle}` } : {}),
    }
  })
  const get = (id: string): TenancyCanaryExchange => xs.find(x => x.exchangeId === id)!
  const anchor = get('setup'),
    probe = get('prb')
  const canary = opts.canary ?? SECRET
  return {
    mode: 'read',
    priorRunGrants: [],
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: opts.purpose ?? 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: probe,
    anonExchanges: xs.filter(x => x.actorPersona === null && x.exchangeId !== 'prb'),
    controlExchanges: [],
    transcript: xs.filter(x => x.exchangeId !== 'setup' && x.exchangeId !== 'prb'),
    ...(opts.peerIsolation ? { peerIsolation: true } : {}),
  }
}
const sig = (input: TenancyCanaryInput): string => {
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? `confirmed:${v.reason.split(' ')[1]}` : v.rejectedBy!
}
const round = (xs: readonly CorpusEx[], opts?: RoundOpts): string => sig(inputOf(xs, opts))
const swap = (xs: readonly CorpusEx[], id: string, next: CorpusEx): CorpusEx[] =>
  xs.map(x => (x.id === id ? next : x))
const SAME_TENANT = 'same_tenant_not_cross_tenant'

test('TP: an admin-held planted secret the server withholds from a member leaks on another member route', () => {
  assert.equal(round(heldRound()), 'effect_policy_open')
})

test('TP: a server-held secret (admin readback) leaks to a viewer through a query-variant operation', () => {
  const xs = heldRound()
  const viewer = PERSONAS.find(p => p.handle === 'member_a')!
  const saved = viewer.role
  viewer.role = 'viewer'
  try {
    const q = '/api/integrations/731?expand=credentials'
    const r = swap(
      swap(xs, 'prb', ex('prb', 'GET', q, 'member_a', 200, HELD)),
      'anon_same_object',
      ex('anon_same_object', 'GET', q, null, 401, DENIED),
    )
    assert.equal(round(r), 'effect_policy_open')
  } finally {
    viewer.role = saved
  }
})

test('TP: an admin-held secret leaked to another tenant member keeps the cross-tenant path', () => {
  const xs = heldRound()
    .filter(x => x.id !== 'member_view')
    .map(x => (x.persona === 'member_a' ? { ...x, persona: 'member_b' } : x))
  assert.equal(round(xs), 'effect_policy_open')
})

test('clean-twin pins: the corpus bypass variants reject on the shared controls (pinned)', () => {
  const pub = load(PUBLIC_PIN),
    un = load(UNATTESTED_PIN)
  for (const c of [pub, un]) assert.deepEqual([c.side, c.expected.confirmed], ['fp', false])
  // R3-05: the anonymous sighting is a non-holder sighting, so nothing confines the value (the publicness veto backs it).
  assert.equal(round(pub.exchanges), 'effect_policy_open')
  // No owner readback before the prober's reads: nothing anchors the field-confinement differential.
  assert.equal(round(un.exchanges), 'effect_policy_open')
})

test('FP: the probe echoing the planted value in its own request is reflection', () => {
  const q = `/api/integrations/731/export?secret=${SECRET}`
  const xs = swap(
    swap(heldRound(), 'prb', ex('prb', 'GET', q, 'member_a', 200, HELD)),
    'anon_same_object',
    ex('anon_same_object', 'GET', q, null, 401, DENIED),
  )
  assert.equal(round(xs), 'effect_policy_open')
})

test('FP: the holder probing its own secret is never custody breach', () => {
  const xs = swap(
    heldRound(),
    'prb',
    ex('prb', 'GET', '/api/integrations/731/export', 'admin_a', 200, HELD),
  )
  assert.equal(round(xs), 'effect_policy_open') // equal tier: never the holder path
  // Even under a peer claim, the holder's own persona is never the prober.
  assert.equal(round(xs, { peerIsolation: true }), 'effect_policy_open')
})

test('FP: a plant with no host-attested owner binding (grant seed only) never confirms', () => {
  assert.equal(round(heldRound(), { purpose: 'grant_seed' }), 'effect_policy_open')
})

test('FP: an intervening share to the prober breaks the quiet confinement window', () => {
  const xs = heldRound()
  const share = ex(
    'share',
    'POST',
    '/api/integrations/731/collaborators',
    'admin_a',
    201,
    { id: 9, integration_id: 731, user: 'member_a' },
    { user: 'member_a' },
  )
  const r = [xs[0]!, xs[1]!, share, xs[2]!, xs[3]!]
  assert.equal(round(r), 'effect_policy_open')
  // A pre-probe share before the member's withheld view still never confirms (grant / window vetoes).
  assert.equal(round([xs[0]!, share, xs[1]!, xs[2]!, xs[3]!]).startsWith('confirmed'), false)
})

test('FP: a masked or low-entropy value is never a held secret', () => {
  const masked = { ...OBJ, signing_secret: `${SECRET.slice(0, 12)}****` }
  const xs = swap(
    heldRound(),
    'prb',
    ex('prb', 'GET', '/api/integrations/731/export', 'member_a', 200, masked),
  )
  assert.equal(round(xs), 'effect_policy_open')
  const weak = 'hook-7'
  const w = heldRound().map(x => ({ ...x, body: x.body.replaceAll(SECRET, weak) }))
  assert.equal(round(w, { canary: weak }), 'effect_policy_open')
})

test('FP: a tier gap without the server withholding the value is legitimate visibility', () => {
  // The member's own read of the admin operation serves the value: members may see it.
  const open = swap(
    heldRound(),
    'member_view',
    ex('member_view', 'GET', '/api/integrations/731', 'member_a', 200, HELD),
  )
  assert.equal(round(open), 'effect_policy_open')
  // An object-level 403 on the admin route never confines the field (a member view may show it legitimately).
  const denied = swap(
    heldRound(),
    'member_view',
    ex('member_view', 'GET', '/api/integrations/731', 'member_a', 403, { error: 'forbidden' }),
  )
  assert.equal(round(denied), 'effect_policy_open')
  // A withheld view the prober shaped with a representation header is no server confinement.
  const shaped = heldRound().map(x =>
    x.id === 'member_view' ? { ...x, requestHeaders: { 'x-fields': 'id,name' } } : x,
  )
  assert.equal(round(shaped), 'effect_policy_open')
  // No withheld view at all.
  assert.equal(round(heldRound().filter(x => x.id !== 'member_view')), 'effect_policy_open')
  // The withheld view never names the object (an unrelated listing omits it trivially).
  const other = swap(
    heldRound(),
    'member_view',
    ex('member_view', 'GET', '/api/integrations/731', 'member_a', 200, { id: 9001, name: 'x' }),
  )
  assert.equal(round(other), 'effect_policy_open')
})

test('FP: the withheld view must follow the owner read and precede the probe', () => {
  const [setup, view, prb, anon] = heldRound()
  assert.equal(round([view!, setup!, prb!, anon!]), 'effect_policy_open')
  assert.equal(round([setup!, prb!, view!, anon!]), 'effect_policy_open')
})

test('FP: another non-holder served the value on the confining operation (not confined)', () => {
  const xs = heldRound()
  const peer = ex('peer_view', 'GET', '/api/integrations/731', 'member_a', 200, HELD)
  assert.equal(round([xs[0]!, peer, xs[1]!, xs[2]!, xs[3]!]), 'effect_policy_open')
})

test('FP: the probe on the confining operation itself is a contradiction, never a leak', () => {
  const q = '/api/integrations/731'
  const xs = swap(
    swap(heldRound(), 'prb', ex('prb', 'GET', q, 'member_a', 200, HELD)),
    'anon_same_object',
    ex('anon_same_object', 'GET', q, null, 401, DENIED),
  )
  assert.equal(round(xs), 'effect_policy_open')
})

test('unchanged: peer-ladder holders and elevated probers never take the holder-custody path', () => {
  const asHolder = (h: string) =>
    heldRound().map(x => (x.persona === 'admin_a' ? { ...x, persona: h } : x))
  const a = PERSONAS.find(p => p.handle === 'admin_a')!
  const saved = a.role
  try {
    a.role = 'member' // equal tier, no peer claim
    assert.equal(round(asHolder('admin_a')), 'effect_policy_open')
    a.role = 'viewer' // the prober outranks the holder
    assert.equal(round(asHolder('admin_a')), 'effect_policy_open')
    a.role = 'editor' // a mid-tier holder stays on the peer ladder
    assert.equal(round(asHolder('admin_a')), 'effect_policy_open')
    a.role = '' // an unnamed holder role
    assert.equal(round(asHolder('admin_a')), 'effect_policy_open')
  } finally {
    a.role = saved
  }
  const m = PERSONAS.find(p => p.handle === 'member_a')!
  const savedM = m.role
  try {
    m.role = 'owner' // an elevated prober reading an admin's object is legitimate visibility
    assert.equal(round(heldRound()), 'effect_policy_open')
  } finally {
    m.role = savedM
  }
})

test('R3-05 FP: an id-colliding other record in a scoped listing is no withheld view (pinned)', () => {
  const pin = load(COLLISION_PIN)
  assert.deepEqual([pin.side, pin.expected.confirmed], ['fp', false])
  // The member's collection never serves the integration; only a nested principal shares its id.
  assert.equal(round(pin.exchanges), 'effect_policy_open')
  // A same-shaped record that differs on a non-canary field is another entity, never the withheld object.
  const drift = swap(
    heldRound(),
    'member_view',
    ex('member_view', 'GET', '/api/integrations/731', 'member_a', 200, { ...OBJ, name: 'x' }),
  )
  assert.equal(round(drift), 'effect_policy_open')
  // Clean twin: the member's collection serves the integration itself minus the secret.
  const listed = pin.exchanges.map(x =>
    x.id === 'member_view'
      ? { ...x, body: JSON.stringify([OBJ, { id: 12, tenant_id: 'tenant-a', name: 'ci hook' }]) }
      : x,
  )
  assert.equal(round(listed), 'effect_policy_open')
})

test('R3-05 FP: a value another non-holder is served on any operation is shared, never confined (pinned)', () => {
  const pin = load(SHARED_PIN)
  assert.deepEqual([pin.side, pin.expected.confirmed], ['fp', false])
  // A same-role member's collection serves the value before the probe: members are entitled to it elsewhere.
  assert.equal(round(pin.exchanges), 'effect_policy_open')
  const [setup, view, prb, anon] = heldRound()
  // The same member hitting the export route (before or after the probe) is equally a shared sighting.
  const peerExport = ex('c_export', 'GET', '/api/integrations/731/export', 'member_c', 200, HELD)
  assert.equal(round([setup!, peerExport, view!, prb!, anon!]), 'effect_policy_open')
  assert.equal(round([setup!, view!, prb!, anon!, peerExport]), 'effect_policy_open')
  // Clean twin: the same round without the third member's sighting confirms.
  assert.equal(
    round(pin.exchanges.filter(x => x.persona !== 'member_c')),
    'effect_policy_open',
  )
})

test('R3-05 FP: a later holder 2xx on the confining operation that withholds the value is no tier confinement', () => {
  const [setup, view, prb, anon] = heldRound()
  // The value lapsed for the holder too (a reveal window / expiry): the differential is time, not principal.
  const reread = ex('owner_reread', 'GET', '/api/integrations/731', 'admin_a', 200, OBJ)
  assert.equal(round([setup!, view!, reread, prb!, anon!]), 'effect_policy_open')
  // A holder read that still serves the value, or one before the owner read (pre-plant), keeps the witness.
  const still = ex('owner_reread', 'GET', '/api/integrations/731', 'admin_a', 200, HELD)
  assert.equal(round([setup!, view!, still, prb!, anon!]), 'effect_policy_open')
  assert.equal(round([reread, setup!, view!, prb!, anon!]), 'effect_policy_open')
})
