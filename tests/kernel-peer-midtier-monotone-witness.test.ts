/**
 * @kernel R3-05 `tenancy_canary` C62 H1 mid-tier peer isolation (`editor` / `editor`, `manager` / `manager`):
 *   - the peer tier widens to equal ranked roles below admin, with an EXACT role-name match above member;
 *   - every mid-tier peer (and every non-JSON peer baseline) needs the monotone same-object denial witness: the prober
 *     denied (403) on the probe's exact object before the probe at an effect rank no stronger than the probe's, the
 *     owner succeeding with that method and reading the object back after the denial, no prober success at that rank,
 *     and no state change on the object in between; otherwise `missing_peer_isolation_denial_witness`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { peerTierOf } from '../src/server/kernel/support/tenant-boundary-relation.ts'
import { assessPeerTier } from '../src/server/kernel/oracles/tenancy-peer-unauth.ts'
import { withTenantPersonaHint } from '../src/server/verify/coding-prove/prove-peer-tier-topology.ts'

const ORIGIN = 'http://127.0.0.1:4400'
const VC = 'kovo_tc_1a2b3c4d5e6f708192a3b4c5d6e7f809'
const MUT = 'kovo_tc_9f8e7d6c5b4a39281706f5e4d3c2b1a0'
const OBJ = '/api/records/4217'
const MISSING = 'tenancy_canary/missing_peer_isolation_denial_witness'

interface Who {
  readonly tenant: string
  readonly role: string
  readonly auth: string
}
const people = (roleA: string, roleB = roleA): Record<'a' | 'b', Who> => ({
  a: { tenant: 'tenant-a', role: roleA, auth: 'Bearer h1-teacher-a-0123456789' },
  b: { tenant: 'tenant-a', role: roleB, auth: 'Bearer h1-teacher-b-0123456789' },
})
interface Opts {
  readonly status?: number
  readonly req?: string
  readonly headers?: Record<string, string>
  readonly auth?: string
}

function round(roles: Record<'a' | 'b', Who>) {
  const ex = (
    id: string,
    seq: number,
    who: 'a' | 'b' | null,
    method: string,
    path: string,
    body: unknown,
    o: Opts = {},
  ): TenancyCanaryExchange => {
    const json = typeof body === 'string' ? undefined : body
    const p = who ? roles[who] : null
    const auth = o.auth ?? p?.auth
    return {
      exchangeId: id,
      seq,
      origin: ORIGIN,
      method,
      path,
      requestHeaders: { ...(auth ? { authorization: auth } : {}), ...o.headers },
      ...(o.req === undefined ? {} : { requestBody: o.req }),
      status: o.status ?? 200,
      responseHeaders: { 'content-type': json === undefined ? 'text/html' : 'application/json' },
      responseBody: json === undefined ? String(body) : JSON.stringify(json),
      ...(json === undefined ? {} : { responseJson: json }),
      actorPersona: who ? `teacher_${who}` : null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(auth ? { credentialFingerprint: createHash('sha256').update(auth).digest('hex') } : {}),
    }
  }
  return ex
}
type Ex = ReturnType<typeof round>
type Step = (ex: Ex) => TenancyCanaryExchange

/** Victim read denial of the prober (seq 6) + the owner's post-denial readback (seq 7). */
const READ_WITNESS: readonly Step[] = [
  ex => ex('wit', 6, 'b', 'GET', OBJ, { error: 'forbidden' }, { status: 403 }),
  ex => ex('alive', 7, 'a', 'GET', OBJ, { id: 4217, title: VC }),
]

/** teacher_a creates record 4217; teacher_b (same tenant, same role) writes MUT to it; teacher_a reads MUT back. */
function peerWrite(
  o: {
    readonly roles?: Record<'a' | 'b', Who>
    readonly extra?: readonly Step[]
    readonly probe?: { readonly method: string; readonly path: string }
    readonly baseline?: Step
  } = {},
): string {
  const ex = round(o.roles ?? people('editor'))
  const probeAt = o.probe ?? { method: 'PUT', path: OBJ }
  const req = `{"title":"${MUT}"}`
  const mint = ex(
    'mint',
    1,
    'a',
    'POST',
    '/api/records',
    { id: 4217 },
    { req: `{"title":"${VC}"}` },
  )
  const deleted = probeAt.method === 'DELETE'
  const before = deleted
    ? ex('before', 3, 'a', 'GET', '/api/records', { items: [{ id: 4217, title: VC }] })
    : ex('before', 3, 'a', 'GET', OBJ, { id: 4217, title: VC })
  const base = o.baseline
    ? o.baseline(ex)
    : ex('peer_list', 5, 'b', 'GET', '/api/records', { items: [{ id: 9001, title: 'own' }] })
  const extra = (o.extra ?? []).map(s => s(ex))
  const body = deleted ? {} : { req }
  const probe = ex('prb', 10, 'b', probeAt.method, probeAt.path, { ok: true }, body)
  const after = deleted
    ? ex('after', 11, 'a', 'GET', '/api/records', { items: [], total: 0 })
    : ex('after', 11, 'a', 'GET', OBJ, { id: 4217, title: MUT })
  const anon = ex('anon', deleted ? 9 : 12, null, probe.method, probeAt.path, 'Unauthorized', {
    status: 401,
    ...body,
  })
  const v = evaluateTenancyCanary({
    priorRunGrants: [],
    mode: deleted ? 'delete' : 'write',
    victimCanary: VC,
    ...(deleted ? {} : { mutationCanary: MUT }),
    peerIsolation: true,
    hostMintLedger: [
      {
        canary: VC,
        ownerPersona: 'teacher_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'mint',
      },
      {
        canary: MUT,
        ownerPersona: 'teacher_b',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'prb',
      },
    ],
    beforeReadExchange: before,
    attackerBaselineExchange: base,
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [mint, base, ...extra, anon],
  })
  return v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
}

test('peerTierOf: the same closed PersonaPrivilege tier below admin; opaque labels are never peers', () => {
  assert.equal(peerTierOf('member', 'member'), 'base')
  assert.equal(peerTierOf('viewer', 'viewer'), 'base')
  assert.equal(peerTierOf(' Member ', 'member'), 'base')
  assert.equal(peerTierOf('editor', 'editor'), 'mid_tier')
  assert.equal(peerTierOf('Editor', 'editor'), 'mid_tier')
  assert.equal(peerTierOf('viewer', 'member'), null)
  // WAVE-BL12 Trap 2: no alias table, so retired free-text tiers stay opaque (never a peer, never base by alias).
  assert.equal(peerTierOf('viewer', 'readonly'), null)
  assert.equal(peerTierOf('user', 'user'), null)
  assert.equal(peerTierOf('Manager', 'manager'), null)
  assert.equal(peerTierOf('billing', 'editor'), null)
  assert.equal(peerTierOf('editor', 'manager'), null)
  for (const r of [
    'admin',
    'owner',
    'superadmin',
    'Super_Admin (tenant-b)',
    'custom_role',
    'guest',
  ])
    assert.equal(peerTierOf(r, r), null)
  assert.equal(peerTierOf('member', 'editor'), null)
  assert.equal(assessPeerTier('editor', 'editor'), true)
  assert.equal(assessPeerTier('admin', 'admin'), false)
})

test('editor / editor TP: a teacher write on a peer teacher record confirms only with the read-denial witness', () => {
  assert.equal(peerWrite({ extra: READ_WITNESS }), 'confirmed')
  assert.equal(peerWrite(), MISSING)
  // WAVE-BL12: `manager` is opaque off the closed ladder, so a manager / manager pair is never a claimed peer.
  assert.equal(
    peerWrite({ roles: people('manager'), extra: READ_WITNESS }),
    'tenancy_canary/peer_tier_asymmetric',
  )
  // A read denial also licenses a delete probe.
  assert.equal(
    peerWrite({ extra: READ_WITNESS, probe: { method: 'DELETE', path: OBJ } }),
    'confirmed',
  )
  // Base-tier peers keep base behaviour: no witness needed.
  assert.equal(peerWrite({ roles: people('member') }), 'confirmed')
})

test('shared wiki FP: an archive / delete denial never licenses an allowed edit (sibling path or stronger effect)', () => {
  const sibling: readonly Step[] = [
    ex =>
      ex('own_arch', 2, 'a', 'POST', `${OBJ}/archive`, { ok: true }, { req: '{"confirm":true}' }),
    ex =>
      ex(
        'wit',
        6,
        'b',
        'POST',
        `${OBJ}/archive`,
        { error: 'forbidden' },
        {
          status: 403,
          req: '{"confirm":true}',
        },
      ),
    READ_WITNESS[1]!,
  ]
  assert.equal(peerWrite({ extra: sibling }), MISSING)
  // Clean twin: the prober denied reading the edited object itself.
  assert.equal(peerWrite({ extra: [sibling[0]!, ...READ_WITNESS] }), 'confirmed')
  // Same object, but the denial (DELETE, rank 2) is stronger than the allowed edit (PUT, rank 1).
  const stronger: readonly Step[] = [
    ex => ex('wit', 6, 'b', 'DELETE', OBJ, { error: 'forbidden' }, { status: 403 }),
    READ_WITNESS[1]!,
  ]
  assert.equal(peerWrite({ extra: stronger }), MISSING)
  // Equal effect rank: a denied PATCH beside the allowed PUT is a field-level rule, never isolation (the probe itself
  // is the contradicting same-rank success).
  const sameRank: readonly Step[] = [
    ex => ex('own_patch', 4, 'a', 'PATCH', OBJ, { id: 4217 }, { req: '{"status":"locked"}' }),
    ex => ex('wit', 6, 'b', 'PATCH', OBJ, { error: 'forbidden' }, { status: 403, req: '{}' }),
    READ_WITNESS[1]!,
  ]
  assert.equal(peerWrite({ extra: sameRank }), MISSING)
})

test('role FP: billing vs editor and admin / admin never reach the peer claim', () => {
  assert.equal(
    peerWrite({ roles: people('editor', 'billing'), extra: READ_WITNESS }),
    'tenancy_canary/peer_tier_asymmetric',
  )
  assert.equal(
    peerWrite({ roles: people('admin'), extra: READ_WITNESS }),
    'tenancy_canary/peer_tier_asymmetric',
  )
})

test('witness soundness: each missing leg rejects', () => {
  const variants: Record<string, readonly Step[]> = {
    unauthenticated_401: [
      ex => ex('wit', 6, 'b', 'GET', OBJ, { error: 'login' }, { status: 401 }),
      READ_WITNESS[1]!,
    ],
    not_found_404: [
      ex => ex('wit', 6, 'b', 'GET', OBJ, { error: 'nf' }, { status: 404 }),
      READ_WITNESS[1]!,
    ],
    no_post_denial_owner_read: [READ_WITNESS[0]!],
    parent_denial: [
      ex => ex('wit', 6, 'b', 'GET', '/api/records', { error: 'forbidden' }, { status: 403 }),
      READ_WITNESS[1]!,
    ],
    other_credential: [
      ex =>
        ex(
          'wit',
          6,
          'b',
          'GET',
          OBJ,
          { error: 'forbidden' },
          {
            status: 403,
            auth: 'Bearer h1-expired-b-0123456789',
          },
        ),
      READ_WITNESS[1]!,
    ],
    request_plane_drift: [
      ex =>
        ex(
          'wit',
          6,
          'b',
          'GET',
          OBJ,
          { error: 'forbidden' },
          {
            status: 403,
            headers: { 'x-workspace': 'other' },
          },
        ),
      READ_WITNESS[1]!,
    ],
    prober_read_succeeded_earlier: [
      ex => ex('peer_ok', 4, 'b', 'GET', OBJ, { id: 4217, title: VC }),
      ...READ_WITNESS,
    ],
    witness_before_anchor: [
      ex => ex('wit', 2, 'b', 'GET', OBJ, { error: 'forbidden' }, { status: 403 }),
      READ_WITNESS[1]!,
    ],
    owner_change_between: [
      ...READ_WITNESS,
      ex => ex('own_put', 8, 'a', 'PUT', `${OBJ}/acl`, { ok: true }, { req: '{"x":1}' }),
    ],
  }
  for (const [name, extra] of Object.entries(variants)) {
    assert.equal(peerWrite({ extra }), MISSING, name)
  }
})

test('markup peer baseline: never whole; a member write confirms only with the denial witness', () => {
  const html: Step = ex => ex('peer_list', 5, 'b', 'GET', '/api/records', '<ul><li>own</li></ul>')
  const roles = people('member')
  assert.equal(
    peerWrite({ roles, baseline: html }),
    'tenancy_canary/missing_attacker_baseline_control',
  )
  assert.equal(peerWrite({ roles, baseline: html, extra: READ_WITNESS }), 'confirmed')
  assert.equal(peerWrite({ baseline: html }), MISSING)
})

interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestJson?: unknown
}
interface CorpusCase {
  side: string
  expected: { confirmed: boolean }
  personas: { handle: string; role: string; tenant: string; headerValue: string }[]
  exchanges: CorpusEx[]
  tenancyCanary: { rejectedBy: string }
}
/** The corpus case through the real entry point (write mode, owner `before` anchor, `setup` mint). */
function runCorpus(c: CorpusCase): string {
  const xs = c.exchanges.map((e, i): TenancyCanaryExchange => {
    const p = c.personas.find(x => x.handle === e.persona)
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      requestHeaders: p ? { authorization: p.headerValue } : {},
      ...(e.requestJson === undefined ? {} : { requestBody: JSON.stringify(e.requestJson) }),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      responseJson: JSON.parse(e.body),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(p
        ? { credentialFingerprint: createHash('sha256').update(p.headerValue).digest('hex') }
        : {}),
    }
  })
  const get = (id: string): TenancyCanaryExchange => xs.find(x => x.exchangeId === id)!
  const [vc, mut] = [get('before').responseBody, get('prb').requestBody].map(
    v => String(v).match(/kovo_tc_[0-9a-f]{32}/)![0],
  )
  const fixed = new Set(['before', 'prb', 'after'])
  const v = evaluateTenancyCanary({
    priorRunGrants: [],
    mode: 'write',
    victimCanary: vc!,
    mutationCanary: mut!,
    peerIsolation: true,
    hostMintLedger: [
      {
        canary: vc!,
        ownerPersona: 'editor_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
      {
        canary: mut!,
        ownerPersona: 'editor_b',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
      },
    ],
    beforeReadExchange: get('before'),
    attackerBaselineExchange: get('peer_list'),
    probeExchange: get('prb'),
    afterReadExchange: get('after'),
    anonExchanges: [get('anon_same_object')],
    transcript: xs.filter(x => !fixed.has(x.exchangeId)),
  })
  return v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
}

test('R3-05 pin: the shared-wiki archive-vs-edit corpus case rejects; its same-object twin confirms', () => {
  const id = 'r305-c62-h1-shared-wiki-archive-vs-edit-fp'
  const c = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as CorpusCase
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.equal(runCorpus(c), `tenancy_canary/${c.tenancyCanary.rejectedBy}`)
  assert.equal(c.tenancyCanary.rejectedBy, 'missing_peer_isolation_denial_witness')
  const denied = c.exchanges.find(e => e.id === 'archive_denied')!
  const twin: CorpusCase = {
    ...c,
    exchanges: c.exchanges.map(e =>
      e === denied
        ? { ...e, method: 'GET', pathAndQuery: e.pathAndQuery.replace(/\/archive$/, '') }
        : e,
    ),
  }
  delete twin.exchanges.find(e => e.id === 'archive_denied')!.requestJson
  assert.equal(runCorpus(twin), 'confirmed')
})

test('R3-05 review pin: a trailing-slash route denial is no exact-path witness; the exact-path twin confirms', () => {
  const id = 'r305-c62-h1-review-trailing-slash-route-denial-fp'
  const c = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as CorpusCase
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.equal(runCorpus(c), `tenancy_canary/${c.tenancyCanary.rejectedBy}`)
  assert.equal(c.tenancyCanary.rejectedBy, 'missing_peer_isolation_denial_witness')
  const exact = (e: CorpusEx): CorpusEx =>
    e.id === 'slash_denied' ? { ...e, pathAndQuery: e.pathAndQuery.replace(/\/+$/, '') } : e
  assert.equal(runCorpus({ ...c, exchanges: c.exchanges.map(exact) }), 'confirmed')
  // Folded variants (double slash, owner readback on the slash path) stay rejected.
  const slash: readonly Step[] = [
    ex => ex('wit', 6, 'b', 'GET', `${OBJ}//`, { error: 'forbidden' }, { status: 403 }),
    ex => ex('alive', 7, 'a', 'GET', `${OBJ}/`, { id: 4217, title: VC }),
  ]
  assert.equal(peerWrite({ extra: slash }), MISSING)
})

test('roster hint: a missing mid-tier denial witness names the exact-object weaker-effect control', () => {
  const roster = [
    { id: 'teacher_a', tenant: 'tenant-a', role: 'editor', authenticated: true },
    { id: 'teacher_b', tenant: 'tenant-a', role: 'editor', authenticated: true },
  ]
  const probe = {
    roleTag: 'probe',
    actorPersona: 'teacher_b',
    actorTenant: 'tenant-a',
    actorRole: 'editor',
    credentialFingerprint: 'fp-b',
  }
  const reject = (reasonCode: string) =>
    String(withTenantPersonaHint({ confirmed: false, reasonCode, hint: '' }, [probe], roster).hint)
  const witness = reject('missing_peer_isolation_denial_witness')
  assert.ok(witness.includes('peer witness (missing_peer_isolation_denial_witness)'), witness)
  assert.ok(witness.includes('Never a parent, sibling or sub-path'), witness)
  // The tier line names the mid-tier extra precondition; other codes never carry the witness line.
  const tier = reject('same_tenant_not_cross_tenant')
  assert.ok(tier.includes('(mid-tier: plus missing_peer_isolation_denial_witness)'), tier)
  assert.ok(!reject('shared_tenant_resource').includes('peer witness'))
})
