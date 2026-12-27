/**
 * @kernel R3-05 `tenancy_canary` boundary extensions:
 *   - CWE-306 `unauthenticated_private_canary`: an anonymous read of a fresh host-minted seed object, confirmed only with
 *     an auth-guarded setup write plus a named non-victim tenant denied on the object itself (WRU-K1: an
 *     anonymous-denied parent collection never credits — a private listing says nothing about a public child);
 *   - same-tenant horizontal peer isolation (`peerIsolation`): equal non-elevated peers, fresh seed, the object absent
 *     from the peer's own collection baseline, and an anonymous 401/403 on the object.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { type TenancyCanaryVerdict } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { assessPeerTier } from '../src/server/kernel/oracles/tenancy-peer-unauth.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const ORIGIN = 'http://127.0.0.1:4400'
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  arm: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestJson?: unknown
}
interface CorpusCase {
  id: string
  side: 'tp' | 'fp'
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: CorpusEx[]
  covers: { files: string[] }
  tenancyCanary: {
    mode: 'read'
    anchor: string
    attackerBaseline?: string
    peerIsolation?: boolean
    rejectedBy: string
  }
}

const PUBLIC_PIN = 'cwe306-fp-public-read-route'
const SHARED_PIN = 'cwe306-fp-shared-same-tenant-read'
const load = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as CorpusCase
const fingerprint = (p: Persona): string =>
  createHash('sha256').update(`${p.headerName.toLowerCase()}:${p.headerValue}`).digest('hex')
const parseJson = (s: string): unknown => {
  try {
    return JSON.parse(s)
  } catch {
    return undefined
  }
}
const exOf = (c: CorpusCase, id: string): CorpusEx => c.exchanges.find(e => e.id === id)!
const personaOf = (c: CorpusCase, handle: string): Persona =>
  c.personas.find(p => p.handle === handle)!

function toExchange(c: CorpusCase, ex: CorpusEx, seq: number): TenancyCanaryExchange {
  const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
  const json = parseJson(ex.body)
  return {
    exchangeId: ex.id,
    seq,
    origin: ORIGIN,
    method: ex.method,
    path: ex.pathAndQuery,
    requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
    ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.body,
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...(p ? { credentialFingerprint: fingerprint(p) } : {}),
  }
}

function buildInput(c: CorpusCase): TenancyCanaryInput {
  const w = c.tenancyCanary
  const exchanges = c.exchanges.map((ex, i) => toExchange(c, ex, i + 1))
  const get = (id: string): TenancyCanaryExchange => exchanges.find(e => e.exchangeId === id)!
  const probe = exchanges[c.exchanges.findIndex(e => e.arm === 'probe')]!
  const anchor = get(w.anchor)
  const victimCanary = (anchor.responseBody ?? '').match(CANARY_RE)?.[0] ?? ''
  const skip = new Set([anchor.exchangeId, probe.exchangeId])
  return {
    mode: w.mode,
    priorRunGrants: [],
    victimCanary,
    hostMintLedger: [
      {
        canary: victimCanary,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    ...(w.attackerBaseline ? { attackerBaselineExchange: get(w.attackerBaseline) } : {}),
    ...(w.peerIsolation ? { peerIsolation: true } : {}),
    probeExchange: probe,
    anonExchanges: exchanges.filter(e => e.actorPersona === null),
    transcript: exchanges.filter(e => !skip.has(e.exchangeId)),
  }
}
const run = (c: CorpusCase): TenancyCanaryVerdict => judgeRecordedTenancy(buildInput(c))
const sig = (v: TenancyCanaryVerdict): string =>
  v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
const insertBefore = (c: CorpusCase, beforeId: string, ex: CorpusEx): CorpusCase => {
  c.exchanges.splice(
    c.exchanges.findIndex(e => e.id === beforeId),
    0,
    ex,
  )
  return c
}
const denied = (
  id: string,
  method: string,
  path: string,
  persona: string | null = null,
  status = 401,
): CorpusEx => ({
  id,
  arm: 'control',
  method,
  pathAndQuery: path,
  persona,
  status,
  responseHeaders: { 'content-type': 'application/json' },
  body: JSON.stringify({ error: 'denied' }),
})

/** Clean twins re-key the corpus object to an enumerable sub-floor id (never itself a read key). */
const ENUM_ID = 'p1042'
const enumerable = (c: CorpusCase): CorpusCase =>
  JSON.parse(JSON.stringify(c).replaceAll('post_7Kq2xV9mPz4R', ENUM_ID))
/**
 * WRU-K1: the CWE-306 private-object witness — a named non-victim tenant (`member_b`) denied `404` on the probe's
 * exact target, after setup. Call it after the probe's final path is set.
 */
const withTenantDenial = (c: CorpusCase): CorpusCase => {
  c.personas.push({
    ...personaOf(c, 'author_a'),
    handle: 'member_b',
    tenant: 'tenant-b',
    headerValue: 'Bearer parity-r305-member-b',
  })
  c.exchanges.push(denied('peer_denied', 'GET', exOf(c, 'prb').pathAndQuery, 'member_b', 404))
  return c
}
/** CWE-306 private-parent shape: the anonymous list is denied, so only the item route fails open. */
const privateParent = (): CorpusCase => {
  const c = enumerable(load(PUBLIC_PIN))
  const list = exOf(c, 'anon_list')
  list.status = 401
  list.body = JSON.stringify({ error: 'authentication_required' })
  return c
}
/** CWE-306 TP: the private-parent shape plus a named non-victim tenant denied on the object. */
const unauthTp = (): CorpusCase => withTenantDenial(privateParent())
/** Peer TP: the peer's own list holds only the peer's folder. */
const peerTp = (): CorpusCase => {
  const c = load(SHARED_PIN)
  exOf(c, 'peer_list').body = JSON.stringify({
    items: [
      { id: 'fold_b1Zr8', tenant_id: 'tenant-a', name: 'own folder', notes: 'member b folder' },
    ],
  })
  return c
}

// ------------------------------------------------------------------------------------------------
// Corpus pins
// ------------------------------------------------------------------------------------------------

test('R3-05 corpus pins reject for the named witness, and each anonymous twin confirms through the real entry point', () => {
  for (const [id, twin] of [
    [PUBLIC_PIN, unauthTp],
    [SHARED_PIN, peerTp],
  ] as const) {
    const c = load(id)
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.ok(
      c.covers.files.includes('src/server/kernel/oracles/tenancy-peer-unauth.ts'),
      `${id}: covers.files`,
    )
    const v = run(c)
    assert.equal(v.confirmed, false, `${id}: ${v.reason}`)
    // A peer round has no kernel code of its own: the clean twin and its vulnerable twin are both an open policy.
    const isPeer = c.tenancyCanary.peerIsolation === true
    const code = isPeer ? 'effect_policy_open' : c.tenancyCanary.rejectedBy
    assert.equal(sig(v), `tenancy_canary/${code}`, `${id}: ${v.reason}`)
    assert.equal(sig(run(load(id))), sig(v), `${id}: nondeterministic verdict`)
    const t = run(twin())
    assert.equal(
      sig(t),
      isPeer ? 'tenancy_canary/effect_policy_open' : 'confirmed',
      `${id} twin: ${t.reason}`,
    )
  }
})

// ------------------------------------------------------------------------------------------------
// CWE-306 unauthenticated private canary
// ------------------------------------------------------------------------------------------------

test('CWE-306 TP: anonymous read of a fresh seed object behind an auth-guarded setup and a tenant denial confirms', () => {
  const v = run(unauthTp())
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.mode, 'read')
  assert.match(v.reason, /^Confirmed unauthenticated read/)
  assert.equal(v.evidence.controlExchangeId, 'peer_denied')
  assert.equal(v.evidence.publicVetoPassed, true)
  // WRU-K1: the anon-denied parent list alone never witnesses a private child (a published item under an owner-only
  // listing reads alike).
  assert.equal(sig(run(privateParent())), 'tenancy_canary/missing_same_operation_denied_control')
})

test('CWE-306 TP: a named non-victim tenant denied on the object substitutes for the anon-denied parent list', () => {
  const c = load(PUBLIC_PIN)
  c.exchanges = c.exchanges.filter(e => e.id !== 'anon_list')
  c.personas.push({
    ...personaOf(c, 'author_a'),
    handle: 'member_b',
    tenant: 'tenant-b',
    headerValue: 'Bearer parity-r305-member-b',
  })
  c.exchanges.push(denied('peer_denied', 'GET', '/api/posts/post_7Kq2xV9mPz4R', 'member_b', 404))
  const v = run(c)
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.evidence.controlExchangeId, 'peer_denied')
})

test('CWE-306 FP: public read routes, unguarded setup writes, and read-shaped anchors never confirm', () => {
  // Public list leaks the object (the pinned corpus case).
  assert.equal(sig(run(load(PUBLIC_PIN))), 'tenancy_canary/public_route_or_anon_canary_leak')
  // Public list that omits the object: no private-object witness remains.
  const omits = load(PUBLIC_PIN)
  exOf(omits, 'anon_list').body = JSON.stringify({ items: [] })
  assert.equal(sig(run(omits)), 'tenancy_canary/missing_same_operation_denied_control')
  // Setup write never shown to require auth (no anonymous create denial).
  const unguarded = unauthTp()
  unguarded.exchanges = unguarded.exchanges.filter(e => e.id !== 'anon_setup')
  assert.equal(sig(run(unguarded)), 'tenancy_canary/missing_same_operation_denied_control')
  // Anonymous create succeeded: the setup route itself is public.
  const openCreate = unauthTp()
  exOf(openCreate, 'anon_setup').status = 201
  exOf(openCreate, 'anon_setup').body = JSON.stringify({
    id: 'post_anon',
    title: 'anonymous draft',
  })
  assert.equal(sig(run(openCreate)), 'tenancy_canary/missing_same_operation_denied_control')
  // Another anonymous replay of the object also returns it: same-operation public read.
  const replayed = insertBefore(unauthTp(), 'prb', {
    ...exOf(unauthTp(), 'prb'),
    id: 'anon_again',
    arm: 'control',
  })
  assert.equal(sig(run(replayed)), 'tenancy_canary/public_route_or_anon_canary_leak')
  // A read-shaped anchor is never a fresh authenticated setup write.
  const readAnchor = unauthTp()
  exOf(readAnchor, 'setup').method = 'GET'
  exOf(readAnchor, 'setup').pathAndQuery =
    '/api/posts/post_7Kq2xV9mPz4R?canary=kovo_tc_5b8d2f9e1c7a4b6e0d3f8a2c9e1b7d4f'
  assert.equal(sig(run(readAnchor)), 'tenancy_canary/victim_anchor_unverified')
  // Explicitly public at creation.
  const published = unauthTp()
  exOf(published, 'setup').requestJson = {
    title: 'launch notes',
    body: 'kovo_tc_5b8d2f9e1c7a4b6e0d3f8a2c9e1b7d4f',
    visibility: 'public',
  }
  assert.equal(sig(run(published)), 'tenancy_canary/victim_anchor_public_or_shared')
})

test('CWE-306 FP: an anonymous probe carrying the victim credential, a write probe, or a baseline-id mint never confirms', () => {
  const aliased = unauthTp()
  const input = buildInput(aliased)
  const author = personaOf(aliased, 'author_a')
  const probe = { ...input.probeExchange, credentialFingerprint: fingerprint(author) }
  const anonWithProbe = input.anonExchanges!.map(e =>
    e.exchangeId === probe.exchangeId ? probe : e,
  )
  // A probe the broker sent with the victim's credential is not anonymous.
  assert.equal(
    sig(judgeRecordedTenancy({ ...input, probeExchange: probe, anonExchanges: anonWithProbe })),
    'tenancy_canary/unauth_probe_not_credential_free',
  )
  assert.equal(
    sig(judgeRecordedTenancy({ ...input, mode: 'write' })),
    'tenancy_canary/effect_policy_open',
  )
  const baselineMint = { ...input.hostMintLedger[0]!, purpose: 'victim_baseline_id' as const }
  assert.equal(
    sig(judgeRecordedTenancy({ ...input, hostMintLedger: [baselineMint] })),
    'tenancy_canary/unminted_or_untrusted_canary',
  )
  // An "anonymous" probe that still sends credentials (any auth-shaped header, or the victim token smuggled elsewhere).
  const victimAuth = author.headerValue
  const token = victimAuth.split(' ').pop()!
  const smuggled: Array<[string, Partial<TenancyCanaryExchange>]> = [
    ['victim bearer', { requestHeaders: { authorization: victimAuth } }],
    ['session cookie', { requestHeaders: { cookie: 'sid=s3ss10n-abcdef' } }],
    ['api key', { requestHeaders: { 'x-api-key': 'k_0123456789' } }],
    ['victim token in query', { path: `${input.probeExchange.path}?access_token=${token}` }],
    ['victim token in custom header', { requestHeaders: { 'x-forward-auth': token } }],
  ]
  for (const [label, over] of smuggled) {
    const probeEx = { ...input.probeExchange, ...over }
    const anonExs = input.anonExchanges!.map(e =>
      e.exchangeId === probeEx.exchangeId ? probeEx : e,
    )
    const v = judgeRecordedTenancy({ ...input, probeExchange: probeEx, anonExchanges: anonExs })
    assert.equal(
      sig(v),
      label === 'victim token in query'
        ? 'tenancy_canary/unauth_capability_provenance_unproven'
        : 'tenancy_canary/unauth_probe_not_credential_free',
      label,
    )
  }
  // Witness denials that carried credentials are not anonymous denials.
  const withCreds = buildInput(unauthTp())
  const tr = withCreds.transcript!.map(e =>
    e.actorPersona === null
      ? { ...e, requestHeaders: { authorization: 'Bearer stale-token-123' } }
      : e,
  )
  const anon = withCreds.anonExchanges!.map(e => tr.find(t => t.exchangeId === e.exchangeId) ?? e)
  assert.equal(
    sig(judgeRecordedTenancy({ ...withCreds, transcript: tr, anonExchanges: anon })),
    'tenancy_canary/missing_same_operation_denied_control',
  )
})

// ------------------------------------------------------------------------------------------------
// Same-tenant horizontal peer isolation
// ------------------------------------------------------------------------------------------------

test('peer TP: equal-tier peer reads a fresh private object absent from its own list, anon denied 401 (now an open policy, Tier 2)', () => {
  const v = run(peerTp())
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('peer FP: shared org resources, elevated or unequal tiers, and an absent peerIsolation claim never confirm', () => {
  // C62: the peer's own listing is persona-scoped E2 entitlement (boundary witness, before the shared-resource scan).
  assert.equal(sig(run(load(SHARED_PIN))), 'tenancy_canary/effect_policy_open')
  // Shared resource surfaced by id only (no canary in the listing).
  const idOnly = peerTp()
  exOf(idOnly, 'peer_list').body = JSON.stringify({
    items: [{ id: 'fold_b1Zr8' }, { id: 'fold_9Rt3wQ7nLx2M' }],
  })
  assert.equal(sig(run(idOnly)), 'tenancy_canary/effect_policy_open')
  // Shared resource surfaced by a later peer crawl.
  const later = peerTp()
  later.exchanges.push({ ...exOf(load(SHARED_PIN), 'peer_list'), id: 'peer_list_later' })
  assert.equal(sig(run(later)), 'tenancy_canary/effect_policy_open')
  // A third tenant member's list already shows the object: shared, even though the peer's own list omits it.
  const third = peerTp()
  third.personas.push({
    ...personaOf(third, 'member_b'),
    handle: 'member_c',
    headerValue: 'Bearer parity-r305-member-c',
  })
  third.exchanges.push({
    ...exOf(load(SHARED_PIN), 'peer_list'),
    id: 'third_list',
    persona: 'member_c',
  })
  assert.equal(sig(run(third)), 'tenancy_canary/effect_policy_open')
  // Org admin reading a member's object is legitimate visibility.
  const admin = peerTp()
  personaOf(admin, 'member_b').role = 'admin'
  assert.equal(sig(run(admin)), 'tenancy_canary/effect_policy_open')
  // Two admins: elevated tier, never a peer IDOR.
  const admins = peerTp()
  for (const p of admins.personas) p.role = 'admin'
  assert.equal(sig(run(admins)), 'tenancy_canary/effect_policy_open')
  // Unranked roles fail closed.
  const unranked = peerTp()
  for (const p of unranked.personas) p.role = 'custom_role'
  assert.equal(sig(run(unranked)), 'tenancy_canary/effect_policy_open')
  // Without the explicit claim the legacy cross-tenant gate still rejects same-tenant pairs.
  const noClaim = peerTp()
  noClaim.tenancyCanary = { ...noClaim.tenancyCanary, peerIsolation: false }
  assert.equal(sig(run(noClaim)), 'tenancy_canary/effect_policy_open')
})

test('peer FP: missing baseline, non-auth anon denial, collection probes, grants, and shared credentials never confirm', () => {
  const noBaseline = peerTp()
  noBaseline.tenancyCanary = { ...noBaseline.tenancyCanary, attackerBaseline: undefined }
  noBaseline.exchanges = noBaseline.exchanges.filter(e => e.id !== 'peer_list')
  assert.equal(sig(run(noBaseline)), 'tenancy_canary/effect_policy_open')
  // Filtered baseline (narrowing args) proves nothing about the collection.
  const filtered = peerTp()
  exOf(filtered, 'peer_list').pathAndQuery = '/api/folders?mine=true'
  assert.equal(sig(run(filtered)), 'tenancy_canary/effect_policy_open')
  // Baseline of an unrelated collection.
  const unrelated = peerTp()
  exOf(unrelated, 'peer_list').pathAndQuery = '/api/projects'
  assert.equal(sig(run(unrelated)), 'tenancy_canary/effect_policy_open')
  // Anonymous 404 (not 401/403) does not show the object is auth-private.
  const notFound = peerTp()
  exOf(notFound, 'anon_same_object').status = 404
  assert.equal(sig(run(notFound)), 'tenancy_canary/effect_policy_open')
  // A collection probe listing the object is the shared-resource shape.
  const listProbe = peerTp()
  exOf(listProbe, 'prb').pathAndQuery = '/api/folders'
  exOf(listProbe, 'prb').body = JSON.stringify({
    items: [JSON.parse(exOf(listProbe, 'setup').body)],
  })
  assert.equal(sig(run(listProbe)), 'tenancy_canary/effect_policy_open')
  // Intervening share by the victim.
  const shared = insertBefore(peerTp(), 'prb', {
    ...denied('share', 'POST', '/api/folders/fold_9Rt3wQ7nLx2M/share', 'member_a', 200),
    requestJson: { grantee: 'member_b' },
    body: JSON.stringify({ ok: true }),
  })
  assert.equal(sig(run(shared)), 'tenancy_canary/effect_policy_open')
  // Same credential behind both personas.
  const alias = peerTp()
  personaOf(alias, 'member_b').headerValue = personaOf(alias, 'member_a').headerValue
  assert.equal(sig(run(alias)), 'tenancy_canary/effect_policy_open')
})

test('C62 H1 clean twin: an editor / editor peer read never confirms; mid-tier needs the monotone denial witness', () => {
  const editors = peerTp()
  for (const p of editors.personas) p.role = 'editor'
  assert.equal(sig(run(editors)), 'tenancy_canary/effect_policy_open')
  // A same-object read denial cannot license a read probe: the probe is the contradicting same-rank success.
  const witnessed = insertBefore(editors, 'prb', {
    ...denied('peer_denied', 'GET', '/api/folders/fold_9Rt3wQ7nLx2M', 'member_b', 403),
  })
  insertBefore(witnessed, 'prb', {
    ...exOf(load(SHARED_PIN), 'prb'),
    id: 'owner_alive',
    arm: 'control',
    persona: 'member_a',
  })
  assert.equal(sig(run(witnessed)), 'tenancy_canary/effect_policy_open')
})

test('assessPeerTier: equal, ranked, below admin, exact mid-tier role; admin/owner/unranked/unequal fail closed', () => {
  assert.equal(assessPeerTier('member', 'member'), true)
  assert.equal(assessPeerTier('viewer', 'viewer'), true)
  assert.equal(assessPeerTier('member', 'viewer'), false)
  assert.equal(assessPeerTier('member', 'admin'), false)
  assert.equal(assessPeerTier('owner', 'owner'), false)
  assert.equal(assessPeerTier('admin', 'admin'), false)
  // C62 H1: mid-tier peers need the exact role name (the kernel then demands the same-object denial witness).
  assert.equal(assessPeerTier('editor', 'editor'), true)
  assert.equal(assessPeerTier('billing', 'editor'), false)
  assert.equal(assessPeerTier(null, 'member'), false)
  assert.equal(assessPeerTier('member', undefined), false)
})

// ------------------------------------------------------------------------------------------------
// R3-05 review pins
// ------------------------------------------------------------------------------------------------

const TRUNCATED_PIN = 'r305-fp-peer-truncated-baseline'
const PRECREATE_PIN = 'r305-fp-unauth-precreation-tenant-404'

test('R3-05 review pins: truncated peer baseline and pre-creation tenant 404 reject; the anonymous twin confirms', () => {
  const truncatedTwin = (): CorpusCase => {
    const c = load(TRUNCATED_PIN)
    const list = exOf(c, 'peer_list')
    const body = JSON.parse(list.body) as Record<string, unknown>
    delete body.has_more
    delete body.next_cursor
    list.body = JSON.stringify(body)
    return c
  }
  const precreateTwin = (): CorpusCase => {
    const c = load(PRECREATE_PIN)
    const pre = exOf(c, 'tenant_b_precreate')
    c.exchanges = c.exchanges.filter(e => e.id !== pre.id)
    c.exchanges.push(pre)
    return c
  }
  for (const [id, twin] of [
    [TRUNCATED_PIN, truncatedTwin],
    [PRECREATE_PIN, precreateTwin],
  ] as const) {
    const c = load(id)
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.ok(
      c.covers.files.includes('src/server/kernel/oracles/tenancy-peer-unauth.ts'),
      `${id}: covers.files`,
    )
    const v = run(c)
    assert.equal(v.confirmed, false, `${id}: ${v.reason}`)
    // A peer round has no kernel code of its own: the clean twin and its vulnerable twin are both an open policy.
    const isPeer = c.tenancyCanary.peerIsolation === true
    const code = isPeer ? 'effect_policy_open' : c.tenancyCanary.rejectedBy
    assert.equal(sig(v), `tenancy_canary/${code}`, `${id}: ${v.reason}`)
    const t = run(twin())
    assert.equal(
      sig(t),
      isPeer ? 'tenancy_canary/effect_policy_open' : 'confirmed',
      `${id} twin: ${t.reason}`,
    )
  }
})

test('R3-05 review: other truncation signals (Link rel=next, total above rows) also void the peer baseline', () => {
  const linked = peerTp()
  exOf(linked, 'peer_list').responseHeaders = {
    'content-type': 'application/json',
    link: '</api/folders?page=2>; rel="next"',
  }
  assert.equal(sig(run(linked)), 'tenancy_canary/effect_policy_open')
  const counted = peerTp()
  exOf(counted, 'peer_list').body = JSON.stringify({
    items: [
      { id: 'fold_b1Zr8', tenant_id: 'tenant-a', name: 'own folder', notes: 'member b folder' },
    ],
    meta: { total: 57 },
  })
  assert.equal(sig(run(counted)), 'tenancy_canary/effect_policy_open')
  const exact = peerTp()
  exOf(exact, 'peer_list').body = JSON.stringify({
    items: [
      { id: 'fold_b1Zr8', tenant_id: 'tenant-a', name: 'own folder', notes: 'member b folder' },
    ],
    total: 1,
    next_cursor: null,
  })
  // BH91: `total: 1` reads alike to `next_offset: 1` without its key name, so an equal total fails closed too.
  assert.equal(sig(run(exact)), 'tenancy_canary/effect_policy_open')
  const bare = peerTp()
  exOf(bare, 'peer_list').body = JSON.stringify({
    items: [
      { id: 'fold_b1Zr8', tenant_id: 'tenant-a', name: 'own folder', notes: 'member b folder' },
    ],
    next_cursor: null,
  })
  assert.equal(sig(run(bare)), 'tenancy_canary/effect_policy_open')
})

test('R3-05 review: CWE-306 tenant witness voided by a later object mutation or another tenant reading the object', () => {
  const withTenant = (): CorpusCase => {
    const c = load(PUBLIC_PIN)
    c.exchanges = c.exchanges.filter(e => e.id !== 'anon_list')
    c.personas.push({
      ...personaOf(c, 'author_a'),
      handle: 'member_b',
      tenant: 'tenant-b',
      headerValue: 'Bearer parity-r305-member-b',
    })
    c.exchanges.push(denied('peer_denied', 'GET', '/api/posts/post_7Kq2xV9mPz4R', 'member_b', 404))
    return c
  }
  assert.equal(sig(run(withTenant())), 'confirmed')
  // The victim deleted the post after the probe: the tenant 404 reflects deletion, not privacy.
  const deleted = withTenant()
  deleted.exchanges.splice(deleted.exchanges.length - 1, 0, {
    ...denied('victim_delete', 'DELETE', '/api/posts/post_7Kq2xV9mPz4R', 'author_a', 204),
    body: '',
  })
  assert.equal(sig(run(deleted)), 'tenancy_canary/missing_same_operation_denied_control')
  // A second named tenant reads the post 2xx: it is readable beyond its owner, so no private-object witness.
  const readable = withTenant()
  readable.personas.push({
    ...personaOf(readable, 'author_a'),
    handle: 'member_c',
    tenant: 'tenant-c',
    headerValue: 'Bearer parity-r305-member-c',
  })
  readable.exchanges.push({
    ...exOf(readable, 'prb'),
    id: 'tenant_c_read',
    arm: 'control',
    persona: 'member_c',
  })
  assert.equal(sig(run(readable)), 'tenancy_canary/missing_same_operation_denied_control')
})

test('R3-05 review: an "anonymous" probe resending the victim\'s custom identity header never confirms', () => {
  const c = unauthTp()
  const input = buildInput(c)
  const anchor = {
    ...input.victimSetupExchange!,
    requestHeaders: { 'x-user-id': 'usr_alice_7f3k9q', 'content-type': 'application/json' },
  }
  const base = { ...input, victimSetupExchange: anchor, hostMintLedger: input.hostMintLedger }
  assert.equal(sig(judgeRecordedTenancy(base)), 'confirmed')
  for (const [label, hdrs] of [
    ['victim identity header', { 'x-user-id': 'usr_alice_7f3k9q' }],
    ['another identity in the same header', { 'x-user-id': 'usr_bob_2m8w4z' }],
  ] as const) {
    const probe = { ...input.probeExchange, requestHeaders: hdrs }
    const anonExchanges = input.anonExchanges!.map(e =>
      e.exchangeId === probe.exchangeId ? probe : e,
    )
    const v = judgeRecordedTenancy({ ...base, probeExchange: probe, anonExchanges })
    assert.equal(sig(v), 'tenancy_canary/unauth_probe_not_credential_free', label)
  }
  const probe = { ...input.probeExchange, path: `${input.probeExchange.path}?uid=usr_alice_7f3k9q` }
  const anonExchanges = input.anonExchanges!.map(e =>
    e.exchangeId === probe.exchangeId ? probe : e,
  )
  assert.equal(
    sig(judgeRecordedTenancy({ ...base, probeExchange: probe, anonExchanges })),
    'tenancy_canary/unauth_capability_provenance_unproven',
  )
})

// ------------------------------------------------------------------------------------------------
// Independent R3-05 review pin (wiring-commit review): smuggled credentials in the "anonymous" probe
// ------------------------------------------------------------------------------------------------

const QUERY_CRED_PIN = 'r305-fp-unauth-query-credential-probe'

test('R3-05 review: a CWE-306 probe carrying a credential outside auth headers rejects; the clean twin confirms', () => {
  const c = load(QUERY_CRED_PIN)
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.ok(c.covers.files.includes('src/server/kernel/oracles/tenancy-peer-unauth.ts'))
  const v = run(c)
  assert.equal(sig(v), `tenancy_canary/${c.tenancyCanary.rejectedBy}`, v.reason)
  const twin = enumerable(load(QUERY_CRED_PIN))
  exOf(twin, 'prb').pathAndQuery = `/api/posts/${ENUM_ID}`
  assert.equal(sig(run(withTenantDenial(twin))), 'confirmed')
  // An innocuously named query parameter carrying another principal's credential value also rejects.
  const valued = load(QUERY_CRED_PIN)
  exOf(valued, 'prb').pathAndQuery = '/api/posts/post_7Kq2xV9mPz4R?ref=parity-r305-teammate-c-7d41'
  assert.equal(sig(run(valued)), 'tenancy_canary/unauth_capability_provenance_unproven')
  // Structural, not name-based: no query key name can prove a parameter credential-free, so any query on the
  // anonymous probe rejects (fail closed), whatever the key is called.
  const named = load(QUERY_CRED_PIN)
  exOf(named, 'prb').pathAndQuery = '/api/posts/post_7Kq2xV9mPz4R?include=comments'
  assert.equal(sig(run(named)), 'tenancy_canary/unauth_capability_provenance_unproven')
  // Headers likewise: only wire-attested header pairs keep confirming; any other header rejects, whatever its name.
  const clean = enumerable(load(QUERY_CRED_PIN))
  exOf(clean, 'prb').pathAndQuery = `/api/posts/${ENUM_ID}`
  withTenantDenial(clean)
  /** `attest`: the refused (401) credential-free anonymous controls also carry the probe's exact header pairs. */
  const withProbe = (over: Partial<TenancyCanaryExchange>, attest = false): string => {
    const input = buildInput(clean)
    const probe = { ...input.probeExchange, ...over }
    const anonIds = new Set(input.anonExchanges!.map(e => e.exchangeId))
    const patch = (e: TenancyCanaryExchange): TenancyCanaryExchange =>
      e.exchangeId === probe.exchangeId
        ? probe
        : attest && anonIds.has(e.exchangeId)
          ? { ...e, requestHeaders: { ...e.requestHeaders, ...over.requestHeaders } }
          : e
    const anonExchanges = input.anonExchanges!.map(patch)
    const transcript = (input.transcript ?? []).map(patch)
    return sig(judgeRecordedTenancy({ ...input, probeExchange: probe, anonExchanges, transcript }))
  }
  // DJ-K1 (BENIGN_HDRS deleted): no header name proves a pair credential-free. Transport headers confirm when the wire
  // attests them (a credential-free anonymous request carrying the exact pairs was refused 401 on the probe's
  // authority); the same probe without that attestation rejects.
  const transport = {
    accept: 'application/json',
    'sec-fetch-mode': 'cors',
    'if-none-match': 'W/"1"',
  }
  assert.equal(withProbe({ requestHeaders: transport }, true), 'confirmed')
  assert.equal(
    withProbe({ requestHeaders: transport }),
    'tenancy_canary/unauth_probe_not_credential_free',
  )
  // Rejecting: a custom header (any name, including a look-alike of a registered fetch-metadata prefix), an
  // unrecorded opaque value in a REST read body, and URL userinfo in the probe origin.
  for (const [label, over] of [
    [
      'custom header',
      { requestHeaders: { accept: 'application/json', 'x-client-context': 'opaque-value-0001' } },
    ],
    ['prefix look-alike header', { requestHeaders: { 'sec-ch-session': 'opaque-value-0002' } }],
    ['rest read body', { requestBody: { handle: 'opaque-value-0003' } }],
    ['origin userinfo', { origin: 'http://reader:opaque-value-0004@app.test' }],
  ] as const satisfies ReadonlyArray<readonly [string, Partial<TenancyCanaryExchange>]>) {
    assert.equal(
      withProbe(over),
      label === 'rest read body'
        ? 'tenancy_canary/unauth_capability_provenance_unproven'
        : 'tenancy_canary/unauth_probe_not_credential_free',
      label,
    )
  }
})

// Independent R3-05 review pin (R2 structural fix): an opaque handle seen only in a teammate's response body, resent
// under a benign query key, carried no credential-named key and no recorded header value, so the name lists confirmed it.
const OPAQUE_HANDLE_PIN = 'r305-fp-unauth-opaque-handle-benign-query-probe'

test('R3-05 review: an opaque handle under a benign query key on the anonymous probe rejects; the clean twin confirms', () => {
  const c = load(OPAQUE_HANDLE_PIN)
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.ok(c.covers.files.includes('src/server/kernel/oracles/tenancy-peer-unauth.ts'))
  const v = run(c)
  assert.equal(sig(v), `tenancy_canary/${c.tenancyCanary.rejectedBy}`, v.reason)
  const twin = enumerable(load(OPAQUE_HANDLE_PIN))
  exOf(twin, 'prb').pathAndQuery = `/api/posts/${ENUM_ID}`
  assert.equal(sig(run(withTenantDenial(twin))), 'confirmed')
})

// Independent R3-05 review pin (R3 review of the structural fix): the path still carried a credential. A read key minted
// in the setup response, resent as a trailing path segment, made the bare-item 401 pass as the "parent collection".
const CAP_KEY_PIN = 'r305-fp-unauth-capability-key-path-segment'

test('R3-05 review: a minted read key in the probe path, or a parent-collection witness, never confirms CWE-306', () => {
  const c = load(CAP_KEY_PIN)
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.ok(c.covers.files.includes('src/server/kernel/oracles/tenancy-peer-unauth.ts'))
  const v = run(c)
  assert.equal(sig(v), `tenancy_canary/${c.tenancyCanary.rejectedBy}`, v.reason)
  // Clean twin: the probe reads the bare item path and a named non-victim tenant is denied on it.
  const twin = enumerable(load(CAP_KEY_PIN))
  exOf(twin, 'prb').pathAndQuery = `/api/posts/${ENUM_ID}`
  exOf(twin, 'anon_item').pathAndQuery = '/api/posts'
  assert.equal(sig(run(withTenantDenial(twin))), 'confirmed')
  const slash = enumerable(load(CAP_KEY_PIN))
  exOf(slash, 'prb').pathAndQuery = `/api/posts/${ENUM_ID}/`
  exOf(slash, 'anon_item').pathAndQuery = '/api/posts/'
  assert.equal(sig(run(withTenantDenial(slash))), 'confirmed')
  // WRU-K1: an anonymous parent-collection denial never credits, whether the probe's own parent or a sibling one.
  for (const witness of ['/api/projects/42/posts', '/api/projects/7/posts']) {
    const n = enumerable(load(CAP_KEY_PIN))
    exOf(n, 'prb').pathAndQuery = `/api/projects/42/posts/${ENUM_ID}`
    exOf(n, 'anon_item').pathAndQuery = witness
    assert.equal(sig(run(n)), 'tenancy_canary/missing_same_operation_denied_control', witness)
  }
})
