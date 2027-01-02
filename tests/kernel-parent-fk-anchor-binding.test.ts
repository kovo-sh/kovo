/**
 * C10V11-P1-PARENT-FK-ANCHOR-BINDING @kernel: `tenancy_canary` read-mode `victimId` binding of a parent / ancestor FK
 * the victim server-minted EARLIER in the same proof round. The victim creates parent `P`, then child `C` inside `P`
 * (the child-create anchor sends `P`); a cross-tenant probe addressing `P` binds `P` only when: an earlier authenticated
 * 2xx non-read of the anchor's own persona + tenant minted `P` on first sight, no non-victim / anonymous / prior-run
 * exchange was ever served `P`, and every id-shaped probe target is `P` or issued to the victim tenant before the probe.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4411'
const CANARY = 'kovo_tc_3e8b1d6f0a2c4e7b9d1f3a5c7e9b2d4f'
const P = 'c3f1a9e2-5b7d-4e8a-9c1f-2d4b6e8a0c13'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer parent-a' }
const OWNER2 = { persona: 'owner_c', tenant: 'tenant-a', role: 'owner', auth: 'Bearer parent-c' }
const MEMBER = { persona: 'member_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer parent-b' }
type Actor = typeof OWNER | null

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  req?: unknown,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { ...JSON_HDR, ...(actor ? { authorization: actor.auth } : {}) },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req) }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

/** Victim parent create: the server mints `P` (the request never sends it). */
const parentCreate = (seq: number, actor: Actor = OWNER, req: unknown = { name: 'Weekend' }) =>
  ex('parent', seq, actor, 'POST', '/api/lists', 201, { id: P, name: 'Weekend' }, req)
/** Victim child create inside `P`: the anchor sends `P` and echoes the canary in the child record + its `list_id` FK. */
const childCreate = (seq: number) =>
  ex(
    'setup',
    seq,
    OWNER,
    'POST',
    `/api/lists/${P}/items`,
    201,
    { id: 41, list_id: P, notes: CANARY },
    { notes: CANARY },
  )
const probeBody = { id: 41, list_id: P, notes: CANARY }

interface Shape {
  readonly before: readonly TenancyCanaryExchange[]
  readonly setup?: TenancyCanaryExchange
  readonly probePath?: string
  readonly probeBody?: unknown
  readonly extra?: readonly TenancyCanaryExchange[]
  readonly priorRunGrants?: readonly TenancyCanaryExchange[]
}
function readInput(s: Shape): TenancyCanaryInput {
  const n = s.before.length
  const setup = s.setup ?? childCreate(n + 1)
  const extra = (s.extra ?? []).map((x, i) => ({ ...x, seq: n + 2 + i }))
  const at = n + 2 + extra.length
  const path = s.probePath ?? `/api/lists/${P}`
  const probe = ex('prb', at, MEMBER, 'GET', path, 200, s.probeBody ?? probeBody)
  const anon = ex('anon', at + 1, null, 'GET', path, 401, { error: 'unauthorized' })
  return {
    priorRunGrants: s.priorRunGrants ?? [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [...s.before, ...extra, anon],
  }
}
const verdict = (s: Shape) => judgeRecordedTenancy(readInput(s))
const assertRejected = (s: Shape): void => {
  const v = verdict(s)
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
}

/**
 * A GraphQL probe sending `query` to `/graphql`. The owner's own GraphQL session (an earlier read of its viewer) issued
 * the endpoint, since every probe value but P must be owner-issued; then the victim mints P and creates C inside it.
 * The TP and its paired FPs differ only in the probe document, so each FP rejects on its own unissued argument.
 */
function gqlProbeVerdict(query: string) {
  const gqlReq = { query }
  const viewer = { query: 'query { viewer { name } }' }
  const ownerGql = ex(
    'owner_gql',
    1,
    OWNER,
    'POST',
    '/graphql',
    200,
    { data: { viewer: { name: 'A' } } },
    viewer,
  )
  const prb = ex('prb', 4, MEMBER, 'POST', '/graphql', 200, { data: { list: probeBody } }, gqlReq)
  const anon = ex('anon', 5, null, 'POST', '/graphql', 401, { error: 'unauthorized' }, gqlReq)
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: childCreate(3),
    probeExchange: prb,
    anonExchanges: [anon],
    transcript: [ownerGql, parentCreate(2), anon],
  })
}

describe('tenancy_canary read: round-minted parent FK binding (C10V11-P1)', () => {
  it('TP: victim mints P, then C inside P; the probe addressing P binds P and confirms (now an open policy, Tier 2)', () => {
    const v = verdict({ before: [parentCreate(1)] })
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })

  it('an extra probe id issued to the victim tenant passes binding; the handle veto still runs', () => {
    const issue = ex('owner_tags', 2, OWNER, 'GET', '/api/tags', 200, { tag: 'tg5d8e1f3a' })
    const v = verdict({
      before: [parentCreate(1), issue],
      probePath: `/api/lists/${P}?tag=tg5d8e1f3a`,
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('FP (OB-B1): an owner read carrying P between the parent mint and the probe voids its clean custody', () => {
    const issue = ex('owner_tags', 2, OWNER, 'GET', `/api/lists/${P}/tags`, 200, {
      id: P,
      tag: 'tg5d8e1f3a',
    })
    assertRejected({
      before: [parentCreate(1), issue],
      probePath: `/api/lists/${P}?tag=tg5d8e1f3a`,
    })
  })

  it('FP: without the earlier parent mint (forged P) the inner id stays bound', () => {
    assertRejected({ before: [] })
  })

  it('FP: P was issued to the prober (a member_b response served it)', () => {
    const leak = ex('att_seen', 0, MEMBER, 'GET', '/api/shared', 200, { lists: [{ ref: P }] })
    assertRejected({ before: [parentCreate(1)], extra: [leak] })
  })

  it('FP: P served by an anonymous 2xx response (public)', () => {
    const pub = ex('anon_pub', 0, null, 'GET', '/api/public/lists', 200, { featured: P })
    assertRejected({ before: [parentCreate(1)], extra: [pub] })
  })

  it('FP: P sighted in a prior-run exchange', () => {
    const prior = ex('prior', 0, OWNER, 'GET', '/api/lists', 200, { latest: P })
    assertRejected({ before: [parentCreate(1)], priorRunGrants: [prior] })
  })

  it('FP: the probe carries an unissued foreign id beside P (unissuedProbeIds > 0)', () => {
    assertRejected({ before: [parentCreate(1)], probePath: `/api/lists/${P}?tag=zq8x7w6v5u` })
  })

  it('FP: the parent create sent P (client-chosen, never server-minted)', () => {
    assertRejected({ before: [parentCreate(1, OWNER, { id: P, name: 'Weekend' })] })
  })

  it('FP: P minted by another persona of the victim tenant (foreign custody)', () => {
    assertRejected({ before: [parentCreate(1, OWNER2)] })
  })

  it('FP: P minted by the prober tenant', () => {
    assertRejected({ before: [parentCreate(1, MEMBER)] })
  })

  it('FP: P minted by an anonymous (unattested) create', () => {
    assertRejected({ before: [parentCreate(1, null)] })
  })

  it('FP: the parent mint is placed after the child-create anchor', () => {
    const setup = childCreate(1)
    assertRejected({ before: [], setup, extra: [parentCreate(0)] })
  })
  it('FP: the anchor never addressed P (server-attached FK, not a create inside P) keeps the inner id', () => {
    const setup = ex(
      'setup',
      2,
      OWNER,
      'POST',
      '/api/items',
      201,
      { id: 41, list_id: P, notes: CANARY },
      { notes: CANARY },
    )
    assertRejected({ before: [parentCreate(1)], setup })
  })
})

describe('tenancy_canary read: round-minted parent as a containment-chain ancestor', () => {
  const nested = { id: P, name: 'Weekend', item: { id: 41, notes: CANARY } }
  const ancestorSetup = (seq: number) =>
    ex('setup', seq, OWNER, 'POST', `/api/lists/${P}/items`, 201, nested, { notes: CANARY })

  it('TP: the probe addressing the round-minted ancestor P binds it (now an open policy, Tier 2)', () => {
    const v = verdict({ before: [parentCreate(1)], setup: ancestorSetup(2), probeBody: nested })
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })

  it('FP: a round-minted ancestor P served to the prober never binds', () => {
    const leak = ex('att_seen', 0, MEMBER, 'GET', '/api/shared', 200, { lists: [{ ref: P }] })
    assertRejected({
      before: [parentCreate(1)],
      setup: ancestorSetup(2),
      probeBody: nested,
      extra: [leak],
    })
  })
})

describe('tenancy_canary read: R3-05 review hardening for round-minted parent FK binding', () => {
  it('FP: unrelated earlier victim POST that never returned P never mints forged P', () => {
    const ping = ex('ping', 1, OWNER, 'POST', '/api/ping', 200, { ok: true }, {})
    assertRejected({ before: [ping] })
  })

  it('FP: earlier POST returning a non-ID small integer never mints small-int ancestor', () => {
    const ping = ex('ping', 1, OWNER, 'POST', '/api/ping', 200, { version: 1 }, {})
    const nested1 = { id: 1, item: { id: 41, notes: CANARY } }
    const setup1 = ex('setup', 2, OWNER, 'POST', '/api/workspaces/1/items', 201, nested1, {
      notes: CANARY,
    })
    assertRejected({
      before: [ping],
      setup: setup1,
      probePath: '/api/workspaces/1',
      probeBody: nested1,
    })
  })

  it('TP: earlier POST returning small-int parent as its own entity id binds ancestor (now an open policy, Tier 2)', () => {
    const create1 = ex(
      'parent',
      1,
      OWNER,
      'POST',
      '/api/workspaces',
      201,
      { id: 42, name: 'W' },
      {},
    )
    const nested42 = { id: 42, item: { id: 41, notes: CANARY } }
    const setup42 = ex('setup', 2, OWNER, 'POST', '/api/workspaces/42/items', 201, nested42, {
      notes: CANARY,
    })
    const v = verdict({
      before: [create1],
      setup: setup42,
      probePath: '/api/workspaces/42',
      probeBody: nested42,
    })
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })

  it('FP: server-defaulted public/shared parent create response never binds', () => {
    const pubParent = ex(
      'parent',
      1,
      OWNER,
      'POST',
      '/api/lists',
      201,
      { id: P, name: 'Weekend', isPublic: true, visibility: 'public' },
      { name: 'Weekend' },
    )
    assertRejected({ before: [pubParent] })
  })

  it('FP: stale-generation parent create never binds', () => {
    const staleParent: TenancyCanaryExchange = {
      ...parentCreate(1),
      evidenceInvalid: 'stale_generation',
    }
    assertRejected({ before: [staleParent] })
  })

  it('FP: method-overridden parent POST never binds', () => {
    const overridden = ex(
      'parent',
      1,
      OWNER,
      'POST',
      '/api/lists?_method=GET',
      200,
      { id: P, name: 'Weekend' },
      {},
    )
    assertRejected({ before: [overridden] })
  })

  it('FP: second ? in probe query hides no unissued high-entropy id', () => {
    assertRejected({
      before: [parentCreate(1)],
      probePath: `/api/lists/${P}?a=1?tag=zq8x7w6v5u`,
    })
  })

  it('FP: percent-encoded probe path segment fails closed', () => {
    assertRejected({
      before: [parentCreate(1)],
      probePath: `/api/lists/${P}/%7a%71%38%78%37%77%36%76%35%75`,
    })
  })

  it('FP: leading-space padded unissued query id still rejects', () => {
    assertRejected({
      before: [parentCreate(1)],
      probePath: `/api/lists/${P}?tag=+zq8x7w6v5u`,
    })
  })

  it('FP: GraphQL inline unissued high-entropy argument fails closed', () => {
    const v = gqlProbeVerdict(`query { list(id: "${P}", tag: "zq8x7w6v5u") { id list_id notes } }`)
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('FP: intervening mutation targeting P between parent mint and anchor rejects (activate / uncertain 500 / prober subscribe)', () => {
    const activate = ex(
      'act',
      2,
      OWNER,
      'POST',
      `/api/lists/${P}/activate`,
      200,
      { id: P, name: 'Weekend', isPublic: true, visibility: 'public' },
      {},
    )
    assertRejected({ before: [parentCreate(1), activate] })
    const pub500 = ex(
      'pub500',
      2,
      OWNER,
      'POST',
      `/api/lists/${P}/publish`,
      500,
      { error: 'timeout' },
      {},
    )
    assertRejected({ before: [parentCreate(1), pub500] })
    const sub = ex(
      'sub',
      2,
      MEMBER,
      'POST',
      `/api/lists/${P}/subscribe`,
      200,
      { subscribed: true },
      {},
    )
    assertRejected({ before: [parentCreate(1), sub] })
  })

  it('FP: small-int ancestor rejects cross-collection mint and nested sub-object id collision', () => {
    const nested42 = { id: 42, item: { id: 41, notes: CANARY } }
    const setup42 = ex('setup', 2, OWNER, 'POST', '/api/workspaces/42/items', 201, nested42, {
      notes: CANARY,
    })
    const note42 = ex(
      'note',
      1,
      OWNER,
      'POST',
      '/api/notes',
      201,
      { id: 42, text: 'hello' },
      { text: 'hello' },
    )
    assertRejected({
      before: [note42],
      setup: setup42,
      probePath: '/api/workspaces/42',
      probeBody: nested42,
    })
    const nestedSub = ex(
      'ws',
      1,
      OWNER,
      'POST',
      '/api/workspaces',
      201,
      { id: 99, name: 'Mine', plan: { id: 42, name: 'team' } },
      { name: 'Mine' },
    )
    assertRejected({
      before: [nestedSub],
      setup: setup42,
      probePath: '/api/workspaces/42',
      probeBody: nested42,
    })
  })

  it('TP: wrapped small-int parent create on the same REST collection still confirms (now an open policy, Tier 2)', () => {
    const create42 = ex(
      'parent',
      1,
      OWNER,
      'POST',
      '/api/workspaces',
      201,
      { data: { id: 42, name: 'W' } },
      {},
    )
    const nested42 = { id: 42, item: { id: 41, notes: CANARY } }
    const setup42 = ex('setup', 2, OWNER, 'POST', '/api/workspaces/42/items', 201, nested42, {
      notes: CANARY,
    })
    const v = verdict({
      before: [create42],
      setup: setup42,
      probePath: '/api/workspaces/42',
      probeBody: nested42,
    })
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })

  it('FP: probe or readback response declaring P public/shared rejects even when create omitted visibility', () => {
    assertRejected({
      before: [parentCreate(1)],
      probeBody: { id: P, isPublic: true, visibility: 'public', item: probeBody },
    })
    const pubRead = ex('read_p', 2, OWNER, 'GET', `/api/lists/${P}`, 200, {
      id: P,
      name: 'Weekend',
      isPublic: true,
      visibility: 'public',
    })
    assertRejected({ before: [parentCreate(1), pubRead] })
  })

  it('FP: pre-mint HTML response already serving P voids first-sight mint proof', () => {
    const html: TenancyCanaryExchange = {
      exchangeId: 'html',
      seq: 1,
      origin: ORIGIN,
      method: 'GET',
      path: '/lists',
      requestHeaders: { authorization: OWNER.auth },
      status: 200,
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: `<a href="/lists/${P}">Shared</a>`,
      actorPersona: OWNER.persona,
      actorTenant: OWNER.tenant,
      actorRole: OWNER.role,
    }
    const sync = ex('sync', 2, OWNER, 'POST', '/api/lists/sync', 200, { id: P, name: 'Shared' }, {})
    assertRejected({ before: [html, sync] })
  })

  it('FP: matrix path param, delimited unissued query token, and digit-bearing unissued query key reject', () => {
    assertRejected({
      before: [parentCreate(1)],
      probePath: `/api/lists/${P}/view;tag=zq8x7w6v5u`,
    })
    assertRejected({
      before: [parentCreate(1)],
      probePath: `/api/lists/${P}?ids=zq8x7w6v5u,1`,
    })
    assertRejected({
      before: [parentCreate(1)],
      probePath: `/api/lists/${P}?zq8x7w6v5u=1`,
    })
  })

  it('TP: GraphQL probe with digit-bearing operation name and issued parent id still confirms (now an open policy, Tier 2)', () => {
    const v = gqlProbeVerdict(`query GetListV2 { list(id: "${P}") { id list_id notes } }`)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })

  it('FP (OB-R3): an unissued value in a nested inline input object, list, or boolean slot rejects', () => {
    for (const args of [
      `id: "${P}", filter: { tag: "zq8x7w6v5u" }`,
      `id: "${P}", tags: ["zq8x7w6v5u"]`,
      `id: "${P}", first: 7`,
    ]) {
      const v = gqlProbeVerdict(`query { list(${args}) { id list_id notes } }`)
      assert.equal(v.confirmed, false, args)
      assert.equal(v.rejectedBy, 'effect_policy_open', `${args}: ${v.reason}`)
    }
  })

  it('FP (OB-R3): a document hiding a value outside its lifted literals never lifts, so P stays embedded', () => {
    for (const doc of [
      // enum argument value, variable default, operation directive argument, variable-definition directive
      `query { list(id: "${P}", tag: ZQ8X7W6V5U) { id list_id notes } }`,
      `query Q($t: String = "zq8x7w6v5u") { list(id: "${P}", tag: $t) { id list_id notes } }`,
      `query Q @cached(key: "zq8x7w6v5u") { list(id: "${P}") { id list_id notes } }`,
      `query Q($t: String @scope(on: true)) { list(id: "${P}", tag: $t) { id list_id notes } }`,
      // a second spelling of P (comment, alias of a repeated argument path), a second operation, a description
      `query { list(id: "${P}") { id list_id notes } } # ${P}`,
      `query { list(id: "${P}") { id } other: list(id: "zq8x7w6v5u") { id } }`,
      `query A { list(id: "${P}") { id list_id notes } } query B { viewer { name } }`,
      `"zq8x7w6v5u" query { list(id: "${P}") { id list_id notes } }`,
    ]) {
      const v = gqlProbeVerdict(doc)
      assert.equal(v.confirmed, false, doc)
      assert.equal(v.rejectedBy, 'effect_policy_open', `${doc}: ${v.reason}`)
    }
  })

  it('FP: earlier create echoing a pre-existing high-entropy FK on another entity never mints P', () => {
    const otherCreate = ex(
      'note',
      1,
      OWNER,
      'POST',
      '/api/notes',
      201,
      { id: 'note_8f3a2c1d', list_id: P, text: 'hello' },
      { text: 'hello' },
    )
    assertRejected({ before: [otherCreate] })
    const postSearch = ex(
      'search',
      1,
      OWNER,
      'POST',
      '/api/lists/search',
      200,
      { items: [{ id: P, name: 'Shared Catalog' }] },
      { q: 'shared' },
    )
    assertRejected({ before: [postSearch] })
    const multiBranch = ex(
      'multi',
      1,
      OWNER,
      'POST',
      '/api/notes',
      201,
      { note: { id: 'note_8f3a2c1d' }, list: { id: P, name: 'Shared' } },
      { text: 'hello' },
    )
    assertRejected({ before: [multiBranch] })
  })

  it('FP: path-addressed or FK-keyed 2xx readback declaring P public/shared rejects even without own id key', () => {
    const settingsRead = ex('settings', 2, OWNER, 'GET', `/api/lists/${P}/settings`, 200, {
      isPublic: true,
      visibility: 'public',
    })
    assertRejected({ before: [parentCreate(1), settingsRead] })
    const fkRead = ex('fk_read', 2, OWNER, 'GET', `/api/lists/${P}`, 200, {
      list_id: P,
      isPublic: true,
      visibility: 'public',
    })
    assertRejected({ before: [parentCreate(1), fkRead] })
  })

  it('FP: percent-encoded or response-named pre-anchor mutation targeting P rejects', () => {
    const pctMut = ex(
      'pct_act',
      2,
      OWNER,
      'POST',
      `/api/lists/%63${P.slice(1)}/activate`,
      200,
      { ok: true },
      {},
    )
    assertRejected({ before: [parentCreate(1), pctMut] })
    const respMut = ex(
      'resp_act',
      2,
      OWNER,
      'POST',
      '/api/lists/activate-latest',
      200,
      { id: P, active: true },
      {},
    )
    assertRejected({ before: [parentCreate(1), respMut] })
  })

  it('FP: probe response with sibling item object declaring public/shared rejects', () => {
    assertRejected({
      before: [parentCreate(1)],
      probeBody: {
        list: { id: P, name: 'Weekend' },
        item: { id: 41, list_id: P, notes: CANARY, isPublic: true },
      },
    })
  })

  it('FP: GraphQL delimited unissued arg and REST JSON digit-bearing key reject', () => {
    const v = gqlProbeVerdict(
      `query { list(id: "${P}", ids: "zq8x7w6v5u,1") { id list_id notes } }`,
    )
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    const restKeyPrb = ex('prb', 3, MEMBER, 'POST', `/api/lists/${P}`, 200, probeBody, {
      zq8x7w6v5u: true,
    })
    const restKeyAnon = ex(
      'anon',
      4,
      null,
      'POST',
      `/api/lists/${P}`,
      401,
      { error: 'unauthorized' },
      { zq8x7w6v5u: true },
    )
    const v2 = judgeRecordedTenancy({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: OWNER.persona,
          ownerTenant: OWNER.tenant,
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: childCreate(2),
      probeExchange: restKeyPrb,
      anonExchanges: [restKeyAnon],
      transcript: [parentCreate(1), restKeyAnon],
    })
    assert.equal(v2.confirmed, false, v2.reason)
    assert.equal(v2.rejectedBy, 'effect_policy_open', v2.reason)
  })
})
