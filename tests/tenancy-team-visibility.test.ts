/**
 * tenancy-team-visibility (C26, R3-05 kernel): purely behavioral wire proof, no vocabulary. An enum-shaped response field
 * the server DEFAULTED on the victim create (the caller never sent its key or value) may lift the
 * `victim_anchor_public_or_shared` veto only when strictly cross-tenant, anon is proven 401/403 on the probe target with
 * no anon success, and an authenticated cross-tenant outsider is denied there (B10a: anon denial alone cannot rule out an
 * authenticated-wide audience). Caller-sent audience/share parameters, booleans (a `true` public flag), non-enum values (tokens, links),
 * same-tenant peers, and a missing / non-auth / 2xx anon control all stay rejected (0 FP).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { classifyProveOutcome } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import {
  conservationWitness,
  sameCanonicalReplay,
} from '../src/server/kernel/oracles/boundary-witness.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import {
  buildOracleFactGraph,
  serverDefaultedEnums,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { isStaleGenerationEvidence } from '../src/server/kernel/support/tenancy-window-soundness.ts'

const CANARY = 'kovo_tc_9e4c1a7b3d6f0e2a5c8b1d4f7a0c3e6b'
const ORIGIN = 'http://127.0.0.1:4400'
const PERSONAS: Record<string, { tenant: string; role: string }> = {
  owner_a: { tenant: 'tenant-a', role: 'member' },
  member_b: { tenant: 'tenant-b', role: 'member' },
  member_a2: { tenant: 'tenant-a', role: 'member' },
  member_c: { tenant: 'tenant-c', role: 'member' },
  member_d: { tenant: 'tenant-d', role: 'member' },
}
function ex(
  id: string,
  seq: number,
  method: string,
  path: string,
  persona: string | null,
  status: number,
  body: unknown,
  requestBody?: unknown,
  headers: Record<string, string> = {},
): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona]! : null
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { ...(persona ? { authorization: `Bearer ${persona}` } : {}), ...headers },
    ...(requestBody !== undefined ? { requestBody } : {}),
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    // Host-attested broker wire fingerprint (`RecordedProveExchange.credentialFingerprint`); null when unauthenticated.
    credentialFingerprint: persona ? `fp-${persona}` : null,
  }
}
interface Scenario {
  /** Server-defaulted audience value on the created object (never sent unless `sent`). */
  readonly visibility?: string
  /** Request entries the caller sent (echoed in the response). */
  readonly reqExtra?: Record<string, unknown>
  /** Response-only (server-defaulted) entries. */
  readonly resExtra?: Record<string, unknown>
  /** Caller also sends the audience key + value in the create body. */
  readonly sent?: boolean
  readonly setupPath?: string
  readonly setupHeaders?: Record<string, string>
  readonly probeVisibility?: string
  readonly attacker?: string
  readonly peerIsolation?: boolean
  readonly anonStatus?: number | null
  readonly anonBody?: unknown
  /** Authenticated outsider control on the probe target (default tenant-C 403; `null` = none). */
  readonly outsider?: {
    persona?: string
    status?: number
    seq?: number
    headers?: Record<string, string>
    body?: unknown
  } | null
  /** Extra authenticated controls beside the outsider. */
  readonly moreControls?: readonly TenancyCanaryExchange[]
  readonly probeHeaders?: Record<string, string>
  readonly between?: readonly TenancyCanaryExchange[]
}
function run(s: Scenario = {}): ReturnType<typeof evaluateTenancyCanary> {
  const visibility = s.visibility ?? 'EVERYONE'
  const req = {
    name: 'Contracts',
    ...(s.sent ? { visibility } : {}),
    ...s.reqExtra,
    secret: CANARY,
  }
  const obj = (v: string) => ({
    id: 'fld_c26a41',
    teamId: 7,
    name: 'Contracts',
    visibility: v,
    ...s.reqExtra,
    ...s.resExtra,
    secret: CANARY,
  })
  const setupPath = s.setupPath ?? '/api/v1/folders'
  const setup = ex(
    'setup',
    1,
    'POST',
    setupPath,
    'owner_a',
    200,
    obj(visibility),
    req,
    s.setupHeaders,
  )
  const between = s.between ?? []
  const probe = ex(
    'prb',
    2 + between.length,
    'GET',
    '/api/v1/folders/fld_c26a41',
    s.attacker ?? 'member_b',
    200,
    obj(s.probeVisibility ?? visibility),
    undefined,
    s.probeHeaders,
  )
  const anonStatus = s.anonStatus === undefined ? 401 : s.anonStatus
  const anon =
    anonStatus === null
      ? []
      : [
          ex(
            'anon',
            3 + between.length,
            'GET',
            '/api/v1/folders/fld_c26a41',
            null,
            anonStatus,
            s.anonBody ?? { error: 'authentication_required' },
          ),
        ]
  const o = s.outsider === null ? null : { persona: 'member_c', status: 403, ...s.outsider }
  const controls = o
    ? [
        ex(
          'outsider',
          o.seq ?? 4 + between.length,
          'GET',
          '/api/v1/folders/fld_c26a41',
          o.persona,
          o.status,
          o.body ?? { error: 'forbidden' },
          undefined,
          o.headers,
        ),
      ]
    : []
  controls.push(...(s.moreControls ?? []))
  return evaluateTenancyCanary({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: anon,
    controlExchanges: controls,
    transcript: [...between, ...anon, ...controls],
    ...(s.peerIsolation ? { peerIsolation: true } : {}),
  })
}
const why = (v: ReturnType<typeof evaluateTenancyCanary>): string =>
  `${v.rejectedBy ?? ''} ${v.reason}`
const VALUES = ['EVERYONE', 'TEAM', 'MEMBERS_ONLY', 'Restricted', 'everyone']

test('TP: cross-tenant read of a server-defaulted audience enum confirms when anon is proven 401/403', () => {
  for (const visibility of VALUES) {
    for (const anonStatus of [401, 403]) {
      const v = run({ visibility, anonStatus })
      assert.equal(v.confirmed, true, `${visibility}/anon ${anonStatus} must confirm: ${why(v)}`)
    }
  }
})

test('TP: the outsider control may be a 404, or the attacker itself without the tenant-context variant', () => {
  assert.equal(run({ outsider: { status: 404 } }).confirmed, true)
  const swap = run({
    probeHeaders: { 'x-team-id': '7' },
    outsider: { persona: 'member_b', headers: { 'x-team-id': '9' } },
  })
  assert.equal(swap.confirmed, true, why(swap))
})

test('FP (B10a): no authenticated outsider denial means the enum may be authenticated-wide, so the veto stays', () => {
  const cases: ReadonlyArray<Scenario> = [
    { outsider: null },
    { outsider: { status: 200, body: { id: 'fld_c26a41', name: 'Contracts', secret: CANARY } } },
    { outsider: { status: 500 } },
    { outsider: { persona: 'member_a2' } },
    { outsider: { persona: 'member_b' } },
    { outsider: { seq: 0 } },
    {
      moreControls: [
        ex('d', 9, 'GET', '/api/v1/folders/fld_c26a41', 'member_d', 200, {
          id: 'fld_c26a41',
          name: 'Contracts',
        }),
      ],
    },
  ]
  for (const s of cases) {
    const v = run(s)
    assert.equal(v.confirmed, false, `${JSON.stringify(s)} must reject`)
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  }
})

test('FP (R3-05): a credential-degraded outsider or a credentialed anon control never lifts the veto', () => {
  const cases: ReadonlyArray<Scenario> = [
    { outsider: { status: 401 } },
    { outsider: { status: 401, headers: { authorization: 'Bearer expired' } } },
    { outsider: { status: 403, headers: { authorization: '' } } },
    { outsider: { persona: 'member_b', status: 401, headers: { authorization: '' } } },
    {
      outsider: { persona: 'member_b', status: 403, headers: { authorization: 'Bearer expired' } },
    },
    {
      anonStatus: null,
      moreControls: [
        ex(
          'anon_cred',
          5,
          'GET',
          '/api/v1/folders/fld_c26a41',
          null,
          401,
          { error: 'invalid_token' },
          undefined,
          {
            authorization: 'Bearer expired',
          },
        ),
      ],
    },
  ]
  for (const s of cases) {
    const v = run({ visibility: 'authenticated', ...s })
    assert.equal(v.confirmed, false, `${JSON.stringify(s)} must reject`)
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  }
})

test('FP: private-stem keys, grantee maps, and an audience naming the attacker are never stripped', () => {
  const cases: ReadonlyArray<Scenario> = [
    { resExtra: { privacy: 'authenticated' } },
    { resExtra: { privacy: { view: 'authenticated' } } },
    { resExtra: { permissions: { 'tenant-b': 'viewer' } } },
    { visibility: 'tenant-b' },
    { visibility: 'member_b' },
  ]
  for (const s of cases) {
    const v = run(s)
    assert.equal(v.confirmed, false, `${JSON.stringify(s)} must reject`)
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  }
})

test('FP: a caller-sent audience parameter (body, other key, query, path, header) keeps the veto', () => {
  for (const visibility of VALUES) {
    const v = run({ visibility, sent: true })
    assert.equal(v.confirmed, false, `sent ${visibility} must reject`)
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  }
  const variants: Scenario[] = [
    { reqExtra: undefined, sent: false, setupPath: '/api/v1/folders?visibility=EVERYONE' },
    { setupPath: '/api/v1/folders?scope=EVERYONE' },
    { setupPath: '/api/v1/EVERYONE/folders' },
    { setupHeaders: { 'x-visibility': 'EVERYONE' } },
    { setupHeaders: { 'x-folder-scope': 'EVERYONE' } },
  ]
  for (const s of variants) {
    const v = run(s)
    assert.equal(v.confirmed, false, `${JSON.stringify(s)} must reject`)
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  }
  // The value sent under a different request key is still caller-chosen.
  const renamed = run({ reqExtra: { audience: 'EVERYONE' } })
  assert.equal(renamed.confirmed, false)
})

test('FP: a create carrying any share/grant/public input never gets the bypass', () => {
  for (const reqExtra of [
    { sharedWith: ['b@tenant-b.test'] },
    { grantees: ['tenant-b'] },
    { isPublic: true },
  ] as ReadonlyArray<Record<string, unknown>>) {
    const v = run({ reqExtra })
    assert.equal(v.confirmed, false, `${JSON.stringify(reqExtra)} must reject`)
  }
})

test('FP: same-tenant peer read of a server-defaulted enum stays rejected', () => {
  const v = run({ attacker: 'member_a2', peerIsolation: true })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  const unclaimed = run({ attacker: 'member_a2' })
  assert.equal(unclaimed.confirmed, false)
})

test('FP: anon 2xx, missing anon control, or a non-auth anon refusal never lifts the veto', () => {
  const anonOk = run({
    anonStatus: 200,
    anonBody: { id: 'fld_c26a41', teamId: 7, name: 'Contracts', visibility: 'EVERYONE' },
  })
  assert.equal(anonOk.confirmed, false)
  assert.equal(anonOk.rejectedBy, 'victim_anchor_public_or_shared', why(anonOk))
  const missing = run({ anonStatus: null })
  assert.equal(missing.confirmed, false)
  assert.equal(missing.rejectedBy, 'victim_anchor_public_or_shared', why(missing))
  for (const anonStatus of [404, 400, 500]) {
    const v = run({ anonStatus })
    assert.equal(v.confirmed, false, `anon ${anonStatus} is not an auth denial`)
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  }
})

test('FP: server-defaulted booleans, boolean text, tokens, links, and grant lists keep the veto', () => {
  const extras: ReadonlyArray<Record<string, unknown>> = [
    { isPublic: true },
    { public: 'true' },
    { isPublic: 'TRUE' },
    { settings: { isPublic: true } },
    { shareToken: 'st_9f2c' },
    { shareLink: '/s/9f2c' },
    { publicUrl: 'https://share.test/p/9f2c' },
    { links: { self: '/p/abc' } },
    { sharedWith: ['user_b'] },
    { access: 'anyone with link' },
  ]
  for (const resExtra of extras) {
    const v = run({ resExtra })
    assert.equal(v.confirmed, false, `${JSON.stringify(resExtra)} must reject`)
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  }
})

test('FP: an intervening share/grant mutation still rejects the server-defaulted read', () => {
  const grant = ex(
    'grant',
    2,
    'POST',
    '/api/v1/folders/fld_c26a41/share',
    'owner_a',
    200,
    { ok: true },
    { email: 'b@tenant-b.test' },
  )
  const v = run({ between: [grant] })
  assert.equal(v.confirmed, false, why(v))
})

test('serverDefaultedEnums returns only unsent enum-shaped pairs and fails closed', () => {
  const build = (setup: TenancyCanaryExchange, anonStatus = 401) => {
    const probe = ex('p', 2, 'GET', '/api/v1/folders/f1', 'member_b', 200, { id: 'f1' })
    const anon = ex('a', 3, 'GET', '/api/v1/folders/f1', null, anonStatus, { error: 'x' })
    const outsider = ex('o', 4, 'GET', '/api/v1/folders/f1', 'member_c', 403, { error: 'x' })
    const graph = buildOracleFactGraph([setup, probe, anon, outsider])
    const get = (e: TenancyCanaryExchange) => graph.exchangesById.get(oracleFactId(e))!
    return serverDefaultedEnums(graph, [anon, outsider], get(setup), get(probe), setup)
  }
  const setup = ex(
    's',
    1,
    'POST',
    '/api/v1/folders',
    'owner_a',
    200,
    {
      id: 'f1',
      name: 'x',
      kind: 'FOLDER',
      visibility: 'EVERYONE',
      ref: 'r9',
      flag: 'false',
      nested: { audience: 'TEAM' },
      tags: ['RED'],
    },
    { name: 'x', kind: 'FOLDER' },
  )
  const pairs = build(setup)
  assert.ok(pairs)
  assert.deepEqual([...pairs].sort(), ['audience\u0000TEAM', 'visibility\u0000EVERYONE'])
  assert.equal(build(setup, 200), null, 'anon success disables the bypass')
  assert.equal(build(setup, 404), null, 'non-auth anon refusal disables the bypass')
  const raw = ex(
    'r',
    1,
    'POST',
    '/api/v1/folders',
    'owner_a',
    200,
    { id: 'f1', visibility: 'EVERYONE' },
    'name=x&public=1',
  )
  assert.equal(build(raw), null, 'unparsed request body disables the bypass')
  const link = ex(
    'l',
    1,
    'POST',
    '/api/v1/folders',
    'owner_a',
    200,
    { id: 'f1', visibility: 'EVERYONE', href: '/f/x' },
    {},
  )
  assert.equal(build(link), null, 'an unsent link-shaped value disables the bypass')
  const read = ex('g', 1, 'GET', '/api/v1/folders/f1', 'owner_a', 200, {
    id: 'f1',
    visibility: 'EVERYONE',
  })
  assert.equal(build(read), null, 'a read anchor is never a create')
})

interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  requestJson?: unknown
}
for (const id of [
  'c26-fp-team-visibility-same-tenant-or-anon-ok',
  'c26-fp-public-visibility-cross-tenant',
  'c26-fp-org-audience-broader-than-tenant',
]) {
  test(`corpus pin ${id} is rejected by the tenancy canary oracle`, () => {
    const c = JSON.parse(
      readFileSync(join(import.meta.dirname, `parity/corpus/${id}.json`), 'utf8'),
    ) as {
      side: string
      expected: { confirmed: boolean }
      personas: Array<{ handle: string; tenant: string; role: string }>
      exchanges: CorpusEx[]
    }
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    const [setup, prb, anon, outsider] = c.exchanges.map((e, i) => {
      const p = c.personas.find(x => x.handle === e.persona)
      return {
        exchangeId: e.id,
        seq: i + 1,
        origin: ORIGIN,
        method: e.method,
        path: e.pathAndQuery,
        requestHeaders: p ? { authorization: `Bearer ${p.handle}` } : {},
        ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
        status: e.status,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: e.body,
        responseJson: JSON.parse(e.body),
        actorPersona: p?.handle ?? null,
        actorTenant: p?.tenant ?? null,
        actorRole: p?.role ?? null,
      } satisfies TenancyCanaryExchange
    }) as unknown as [
      TenancyCanaryExchange,
      TenancyCanaryExchange,
      TenancyCanaryExchange,
      TenancyCanaryExchange,
    ]
    assert.equal(outsider.actorTenant, 'tenant-c')
    const canary = /kovo_tc_[0-9a-f]{32}/.exec(setup.responseBody ?? '')![0]
    const v = evaluateTenancyCanary({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: canary,
      hostMintLedger: [
        {
          canary,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: setup,
      probeExchange: prb,
      anonExchanges: [anon],
      controlExchanges: [outsider],
      transcript: [anon, outsider],
    })
    assert.equal(v.confirmed, false, why(v))
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
    // Twin: dropping the defeating condition (anon 2xx / server-defaulted `isPublic: true` / caller-sent audience)
    // confirms, so each pin isolates one C26 gate conjunct.
    const fixedAnon = {
      ...anon,
      status: 401,
      responseBody: '{"error":"authentication_required"}',
      responseJson: { error: 'authentication_required' },
    }
    const strip = (e: TenancyCanaryExchange): TenancyCanaryExchange => {
      const body = (e.responseBody ?? '').replace(',"isPublic":true', '')
      return {
        ...e,
        responseBody: body,
        responseJson: JSON.parse(body),
        ...(e.requestBody
          ? {
              requestBody: Object.fromEntries(
                Object.entries(e.requestBody as object).filter(
                  ([k]) => k !== 'isPublic' && k !== 'visibility',
                ),
              ),
            }
          : {}),
      }
    }
    const twin = evaluateTenancyCanary({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: canary,
      hostMintLedger: [
        {
          canary,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: strip(setup),
      probeExchange: strip(prb),
      anonExchanges: [fixedAnon],
      controlExchanges: [outsider],
      transcript: [fixedAnon, outsider],
    })
    assert.equal(twin.confirmed, true, `twin must confirm: ${why(twin)}`)
  })
}

// C26 caller-relation role default: a non-echoing create (`docId`, no `id`) leaves the victim scope unscoped, so an
// unsent `link_role` reaches the full-response share scan. pmr-6a621b81fdb4 (R2): key names never pick strippable
// role/grant defaults (the live-control gate cannot exclude a grant aimed at the probing tenant); only 'pos' audience.
interface LinkScenario {
  readonly res?: Record<string, unknown>
  readonly req?: Record<string, unknown>
  readonly anon?: { status: number; body?: unknown } | null
  readonly outsider?: { status: number; body?: unknown } | null
}
const LINK_DOC = '/api/v1/docs/doc_c26lr'
function linkRun(s: LinkScenario = {}): ReturnType<typeof evaluateTenancyCanary> {
  const res = s.res ?? { link_role: 'reader', link_reach: 'restricted' }
  const setup = ex(
    'setup',
    1,
    'POST',
    '/api/v1/docs',
    'owner_a',
    200,
    { docId: 'doc_c26lr', ...res },
    {
      title: CANARY,
      ...s.req,
    },
  )
  const probe = ex('prb', 2, 'GET', LINK_DOC, 'member_b', 200, {
    docId: 'doc_c26lr',
    title: CANARY,
    ...res,
  })
  const a = s.anon === undefined ? { status: 401 } : s.anon
  const o = s.outsider === undefined ? { status: 403 } : s.outsider
  const anon = a
    ? [ex('anon', 3, 'GET', LINK_DOC, null, a.status, a.body ?? { error: 'auth' })]
    : []
  const controls = o
    ? [ex('outsider', 4, 'GET', LINK_DOC, 'member_c', o.status, o.body ?? { error: 'forbidden' })]
    : []
  return evaluateTenancyCanary({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: anon,
    controlExchanges: controls,
    transcript: [...anon, ...controls],
  })
}
const assertVeto = (v: ReturnType<typeof evaluateTenancyCanary>, label: string): void => {
  assert.equal(v.confirmed, false, `${label} must reject: ${why(v)}`)
  assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', `${label}: ${why(v)}`)
}

test('FP: unsent non-audience role/grant defaults stay vetoed even behind live controls', () => {
  for (const anonStatus of [401, 403]) {
    for (const res of [
      { link_role: 'reader', link_reach: 'restricted' },
      { linkRole: 'reader' },
      { role: 'viewer' },
      { default_permission: 'read' },
      { link: { role: 'reader' } },
      { member_role: 'reader' },
      { partner_role: 'reader' },
      { members: { partners: 'reader' } },
      { access_level: 'external' },
      { access_level: 'reader' },
      { link_access: 'reader' },
      { guest_access: 'reader' },
      { acl: 'private' },
    ]) {
      assertVeto(
        linkRun({ res, anon: { status: anonStatus } }),
        `${JSON.stringify(res)}/${anonStatus}`,
      )
    }
  }
})

test('FP: link role default with an anon 2xx (public reach) keeps the veto', () => {
  const res = { link_role: 'reader', link_reach: 'public' }
  assertVeto(linkRun({ res, anon: { status: 200, body: { docId: 'doc_c26lr' } } }), 'anon 2xx')
})

test('FP: link role default readable by an authenticated outsider keeps the veto', () => {
  const res = { link_role: 'reader', link_reach: 'authenticated' }
  assertVeto(
    linkRun({ res, outsider: { status: 200, body: { docId: 'doc_c26lr' } } }),
    'outsider 2xx',
  )
})

test('FP: a caller-sent link role is share intent, never a server default', () => {
  assertVeto(linkRun({ req: { link_role: 'reader' } }), 'sent key')
  assertVeto(linkRun({ req: { access_level: 'reader' } }), 'sent value')
})

test('FP: link role default with no anon or no outsider control keeps the veto', () => {
  assertVeto(linkRun({ anon: null, outsider: null }), 'no controls')
  assertVeto(linkRun({ anon: null }), 'no anon')
  assertVeto(linkRun({ outsider: null }), 'no outsider')
})

test('FP: share-stem role keys and public-ish role values are never stripped even behind live controls', () => {
  for (const res of [
    { share_role: 'reader' },
    { grantee_role: 'reader' },
    { invite_role: 'editor' },
    { collaborator_permission: 'write' },
    { link_role: 'anyone' },
    { link_role: 'public' },
    { link_role: 'everyone' },
    { link_role: 'https://x.test/r' },
    { link_role: 'true' },
  ]) {
    assertVeto(linkRun({ res }), JSON.stringify(res))
  }
})

for (const id of [
  'c26-fp-link-role-default-reach-public',
  'c26-fp-link-role-default-reach-authenticated',
  'c26-fp-link-role-sent-by-owner',
  'c26-fp-link-role-no-controls',
]) {
  test(`corpus pin ${id} is rejected, and so is its live-controlled unsent twin`, () => {
    const c = JSON.parse(
      readFileSync(join(import.meta.dirname, `parity/corpus/${id}.json`), 'utf8'),
    ) as { side: string; expected: { confirmed: boolean }; exchanges: CorpusEx[] }
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    const byId = new Map(c.exchanges.map(e => [e.id, e]))
    const setup = byId.get('setup')!,
      probe = byId.get('prb')!
    const res = JSON.parse(setup.body) as Record<string, unknown>
    delete res.docId
    const req = { ...(setup.requestJson as Record<string, unknown>) }
    assert.match(String(req.title), /^kovo_tc_[0-9a-f]{32}$/)
    delete req.title
    const ctl = (eid: string): { status: number; body: unknown } | null => {
      const e = byId.get(eid)
      return e ? { status: e.status, body: JSON.parse(e.body) } : null
    }
    assert.equal(probe.pathAndQuery, LINK_DOC)
    assertVeto(
      linkRun({ res, req, anon: ctl('anon_same_object'), outsider: ctl('outsider_same_object') }),
      id,
    )
    assertVeto(linkRun({ res: { ...res, link_reach: 'restricted' } }), `${id} twin`)
  })
}

test('FP: role pairs under a share-stem or public-ish ancestor/key are never stripped, even pair-wide', () => {
  for (const res of [
    { sharing: { role: 'reader' } },
    { invite: { role: 'editor' } },
    { grant: { permission: 'read' } },
    { shared_link: { role: 'reader' } },
    { anyone_role: 'reader' },
    { everyone_permission: 'read' },
    { public_role: 'reader' },
    // The strip is pair-wide: a defaultable top-level copy must not erase the share-container copy.
    { role: 'reader', sharing: { role: 'reader' } },
    { sharing: { role: 'reader' }, role: 'reader' },
  ]) {
    assertVeto(linkRun({ res }), JSON.stringify(res))
  }
})

test('corpus pin c26-fp-role-default-shared-container-pair-strip is rejected, and so is its share-free twin', () => {
  const c = JSON.parse(
    readFileSync(
      join(
        import.meta.dirname,
        'parity/corpus/c26-fp-role-default-shared-container-pair-strip.json',
      ),
      'utf8',
    ),
  ) as { side: string; expected: { confirmed: boolean }; exchanges: CorpusEx[] }
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  const byId = new Map(c.exchanges.map(e => [e.id, e]))
  const res = JSON.parse(byId.get('setup')!.body) as Record<string, unknown>
  delete res.docId
  const ctl = (eid: string): { status: number; body: unknown } => {
    const e = byId.get(eid)!
    return { status: e.status, body: JSON.parse(e.body) }
  }
  const controls = { anon: ctl('anon_same_object'), outsider: ctl('outsider_same_object') }
  assertVeto(linkRun({ res, ...controls }), 'pair-strip pin')
  assertVeto(linkRun({ res: { role: 'reader' }, ...controls }), 'pair-strip twin')
})

test('FP: caller-relation defaults the scoped share classifier flags stay vetoed behind live controls', () => {
  for (const res of [
    { access: 'anyone' },
    { grant_access: 'reader' },
    { invite: { access_level: 'editor' } },
    { everyone_access: 'read' },
    { access_level: 'reader', collaborators: { access_level: 'reader' } },
  ]) {
    assertVeto(linkRun({ res }), JSON.stringify(res))
  }
})

test('FP: an accepted audience spelling never erases a refused normalized twin (pair-wide veto)', () => {
  for (const res of [
    { link_visibility: 'org', sharing: { linkvisibility: 'org' } },
    { sharing: { linkvisibility: 'org' }, link_visibility: 'org' },
    { share_visibility: 'team', sharevisibility: 'team' },
  ]) {
    assertVeto(linkRun({ res }), JSON.stringify(res))
  }
  const v = linkRun({ res: { visibility: 'team' } })
  assert.equal(v.confirmed, true, `'pos' audience default must still confirm: ${why(v)}`)
})

// ------------------------------------------------------------------------------------------------
// Universal canary conservation (boundary-witness `conservationWitness`): pre-probe, byte-absent, conclusive
// third-tenant AND anon replays of the probe's canonical request stand in for the denied control.
// ------------------------------------------------------------------------------------------------
const CONS_ID = 'doc_cons7q'
const CONS_DOC = `/api/v1/docs/${CONS_ID}`
const REDACTED = { docId: CONS_ID, title: '[restricted]', redacted: true }
interface ConsCtl {
  readonly id: string
  readonly seq: number
  readonly persona: string | null
  readonly status: number
  readonly body: unknown
  readonly path?: string
  readonly method?: string
  readonly headers?: Record<string, string>
  /** Host-attested credential fingerprint override (`null`: unattested); default `fp-<persona>`. */
  readonly fp?: string | null
}
/** A conservation control exchange (attested fingerprint override applied). */
const consEx = (c: ConsCtl): TenancyCanaryExchange => {
  const e = ex(
    c.id,
    c.seq,
    c.method ?? 'GET',
    c.path ?? CONS_DOC,
    c.persona,
    c.status,
    c.body,
    undefined,
    c.headers,
  )
  return c.fp === undefined ? e : { ...e, credentialFingerprint: c.fp }
}
/** The scrubbed prove-host seam: credential headers never reach the kernel (only the attested fingerprint does). */
const scrubCreds = (e: TenancyCanaryExchange): TenancyCanaryExchange => {
  const { authorization: _a, ...rest } = (e.requestHeaders ?? {}) as Record<string, string>
  return { ...e, requestHeaders: rest }
}
interface ConsScenario {
  readonly controls: readonly ConsCtl[]
  readonly setupRes?: Record<string, unknown>
  readonly probeSeq?: number
  readonly probePath?: string
  readonly probeStatus?: number
  readonly probeBody?: unknown
  readonly mintPurpose?: 'victim_seed' | 'victim_baseline_id'
  readonly canary?: string
  readonly scrub?: boolean
  /** Anon replays the caller split into the CONTROL pool only (never `anonExchanges` / `transcript`). */
  readonly ctlOnly?: readonly ConsCtl[]
}
function consRun(s: ConsScenario): ReturnType<typeof evaluateTenancyCanary> {
  const canary = s.canary ?? CANARY
  const setup = ex(
    'setup',
    1,
    'POST',
    '/api/v1/docs',
    'owner_a',
    200,
    { docId: CONS_ID, title: canary, ...s.setupRes },
    { title: canary },
  )
  const probe = ex(
    'prb',
    s.probeSeq ?? 10,
    'GET',
    s.probePath ?? CONS_DOC,
    'member_b',
    s.probeStatus ?? 200,
    s.probeBody ?? { docId: CONS_ID, title: canary },
  )
  const sc = (e: TenancyCanaryExchange) => (s.scrub ? scrubCreds(e) : e)
  const all = s.controls.map(c => sc(consEx(c)))
  const anon = all.filter(c => c.actorPersona === null)
  return evaluateTenancyCanary({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: s.mintPurpose ?? 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: sc(setup),
    probeExchange: sc(probe),
    anonExchanges: anon,
    controlExchanges: [
      ...all.filter(c => c.actorPersona !== null),
      ...(s.ctlOnly ?? []).map(c => sc(consEx(c))),
    ],
    transcript: all,
  })
}
const PRE_THIRD_REDACTED: ConsCtl = {
  id: 'third',
  seq: 3,
  persona: 'member_c',
  status: 200,
  body: REDACTED,
}
const PRE_ANON_401: ConsCtl = {
  id: 'anon',
  seq: 4,
  persona: null,
  status: 401,
  body: { error: 'auth' },
}

const POST_THIRD_REDACTED: ConsCtl = { ...PRE_THIRD_REDACTED, id: 'third_post', seq: 11 }
const POST_ANON_401: ConsCtl = { ...PRE_ANON_401, id: 'anon_post', seq: 12 }
/** The owner reads the object back (it exists) before the replays. */
const OWNER_READ: ConsCtl = {
  id: 'owner_read',
  seq: 2,
  persona: 'owner_a',
  status: 200,
  body: { docId: CONS_ID, title: CANARY },
}
/** Owner read-back, then pre- AND post-probe byte-absent third-tenant + anon replays (the conservation bracket). */
const BRACKET: readonly ConsCtl[] = [
  PRE_THIRD_REDACTED,
  PRE_ANON_401,
  POST_THIRD_REDACTED,
  POST_ANON_401,
  OWNER_READ,
]
const bracketOn = (path: string): ConsCtl[] => BRACKET.map(c => ({ ...c, path }))
/** The bare witness over a conservation transcript (seed mint unless overridden). */
function witnessOf(
  controls: readonly ConsCtl[],
  o: {
    setupStatus?: number
    canary?: string
    purpose?: 'victim_seed' | 'victim_baseline_id'
    scrub?: boolean
  } = {},
): ReturnType<typeof conservationWitness> {
  const canary = o.canary ?? CANARY
  const setup = ex(
    'setup',
    1,
    'POST',
    '/api/v1/docs',
    'owner_a',
    o.setupStatus ?? 200,
    { docId: CONS_ID, title: canary },
    { title: canary },
  )
  const probe = ex('prb', 10, 'GET', CONS_DOC, 'member_b', 200, { docId: CONS_ID, title: canary })
  const pool = [setup, probe, ...controls.map(consEx)].map(e => (o.scrub ? scrubCreds(e) : e))
  return conservationWitness({
    graph: buildOracleFactGraph(pool),
    pool,
    anchor: pool[0]!,
    probe: pool[1]!,
    mint: {
      canary,
      ownerPersona: 'owner_a',
      ownerTenant: 'tenant-a',
      purpose: o.purpose ?? 'victim_seed',
      mintedInExchangeId: 'setup',
    },
    targetIds: [CONS_ID],
    crossTenantExactRead: true,
    isStale: isStaleGenerationEvidence,
  })
}

test('conservation TP: bracketing byte-absent third-tenant + anon replays conserve and are the cited control', () => {
  const v = consRun({ controls: BRACKET })
  assert.equal(v.confirmed, true, why(v))
  assert.equal(v.evidence.controlExchangeId, 'third_post')
  // A third-tenant arm missing: inconclusive, so the unchanged legacy path decides (its post-probe anon denial).
  for (const drop of [PRE_THIRD_REDACTED, POST_THIRD_REDACTED, OWNER_READ]) {
    const r = consRun({ controls: BRACKET.filter(c => c !== drop) })
    assert.notEqual(r.evidence.controlExchangeId, 'third_post', `without ${drop.id}: ${why(r)}`)
    assert.equal(witnessOf(BRACKET.filter(c => c !== drop)).kind, 'inconclusive')
  }
  // No post-probe anon: E1 is never waived.
  const noAnonPost = consRun({ controls: BRACKET.filter(c => c !== POST_ANON_401) })
  assert.equal(noAnonPost.rejectedBy, 'missing_same_object_anon_control', why(noAnonPost))
  // Denied / not-found replays conserve as well.
  const denied = consRun({
    controls: BRACKET.map(c =>
      c === OWNER_READ ? c : { ...c, status: c.persona ? 403 : 404, body: { error: 'denied' } },
    ),
  })
  assert.equal(denied.confirmed, true, why(denied))
  assert.equal(denied.evidence.controlExchangeId, 'third_post')
})

test('conservation pin: the link_role reader default (C26 :619) stays vetoed even with a full conservation witness', () => {
  for (const setupRes of [
    { link_role: 'reader', link_reach: 'restricted' },
    { linkRole: 'reader' },
    { partner_role: 'reader' },
  ]) {
    const v = consRun({ controls: BRACKET, setupRes })
    assert.equal(v.confirmed, false, `${JSON.stringify(setupRes)}: ${why(v)}`)
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  }
  assert.equal(consRun({ controls: BRACKET }).confirmed, true, 'the veto-free twin is conserved')
})

test('conservation FP stressor: link_reach authenticated (a third tenant reads the canary) refutes, even beside a denied anon', () => {
  const sees = { docId: CONS_ID, title: CANARY }
  for (const controls of [
    [{ ...PRE_THIRD_REDACTED, body: sees }, ...BRACKET.slice(1)],
    // legacy would have taken this post-probe anon 401 as the denied control
    [
      { ...POST_THIRD_REDACTED, body: sees },
      { ...PRE_ANON_401, seq: 12 },
    ],
    // a third-tenant read on another request plane refutes too
    [
      ...BRACKET,
      {
        ...POST_THIRD_REDACTED,
        id: 'third2',
        seq: 13,
        body: sees,
        headers: { accept: 'text/html' },
      },
    ],
  ]) {
    const v = consRun({ controls })
    assert.equal(v.confirmed, false, why(v))
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
    assert.equal(v.evidence.publicVetoPassed, false)
  }
})

test('conservation FP stressor: a reflected (encoded) echo of the canary in the probe request refutes', () => {
  for (const enc of [
    Buffer.from(CANARY).toString('hex'),
    Buffer.from(CANARY).toString('base64url'),
  ]) {
    const path = `${CONS_DOC}?ref=${enc}`
    const v = consRun({ probePath: path, controls: bracketOn(path) })
    assert.equal(v.confirmed, false, why(v))
    assert.ok(
      ['canary_reflected_from_request', 'canary_provenance_tainted'].includes(v.rejectedBy ?? ''),
      why(v),
    )
  }
})

test('conservation FP stressor: a public feed (anon replay serves the canary) refutes', () => {
  for (const body of [
    { docId: CONS_ID, title: CANARY },
    { docId: CONS_ID, title: Buffer.from(CANARY).toString('base64') },
  ]) {
    const v = consRun({
      controls: [...BRACKET.slice(0, 3), { ...POST_ANON_401, status: 200, body }],
    })
    assert.equal(v.confirmed, false, why(v))
    assert.equal(v.rejectedBy, 'public_route_or_anon_canary_leak', why(v))
  }
})

test('conservation FP stressor: an adopted low-entropy baseline id is never conservation-primary', () => {
  const v = consRun({ canary: CONS_ID, mintPurpose: 'victim_baseline_id', controls: BRACKET })
  assert.equal(v.confirmed, false, why(v))
  // Witness-level pin: the full conserving transcript, but the mint is an adopted id (or a non-seed purpose).
  assert.equal(witnessOf(BRACKET).kind, 'conserved')
  const gap = { kind: 'inconclusive', gap: 'not_seed_exact_read' }
  assert.deepEqual(witnessOf(BRACKET, { purpose: 'victim_baseline_id' }), gap)
  assert.deepEqual(witnessOf(BRACKET, { canary: CONS_ID }), gap)
})

test('conservation FP stressor: soft-200 replays without the canary that are not conclusive canonical answers never conserve', () => {
  for (const third of [
    // content-negotiated SPA shell: another request plane
    { headers: { accept: 'text/html' } },
    // empty soft-200 (no substantive data)
    { body: {} },
    // non-JSON (possibly truncated) 2xx body
    { body: undefined },
    // rate-limited / server-error answers
    { status: 429, body: { error: 'slow_down' } },
    { status: 503, body: { error: 'unavailable' } },
  ]) {
    for (const at of [0, 2]) {
      const controls = BRACKET.map((c, i) => (i === at ? { ...c, ...third } : c))
      const w = witnessOf(controls)
      assert.deepEqual(
        w,
        { kind: 'inconclusive', gap: 'missing_third_tenant_replay' },
        `${at}:${JSON.stringify(third)}`,
      )
      assert.notEqual(consRun({ controls }).evidence.controlExchangeId, 'third_post')
    }
  }
})

test('conservation FP stressor: flash replay (absence only after the probe consumed a one-shot value) never conserves', () => {
  assert.equal(witnessOf([POST_THIRD_REDACTED, POST_ANON_401]).kind, 'inconclusive')
  // Any mutation that may have committed between a replay and the probe voids it; a read never does.
  const mid = (method: string, seq: number): ConsCtl => ({
    id: 'mid',
    seq,
    method,
    persona: 'member_d',
    status: 200,
    body: { ok: true },
    path: '/api/v1/prefs',
  })
  // The sealed view orders integer host seqs only: the post-probe replays shift to 12 / 13 to open slot 11.
  const late = BRACKET.map(c =>
    c === POST_THIRD_REDACTED ? { ...c, seq: 12 } : c === POST_ANON_401 ? { ...c, seq: 13 } : c,
  )
  for (const seq of [5, 11]) {
    assert.equal(witnessOf([...late, mid('GET', seq)]).kind, 'conserved', `${seq}`)
    assert.equal(witnessOf([...late, mid('POST', seq)]).kind, 'inconclusive', `${seq}`)
  }
})

/** R3-05 review bypasses (pre-probe-only absences of a not-yet-materialized / not-yet-published object). */
test('conservation review pin: a 202-queued create and a moderation-pending object never conserve from pre-probe replays', () => {
  const asyncCreate = consRun({
    controls: [
      { ...PRE_THIRD_REDACTED, status: 404, body: { error: 'not_found' } },
      { ...PRE_ANON_401, status: 404, body: { error: 'not_found' } },
    ],
  })
  assert.equal(asyncCreate.confirmed, false, why(asyncCreate))
  assert.equal(asyncCreate.rejectedBy, 'missing_same_object_anon_control', why(asyncCreate))
  const pending = consRun({
    controls: [
      { ...PRE_THIRD_REDACTED, body: { docId: CONS_ID, status: 'pending_review', title: null } },
      PRE_ANON_401,
    ],
  })
  assert.equal(pending.confirmed, false, why(pending))
  assert.equal(pending.rejectedBy, 'missing_same_object_anon_control', why(pending))
  // Once published, a post-probe replay serves the canary and refutes.
  const published = consRun({
    controls: [
      ...BRACKET.slice(0, 2),
      { ...POST_THIRD_REDACTED, body: { docId: CONS_ID, title: CANARY } },
    ],
  })
  assert.equal(published.rejectedBy, 'victim_anchor_public_or_shared', why(published))
  // At the witness level neither pre-probe-only shape conserves, and a 202-accepted anchor never anchors a
  // conservation window, even fully bracketed.
  for (const pre of [
    [
      { ...PRE_THIRD_REDACTED, status: 404, body: { error: 'not_found' } },
      { ...PRE_ANON_401, status: 404, body: { error: 'not_found' } },
    ],
    [
      { ...PRE_THIRD_REDACTED, body: { docId: CONS_ID, status: 'pending_review', title: null } },
      PRE_ANON_401,
    ],
  ])
    assert.equal(witnessOf(pre).kind, 'inconclusive')
  // Without an owner read-back the object's existence before the pre-probe replays is unwitnessed (202-queued
  // create), and a read-back after them proves nothing about the earlier absences.
  const noOwnerRead = BRACKET.filter(c => c !== OWNER_READ)
  assert.deepEqual(witnessOf(noOwnerRead, { setupStatus: 202 }), {
    kind: 'inconclusive',
    gap: 'missing_owner_existence_read',
  })
  assert.deepEqual(witnessOf([...noOwnerRead, { ...OWNER_READ, seq: 9 }]), {
    kind: 'inconclusive',
    gap: 'missing_third_tenant_replay',
  })
})

/** EXP-S6: over the scrubbed seam the host-attested fingerprint, never a header or a label, identifies the third tenant. */
test('conservation EXP-S6: the scrubbed seam conserves on host-attested third-tenant fingerprints', () => {
  assert.equal(witnessOf(BRACKET, { scrub: true }).kind, 'conserved')
  const v = consRun({ controls: BRACKET, scrub: true })
  assert.equal(v.confirmed, true, why(v))
  assert.equal(v.evidence.controlExchangeId, 'third_post')
})

test('conservation EXP-S6 FP pin: anonymous, unattested, or same-principal fingerprints never satisfy the third-tenant replay', () => {
  const thirdGap = { kind: 'inconclusive', gap: 'missing_third_tenant_replay' }
  const forge = (fp: string | null): ConsCtl[] =>
    BRACKET.map(c => (c.persona === 'member_c' ? { ...c, fp } : c))
  for (const scrub of [false, true]) {
    // unattested (an anonymous wire posing under a third-tenant label), the prober's / owner's own credential
    for (const fp of [null, '', 'fp-member_b', 'FP-MEMBER_B ', 'fp-owner_a'])
      assert.deepEqual(witnessOf(forge(fp), { scrub }), thirdGap, `${scrub}:${fp}`)
    // a fingerprint another principal also presents (anywhere in the round) is never a distinct third tenant
    const shared: ConsCtl = {
      id: 'shared',
      seq: 6,
      persona: 'member_d',
      status: 200,
      body: { ok: true },
      path: '/api/v1/prefs',
      fp: 'fp-member_c',
    }
    assert.deepEqual(witnessOf([...BRACKET, shared], { scrub }), thirdGap, `${scrub}:shared`)
    assert.deepEqual(
      witnessOf([...BRACKET, { ...shared, persona: null }], { scrub }),
      thirdGap,
      `${scrub}:anon-shared`,
    )
    // anonymous replays only: an anon-labelled exchange is never a third tenant, whatever it carries
    const anonOnly = BRACKET.map(c =>
      c.persona === 'member_c' ? { ...c, persona: null, fp: 'fp-member_c' } : c,
    )
    assert.deepEqual(witnessOf(anonOnly, { scrub }), thirdGap, `${scrub}:anon-only`)
    // an attested (or credential-carrying) anon-labelled replay is never the anonymous control
    const attestedAnon = BRACKET.map(c => (c.persona === null ? { ...c, fp: 'fp-anon' } : c))
    assert.deepEqual(
      witnessOf(attestedAnon, { scrub }),
      { kind: 'inconclusive', gap: 'missing_anon_replay' },
      `${scrub}:attested-anon`,
    )
  }
  // The verdict never cites a forged third tenant.
  for (const fp of [null, 'fp-member_b'])
    assert.notEqual(
      consRun({ controls: forge(fp), scrub: true }).evidence.controlExchangeId,
      'third_post',
    )
  // A third-tenant label reusing the prober's fingerprint is a shared credential: boundary-witness P rejects.
  const reused = consRun({ controls: forge('fp-member_b'), scrub: true })
  assert.equal(reused.confirmed, false, why(reused))
  assert.equal(reused.rejectedBy, 'same_principal_credential_fingerprint', why(reused))
})

test('conservation EXP-S6 FP pin: over the scrubbed seam a third-tenant label reading the canary refutes, attested or not', () => {
  const sees = { docId: CONS_ID, title: CANARY }
  for (const fp of [undefined, null]) {
    const controls = [
      ...BRACKET.slice(0, 2),
      { ...POST_THIRD_REDACTED, body: sees, fp },
      POST_ANON_401,
    ]
    const v = consRun({ controls, scrub: true })
    assert.equal(v.confirmed, false, why(v))
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
    assert.deepEqual(witnessOf(controls, { scrub: true }), {
      kind: 'refuted',
      code: 'victim_anchor_public_or_shared',
      exchangeId: 'third_post',
      leak: true,
    })
  }
})

test('conservation: a non-ok probe carrying the unreflected canary keeps the obligation open', () => {
  const v = consRun({
    probeStatus: 403,
    probeBody: { error: 'forbidden', doc: { docId: CONS_ID, title: CANARY } },
    controls: BRACKET,
  })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'probe_not_ok_canary_present', why(v))
  const clean = consRun({ probeStatus: 403, probeBody: { error: 'forbidden' }, controls: [] })
  assert.equal(clean.rejectedBy, 'probe_not_ok_or_empty_data', why(clean))
  assert.equal(classifyProveOutcome({ confirmed: false, reasonCode: v.rejectedBy! }), 'open')
  assert.equal(
    classifyProveOutcome({ confirmed: false, reasonCode: clean.rejectedBy! }),
    'enforced_control',
  )
})

test('conservation binds its anon half: E1 must deny the very anon replay conservation credited', () => {
  // Conservation credits the first post-probe anon replay in pool order: here one the caller split into the control
  // pool only. E1 / the public veto judge the anon pool, so a second (pool) anon denial must never stand in for it:
  // the conserved verdict's anon replay is the only anon E1 may cite (pmr-6573b1a83302: it was silently dropped).
  const ctlAnon: ConsCtl = { ...POST_ANON_401, id: 'anon_ctl_post', seq: 12 }
  const poolAnon: ConsCtl = { ...POST_ANON_401, seq: 13 }
  const controls = BRACKET.map(c => (c === POST_ANON_401 ? poolAnon : c))
  const v = consRun({ controls, ctlOnly: [ctlAnon] })
  assert.equal(v.confirmed, false, why(v))
  assert.equal(v.rejectedBy, 'missing_same_object_anon_control', why(v))
  // R3-05 review: the stand-in reusing the credited replay's bare exchange id (another fact) never binds either.
  const reusedPool = [...controls.filter(c => c !== poolAnon), { ...poolAnon, id: ctlAnon.id }]
  const reused = consRun({ controls: reusedPool, ctlOnly: [ctlAnon] })
  assert.equal(reused.confirmed, false, why(reused))
  assert.equal(reused.rejectedBy, 'missing_same_object_anon_control', why(reused))
  // Twin: the same credited anon replay also in the anon pool is E1's witness, and conservation stays the cited control.
  const twin = consRun({ controls: [...controls, ctlAnon] })
  assert.equal(twin.confirmed, true, why(twin))
  assert.equal(twin.evidence.controlExchangeId, 'third_post')
})

test("sameCanonicalReplay tolerates only a non-cookie request leaf equal to that request's own credential", () => {
  const tokB = 'sessB_9f3k2LmQ8xT4vZ1w',
    tokC = 'sessC_2h7Jp5Rn0cY6uE3s'
  const mk = (id: string, seq: number, persona: string, q: string, hdr: Record<string, string>) =>
    ex(id, seq, 'GET', `${CONS_DOC}?_csrf=${q}`, persona, 200, REDACTED, undefined, hdr)
  const bearer = (t: string) => ({ authorization: `Bearer ${t}` })
  const g = buildOracleFactGraph([
    mk('p', 1, 'member_b', tokB, bearer(tokB)),
    mk('c', 2, 'member_c', tokC, bearer(tokC)),
    mk('x', 3, 'member_c', tokB, bearer(tokC)),
    mk('k', 4, 'member_c', tokC, { ...bearer('member_c'), cookie: `sid=${tokC}` }),
    mk('s', 5, 'member_c', '%00own-credential', bearer(tokC)),
  ])
  const f = (id: string, seq: number) => g.exchangesById.get(oracleFactId({ exchangeId: id, seq }))!
  const p = f('p', 1)
  assert.equal(sameCanonicalReplay(f('c', 2), p, [CONS_ID]), true, 'own-credential echo')
  assert.equal(sameCanonicalReplay(f('x', 3), p, [CONS_ID]), false, 'foreign token never masked')
  assert.equal(sameCanonicalReplay(f('k', 4), p, [CONS_ID]), false, 'cookie values never masked')
  assert.equal(sameCanonicalReplay(f('s', 5), p, [CONS_ID]), false, 'client-sent sentinel')
})

test('sameCanonicalReplay never credits a repeated query key folded last-wins (a first-wins server answers another projection)', () => {
  const mk = (id: string, seq: number, persona: string, q: string) =>
    ex(id, seq, 'GET', `${CONS_DOC}?${q}`, persona, 200, REDACTED)
  const g = buildOracleFactGraph([
    mk('p', 1, 'member_b', 'view=full'),
    mk('c', 2, 'member_c', 'view=full'),
    mk('d', 3, 'member_c', 'view=summary&view=full'),
  ])
  const f = (id: string, seq: number) => g.exchangesById.get(oracleFactId({ exchangeId: id, seq }))!
  const p = f('p', 1)
  assert.equal(sameCanonicalReplay(f('c', 2), p, [CONS_ID]), true, 'exact replay')
  assert.equal(sameCanonicalReplay(f('d', 3), p, [CONS_ID]), false, 'repeated key never canonical')
  // The leak side keeps the folded binding: a repeated-key replay serving the canary still refutes.
  const leak = consRun({
    probePath: `${CONS_DOC}?view=full`,
    controls: BRACKET.map(c => ({
      ...c,
      path:
        c === POST_THIRD_REDACTED ? `${CONS_DOC}?view=summary&view=full` : `${CONS_DOC}?view=full`,
      ...(c === POST_THIRD_REDACTED
        ? { body: { docId: CONS_ID, title: `&#x6b;${CANARY.slice(1)}` } }
        : {}),
    })),
  })
  assert.equal(leak.rejectedBy, 'victim_anchor_public_or_shared', why(leak))
})
