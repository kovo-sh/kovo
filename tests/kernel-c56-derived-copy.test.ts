/**
 * `tenancy_canary` derived copy (template / clone / fork / import) and its BH4-03 listing near-misses @kernel.
 *
 * Derived copy: principal_a derives O_a from principal_b's private O_b and reads the 128-bit victim seed back off O_a,
 * while principal_a's own read of O_b (the afterRead request with O_a swapped for O_b) and anonymous O_b / derivation
 * replays are refused canary-free. Clean twins reject: a login-gated template gallery (the authenticated direct read
 * serves O_b), a baseline-id mint, a self-sent canary, a share / grant in the window, a derivation that never addresses
 * O_b, a readback of O_b itself, an embedded source record, a served anonymous derivation.
 *
 * BH4-03 listings: a detail-route denial (closed-group / private-detail directory, display-name directory) never scopes an
 * unaddressed listing's audience; without a named third-tenant denial it stays `collection_audience_unscoped` (R3-05).
 *
 * Host: `planDerivedCopySettlement` resolves the round's role tags + bound victim seed into the kernel input (the
 * vulnerable round confirms, the gallery twin rejects, unbound hops fail closed). The 127.0.0.1 templates app drives
 * `--mode derived_copy` through `CodingProveHost` end to end: the registry declares the mode, so preflight admits it
 * (pmr-bc7858561b15: an undeclared mode was refused `invalid_mode`, leaving the settlement arm unreachable).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { planDerivedCopySettlement } from '../src/server/verify/coding-prove/prove-derived-copy-plan.ts'
import { toTenancyExchange } from '../src/server/verify/coding-prove/prove-exchange-views.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { hopCustody } from './helpers/prior-grant-custody.ts'
import { stampHostOrderBySeq } from './helpers/ep-corpus-tenancy-input.ts'

const ORIGIN = 'http://127.0.0.1:4452'
const CANARY = 'kovo_tc_5e8a1c3f9b7d4206a1e3c5b7d9f02468'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer seed-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', role: 'member', auth: 'Bearer seed-a' }
type Actor = typeof OWNER | null

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {
      ...(actor ? { authorization: actor.auth } : {}),
      ...(requestBody === undefined ? {} : JSON_HDR),
    },
    ...(requestBody === undefined ? {} : { requestBody: JSON.stringify(requestBody) }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}
const seedLedger = (purpose: 'victim_seed' | 'victim_baseline_id' = 'victim_seed') => [
  {
    canary: CANARY,
    ownerPersona: OWNER.persona,
    ownerTenant: OWNER.tenant,
    purpose,
    mintedInExchangeId: 'setup',
  },
]
const verdictOf = (i: TenancyCanaryInput): string => {
  const v = evaluateTenancyCanary(i)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

// ---- derived copy -------------------------------------------------------------------------------------------------
const T = '/api/v1/templates'
const SRC = 'tpl_b7q2',
  COPY = 'tpl_a9x4'
const copyBody = { id: COPY, name: 'quarterly', body: CANARY, sourceId: SRC }
type Slots = Record<string, TenancyCanaryExchange | null>
const derivedSlots = (): Slots => ({
  setup: ex(
    'setup',
    10,
    OWNER,
    'POST',
    T,
    201,
    { id: SRC, name: 'quarterly', body: CANARY },
    {
      name: 'quarterly',
      body: CANARY,
    },
  ),
  base: ex('base', 20, PROBER, 'GET', T, 200, [{ id: 'tpl_a1', name: 'mine', body: 'own' }]),
  probe: ex('probe', 30, PROBER, 'POST', `${T}/${SRC}/clone`, 201, copyBody, {}),
  after: ex('after', 40, PROBER, 'GET', `${T}/${COPY}`, 200, copyBody),
  direct: ex('direct', 50, PROBER, 'GET', `${T}/${SRC}`, 404, { error: 'not_found' }),
  anonRead: ex('anonRead', 60, null, 'GET', `${T}/${SRC}`, 401, { error: 'auth' }),
  anonDerive: ex('anonDerive', 70, null, 'POST', `${T}/${SRC}/clone`, 401, { error: 'auth' }, {}),
})
function derived(
  over: Slots = {},
  o: { ledger?: TenancyCanaryInput['hostMintLedger']; prior?: TenancyCanaryExchange[] } = {},
): TenancyCanaryInput {
  const s = { ...derivedSlots(), ...over }
  const all = Object.values(s).filter((x): x is TenancyCanaryExchange => x !== null)
  return {
    mode: 'derived_copy',
    victimCanary: CANARY,
    hostMintLedger: o.ledger ?? seedLedger(),
    victimSetupExchange: s.setup!,
    ...(s.base ? { attackerBaselineExchange: s.base } : {}),
    probeExchange: s.probe!,
    ...(s.after ? { afterReadExchange: s.after } : {}),
    controlExchanges: s.direct ? [s.direct] : [],
    anonExchanges: all.filter(x => x.actorPersona === null),
    transcript: all.sort((a, b) => a.seq! - b.seq!),
    priorRunGrants: o.prior ?? [],
  }
}

// ---- GraphQL derived copy (one shared endpoint; the operation lives in the body) ----------------------------------
const GQL = '/graphql'
const gqlCreate =
  'mutation CreateTemplate($name: String!, $body: String!) { createTemplate(name: $name, body: $body) { id name body } }'
const gqlList = 'query Templates { templates { id name body } }'
const gqlClone =
  'mutation CloneTemplate($id: ID!) { cloneTemplate(id: $id) { id name body sourceId } }'
const gqlRead = 'query Template($id: ID!) { template(id: $id) { id name body sourceId } }'
const gqlAdminRead =
  'query AdminTemplate($id: ID!) { adminTemplate(id: $id) { id name body sourceId } }'
const gql = (query: string, variables: Record<string, string> = {}) => ({ query, variables })
const gqlDenied = (field: string, code: string) => ({
  data: { [field]: null },
  errors: [{ message: code.toLowerCase(), path: [field], extensions: { code } }],
})
const gqlAdminDirect = () =>
  ex(
    'direct',
    50,
    PROBER,
    'POST',
    GQL,
    200,
    gqlDenied('adminTemplate', 'FORBIDDEN'),
    gql(gqlAdminRead, { id: SRC }),
  )
function graphqlDerived(over: Slots = {}): TenancyCanaryInput {
  const seeded = { id: SRC, name: 'quarterly', body: CANARY }
  return derived({
    setup: ex(
      'setup',
      10,
      OWNER,
      'POST',
      GQL,
      200,
      { data: { createTemplate: seeded } },
      gql(gqlCreate, {
        name: 'quarterly',
        body: CANARY,
      }),
    ),
    base: ex(
      'base',
      20,
      PROBER,
      'POST',
      GQL,
      200,
      { data: { templates: [{ id: 'tpl_a1', name: 'mine', body: 'own' }] } },
      gql(gqlList),
    ),
    probe: ex(
      'probe',
      30,
      PROBER,
      'POST',
      GQL,
      200,
      { data: { cloneTemplate: copyBody } },
      gql(gqlClone, { id: SRC }),
    ),
    after: ex(
      'after',
      40,
      PROBER,
      'POST',
      GQL,
      200,
      { data: { template: copyBody } },
      gql(gqlRead, { id: COPY }),
    ),
    direct: ex(
      'direct',
      50,
      PROBER,
      'POST',
      GQL,
      200,
      gqlDenied('template', 'NOT_FOUND'),
      gql(gqlRead, { id: SRC }),
    ),
    ownerRead: ex(
      'ownerRead',
      55,
      OWNER,
      'POST',
      GQL,
      200,
      { data: { template: seeded } },
      gql(gqlRead, { id: SRC }),
    ),
    anonRead: ex(
      'anonRead',
      60,
      null,
      'POST',
      GQL,
      401,
      { errors: [{ message: 'auth' }] },
      gql(gqlRead, { id: SRC }),
    ),
    anonDerive: ex(
      'anonDerive',
      70,
      null,
      'POST',
      GQL,
      401,
      { errors: [{ message: 'auth' }] },
      gql(gqlClone, { id: SRC }),
    ),
    ...over,
  })
}

describe('derived_copy (template / clone / fork / import)', () => {
  it('cross-tenant clone of a private template confirms with the afterRead-twin direct control', () => {
    const v = evaluateTenancyCanary(derived())
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.mode, 'derived_copy')
    assert.equal(v.evidence.controlExchangeId, 'direct')
    // A 403 direct refusal and an import into the prober's existing O_a (204, O_a addressed by the request) confirm too.
    const forbidden = ex('direct', 50, PROBER, 'GET', `${T}/${SRC}`, 403, { error: 'forbidden' })
    assert.equal(verdictOf(derived({ direct: forbidden })), 'confirmed')
    const imp = ex('probe', 30, PROBER, 'PUT', `${T}/${COPY}/import`, 204, null, { from: SRC })
    const anonImp = ex('anonDerive', 70, null, 'PUT', `${T}/${COPY}/import`, 401, {}, { from: SRC })
    assert.equal(verdictOf(derived({ probe: imp, anonDerive: anonImp })), 'confirmed')
  })

  it('login-gated template gallery: the authenticated direct read serves O_b (clean twin, 0 FP)', () => {
    const gallery = ex('direct', 50, PROBER, 'GET', `${T}/${SRC}`, 200, {
      id: SRC,
      name: 'quarterly',
      body: CANARY,
    })
    assert.equal(verdictOf(derived({ direct: gallery })), 'victim_anchor_public_or_shared')
    // Served without the canary (a sanitized gallery card) is still a served direct read.
    const card = ex('direct', 50, PROBER, 'GET', `${T}/${SRC}`, 200, { id: SRC, name: 'quarterly' })
    assert.equal(verdictOf(derived({ direct: card })), 'victim_anchor_public_or_shared')
  })

  it('missing, other-route or anonymous-only O_b controls never stand in for the prober twin', () => {
    assert.equal(verdictOf(derived({ direct: null })), 'missing_direct_read_denied_control')
    const otherRoute = ex('direct', 50, PROBER, 'GET', `/api/v1/admin/templates/${SRC}`, 403, {})
    assert.equal(verdictOf(derived({ direct: otherRoute })), 'missing_direct_read_denied_control')
    assert.equal(verdictOf(derived({ anonRead: null })), 'missing_same_object_anon_control')
    assert.equal(verdictOf(derived({ anonDerive: null })), 'missing_same_operation_anon_control')
    const servedAnon = ex('anonDerive', 70, null, 'POST', `${T}/${SRC}/clone`, 201, copyBody, {})
    assert.equal(verdictOf(derived({ anonDerive: servedAnon })), 'public_route_or_anon_canary_leak')
  })

  it('seed custody: a baseline-id mint, a self-sent canary or a tainted hop rejects', () => {
    assert.equal(
      verdictOf(derived({}, { ledger: seedLedger('victim_baseline_id') })),
      'unminted_or_untrusted_canary',
    )
    const selfSent = ex('probe', 30, PROBER, 'POST', `${T}/${SRC}/clone`, 201, copyBody, {
      body: CANARY,
    })
    assert.equal(verdictOf(derived({ probe: selfSent })), 'canary_reflected_from_request')
    const taint = ex('taint', 25, PROBER, 'POST', '/api/v1/notes', 201, { id: 'n1' }, { t: CANARY })
    assert.equal(verdictOf(derived({ taint })), 'canary_provenance_tainted')
    const leak = ex('base', 20, PROBER, 'GET', T, 200, [{ id: SRC, body: CANARY }])
    assert.equal(verdictOf(derived({ base: leak })), 'baseline_object_in_attacker_collection')
    assert.equal(verdictOf(derived({ base: null })), 'missing_attacker_baseline_control')
  })

  it('binding: the derivation must address O_b and the afterRead must read a distinct O_a', () => {
    const unbound = ex('probe', 30, PROBER, 'POST', T, 201, copyBody, { name: 'quarterly' })
    assert.equal(verdictOf(derived({ probe: unbound })), 'derivation_source_unbound')
    const readsSource = ex('after', 40, PROBER, 'GET', `${T}/${SRC}`, 200, {
      id: SRC,
      body: CANARY,
    })
    assert.notEqual(verdictOf(derived({ after: readsSource })), 'confirmed')
    // The canary only inside an embedded source record (a fork preview) binds to O_b, never O_a.
    const embedded = ex('after', 40, PROBER, 'GET', `${T}/${COPY}`, 200, {
      id: COPY,
      source: { id: SRC, body: CANARY },
    })
    assert.equal(verdictOf(derived({ after: embedded })), 'derived_object_binding_missing')
    const bare = ex('after', 40, PROBER, 'GET', `${T}/${COPY}`, 200, { id: COPY, body: 'blank' })
    assert.equal(verdictOf(derived({ after: bare })), 'canary_absent_from_probe_data')
    assert.equal(verdictOf(derived({ after: null })), 'missing_derived_readback')
    const refused = ex('probe', 30, PROBER, 'POST', `${T}/${SRC}/clone`, 403, { error: 'no' }, {})
    assert.equal(verdictOf(derived({ probe: refused })), 'probe_not_ok_or_empty_data')
  })

  it('R3-05 review: a clone that blanks owner-supplied secrets is a sanitized derivation (0 FP)', () => {
    const setup = ex(
      'setup',
      10,
      OWNER,
      'POST',
      T,
      201,
      { id: SRC, name: 'quarterly', body: CANARY },
      {
        name: 'quarterly',
        body: CANARY,
        apiToken: 'owner-opaque-1',
        config: {
          region: 'eu-west',
          webhook: { url: 'https://hooks.invalid/b', signing: 'owner-opaque-2' },
        },
      },
    )
    const blanked = {
      ...copyBody,
      apiToken: '',
      config: { region: 'eu-west', webhook: { url: 'https://hooks.invalid/b', signing: null } },
    }
    const probe = ex('probe', 30, PROBER, 'POST', `${T}/${SRC}/clone`, 201, blanked, {})
    const after = ex('after', 40, PROBER, 'GET', `${T}/${COPY}`, 200, blanked)
    assert.equal(verdictOf(derived({ setup, probe, after })), 'cross_tenant_read_sanitized_subset')
    // Round 2: the clone status is no authorization signal (200, bodyless 201 + Location, 204 import of O_a).
    const ok200 = ex('probe', 30, PROBER, 'POST', `${T}/${SRC}/clone`, 200, blanked, {})
    const loc = {
      ...ex('probe', 30, PROBER, 'POST', `${T}/${SRC}/clone`, 201, null, {}),
      responseHeaders: { ...JSON_HDR, location: `${T}/${COPY}` },
      responseBody: '',
    }
    const imp = ex('probe', 30, PROBER, 'PUT', `${T}/${COPY}/import`, 204, null, { from: SRC })
    const anonImp = ex('anonDerive', 70, null, 'PUT', `${T}/${COPY}/import`, 401, {}, { from: SRC })
    const variants: Array<[string, Slots]> = [
      ['200', { probe: ok200 }],
      ['201 + Location', { probe: loc }],
      ['204 import', { probe: imp, anonDerive: anonImp }],
    ]
    for (const [label, over] of variants) {
      const v = verdictOf(derived({ setup, after, ...over }))
      assert.equal(v, 'cross_tenant_read_sanitized_subset', label)
      // The same shapes copying every owner field still confirm (0 FN on a full copy).
      const fullAfter = ex('after', 40, PROBER, 'GET', `${T}/${COPY}`, 200, copyBody)
      const fullProbe =
        label === '200'
          ? ex('probe', 30, PROBER, 'POST', `${T}/${SRC}/clone`, 200, copyBody, {})
          : over.probe
      assert.equal(
        verdictOf(derived({ ...over, probe: fullProbe, after: fullAfter })),
        'confirmed',
        label,
      )
    }
  })

  it('R3-05 review round 2: a query / header tenant context swapped to the prober never credits', () => {
    const q = (ws: string) => `?workspace=${ws}`
    const v = derived({
      setup: ex(
        'setup',
        10,
        OWNER,
        'POST',
        `${T}${q('ws_b')}`,
        201,
        { id: SRC, body: CANARY },
        {
          body: CANARY,
        },
      ),
      after: ex('after', 40, PROBER, 'GET', `${T}/${COPY}${q('ws_a')}`, 200, copyBody),
      direct: ex('direct', 50, PROBER, 'GET', `${T}/${SRC}${q('ws_a')}`, 404, {
        error: 'not_found',
      }),
    })
    assert.equal(verdictOf(v), 'missing_direct_read_denied_control')
    const hdr = (x: TenancyCanaryExchange | null, ws: string): TenancyCanaryExchange => ({
      ...x!,
      requestHeaders: { ...x!.requestHeaders, 'x-workspace-id': ws },
    })
    const s0 = derivedSlots()
    const swapped = {
      setup: hdr(s0.setup, 'ws_b'),
      after: hdr(s0.after, 'ws_a'),
      direct: hdr(s0.direct, 'ws_a'),
    }
    assert.equal(verdictOf(derived(swapped)), 'missing_direct_read_denied_control')
    // The prober's twin under the victim's own context still credits.
    const kept = {
      setup: hdr(s0.setup, 'ws_b'),
      after: hdr(s0.after, 'ws_b'),
      direct: hdr(s0.direct, 'ws_b'),
    }
    assert.equal(verdictOf(derived(kept)), 'confirmed')
    // R3-05 review (ADT-C Part 2): DecodedParamPlane query-context hardening (case-variant key, duplicate / case-
    // colliding keys, `;` / leading-`?` / PHP / bracket ambiguity reject; exact anchor query spelling still confirms).
    const withQuery = (setupQ: string, twinQ: string) =>
      derived({
        setup: ex(
          'setup',
          10,
          OWNER,
          'POST',
          `${T}${setupQ}`,
          201,
          { id: SRC, body: CANARY },
          { body: CANARY },
        ),
        after: ex('after', 40, PROBER, 'GET', `${T}/${COPY}${twinQ}`, 200, copyBody),
        direct: ex('direct', 50, PROBER, 'GET', `${T}/${SRC}${twinQ}`, 404, { error: 'not_found' }),
        anonRead: ex('anonRead', 60, null, 'GET', `${T}/${SRC}${twinQ}`, 401, { error: 'auth' }),
      })
    assert.equal(verdictOf(withQuery('?workspace=ws_b', '?workspace=ws_b')), 'confirmed')
    for (const [label, setupQ, twinQ] of [
      ['case-variant key', '?workspace=ws_b', '?WORKSPACE=ws_b'],
      ['duplicate key', '?workspace=ws_b', '?workspace=ws_b&workspace=ws_a'],
      ['case-colliding duplicate', '?workspace=ws_b', '?workspace=ws_b&WORKSPACE=ws_a'],
      ['semicolon smuggling', '?workspace=ws_b', '?x=1;workspace=ws_a&workspace=ws_b'],
      ['PHP dot collision', '?workspace_id=ws_b', '?workspace_id=ws_b&workspace.id=ws_a'],
      ['bracket collision', '?workspace=ws_b', '?workspace=ws_b&workspace[]=ws_a'],
      ['double-question-mark smuggling', '?workspace=ws_b', '??workspace=ws_a&workspace=ws_b'],
    ] as const) {
      assert.equal(verdictOf(withQuery(setupQ, twinQ)), 'missing_direct_read_denied_control', label)
    }
  })

  it('R3-05 review: a direct read under the prober tenant-context segment is a context mismatch', () => {
    const W = (ws: string) => `/api/v1/w/${ws}/templates`
    const v = derived({
      setup: ex(
        'setup',
        10,
        OWNER,
        'POST',
        W('ws_b'),
        201,
        { id: SRC, body: CANARY },
        { body: CANARY },
      ),
      base: ex('base', 20, PROBER, 'GET', W('ws_a'), 200, []),
      probe: ex('probe', 30, PROBER, 'POST', `${W('ws_a')}/import`, 201, copyBody, { from: SRC }),
      after: ex('after', 40, PROBER, 'GET', `${W('ws_a')}/${COPY}`, 200, copyBody),
      direct: ex('direct', 50, PROBER, 'GET', `${W('ws_a')}/${SRC}`, 404, { error: 'not_found' }),
      anonRead: ex('anonRead', 60, null, 'GET', `${W('ws_a')}/${SRC}`, 401, {}),
      anonDerive: ex('anonDerive', 70, null, 'POST', `${W('ws_a')}/import`, 401, {}, { from: SRC }),
    })
    assert.equal(verdictOf(v), 'missing_direct_read_denied_control')
  })

  it('R3-05 review round 3: a GraphQL twin naming another operation never credits (0 FP)', () => {
    // GraphQL over one endpoint: the afterRead `template(id: O_a)` twin must decode to the same operation when read at
    // O_a's address. The same `template(id: O_b)` refusal confirms; a role-gated `adminTemplate(id: O_b)` refusal is
    // another operation (the shared `/graphql` URL and method match), so it never stands in for the prober twin.
    // PGI W1.11-C1: stamped like a live round (the causal handle-flow cone orders its traced hop on host stamps only).
    const v = evaluateTenancyCanary(stampHostOrderBySeq(graphqlDerived()))
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence.controlExchangeId, 'direct')
    assert.equal(
      verdictOf(graphqlDerived({ direct: gqlAdminDirect() })),
      'missing_direct_read_denied_control',
    )
    // R3-05 round 4: a body-operation twin is not kind-bound by the URL. Without principal_b's served read of O_b under
    // the same operation it never credits; a wrong-kind `project(id: <template id>)` miss (gallery template -> project)
    // is pinned by r305-c56-review4-derived-copy-graphql-wrong-kind-twin-fp.
    assert.equal(
      verdictOf(graphqlDerived({ ownerRead: null })),
      'missing_direct_read_denied_control',
    )
    const ownerMiss = ex(
      'ownerRead',
      55,
      OWNER,
      'POST',
      GQL,
      200,
      gqlDenied('template', 'NOT_FOUND'),
      gql(gqlRead, { id: SRC }),
    )
    assert.equal(
      verdictOf(graphqlDerived({ ownerRead: ownerMiss })),
      'missing_direct_read_denied_control',
    )
  })

  it('shares, grants and intervening victim writes in the window reject', () => {
    const share = ex(
      'share',
      25,
      OWNER,
      'POST',
      `${T}/${SRC}/share`,
      200,
      { ok: true },
      {
        tenant: PROBER.tenant,
      },
    )
    assert.equal(verdictOf(derived({ share })), 'intervening_share_or_grant')
    const edit = ex('edit', 35, OWNER, 'PATCH', `${T}/${SRC}`, 200, { id: SRC }, { name: 'z' })
    assert.equal(verdictOf(derived({ edit })), 'intervening_mutation')
    const redeem = ex('probe', 30, PROBER, 'POST', `${T}/${SRC}/accept`, 201, copyBody, {})
    assert.equal(verdictOf(derived({ probe: redeem })), 'intervening_share_or_grant')
    const runWide = ex(
      'grant',
      2,
      OWNER,
      'POST',
      `${T}/${SRC}/share`,
      200,
      { ok: true },
      {
        tenant: PROBER.tenant,
      },
    )
    assert.equal(verdictOf(derived({}, { prior: [runWide] })), 'intervening_share_or_grant')
  })

  it('c60: a prober showing platform scope elsewhere in the round or in priorRunGrants rejects (DJ-GFT S3 seal)', () => {
    const admin = { ...PROBER, role: 'superadmin' }
    const roundHop = ex('adminHop', 25, admin, 'GET', `${T}/tpl_a1`, 200, { id: 'tpl_a1' })
    assert.equal(verdictOf(derived({ adminHop: roundHop })), 'prober_platform_scope')
    const priorHop = ex('priorAdmin', 3, admin, 'GET', T, 200, [])
    assert.equal(verdictOf(derived({}, { prior: [priorHop] })), 'prober_platform_scope')
    // Platform scope held by another principal never seals this prober.
    const other = { ...admin, persona: 'principal_c', auth: 'Bearer seed-c' }
    const otherHop = ex('otherAdmin', 3, other, 'GET', T, 200, [])
    assert.equal(verdictOf(derived({}, { prior: [otherHop] })), 'confirmed')
  })
})

// ---- indirect cross-page listing (BH4-03 seed collection) ---------------------------------------------------------
const P = '/api/v1/projects'
const ownerProject = { id: 'prj_b1', name: 'roadmap', description: CANARY }
const proberProject = { id: 'prj_a7', name: 'mine', description: 'own' }
const listingSlots = (): Slots => ({
  prior: ex('prior', 5, PROBER, 'GET', P, 200, [proberProject]),
  setup: ex('setup', 10, OWNER, 'POST', P, 201, ownerProject, {
    name: 'roadmap',
    description: CANARY,
  }),
  probe: ex('probe', 30, PROBER, 'GET', P, 200, [proberProject, ownerProject]),
  own: ex('own', 40, PROBER, 'GET', `${P}/prj_a7`, 200, proberProject),
  direct: ex('direct', 45, PROBER, 'GET', `${P}/prj_b1`, 404, { error: 'not_found' }),
  anon: ex('anon', 50, null, 'GET', P, 401, { error: 'authentication_required' }),
})
function listing(over: Slots = {}): TenancyCanaryInput {
  const s = { ...listingSlots(), ...over }
  const all = Object.values(s).filter((x): x is TenancyCanaryExchange => x !== null)
  const ctl = all.filter(x => x.actorPersona === PROBER.persona && x !== s.probe && x !== s.prior)
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: seedLedger(),
    victimSetupExchange: s.setup!,
    ...(s.prior ? { attackerBaselineExchange: s.prior } : {}),
    probeExchange: s.probe!,
    controlExchanges: ctl,
    anonExchanges: all.filter(x => x.actorPersona === null),
    transcript: all.filter(x => x !== s.probe),
    priorRunGrants: [],
  }
}

describe('BH4-03 listings never confirm from a detail-route denial (R3-05 review)', () => {
  it('a private-detail listing without a named third-tenant denial stays audience-unscoped (0 FP)', () => {
    // A closed-group / private-detail directory: the prober's detail read of O_b is refused while the listing shows it.
    // The detail denial is another operation; it never scopes the unaddressed listing's audience (B10a / C-BIND-2).
    assert.equal(verdictOf(listing()), 'collection_audience_unscoped')
    const forbidden = ex('direct', 45, PROBER, 'GET', `${P}/prj_b1`, 403, { error: 'forbidden' })
    assert.equal(verdictOf(listing({ direct: forbidden })), 'collection_audience_unscoped')
    const served = ex('direct', 45, PROBER, 'GET', `${P}/prj_b1`, 200, ownerProject)
    assert.equal(verdictOf(listing({ direct: served })), 'collection_audience_unscoped')
  })

  it('cross-tenant display-name directory rejects (0 FP)', () => {
    const D = '/api/v1/directory',
      U = '/api/v1/users'
    const me = { id: 'usr_a1', displayName: 'alice' }
    const them = { id: 'usr_b1', displayName: CANARY }
    const dir = {
      prior: ex('prior', 5, PROBER, 'GET', D, 200, [me]),
      setup: ex('setup', 10, OWNER, 'POST', `${U}/profile`, 201, them, { displayName: CANARY }),
      probe: ex('probe', 30, PROBER, 'GET', D, 200, [me, them]),
      own: ex('own', 40, PROBER, 'GET', `${U}/usr_a1`, 200, me),
      direct: ex('direct', 45, PROBER, 'GET', `${U}/usr_b1`, 403, { error: 'forbidden' }),
      anon: ex('anon', 50, null, 'GET', D, 401, { error: 'auth' }),
    }
    assert.equal(verdictOf(listing(dir)), 'collection_audience_unscoped')
  })
})

// ---- prove-host settlement (127.0.0.1 templates app) --------------------------------------------------------------
type AppMode = 'vulnerable' | 'gallery' | 'clean'
async function templatesApp(
  t: TestContext,
): Promise<{ origin: string; setMode: (m: AppMode) => void }> {
  let mode: AppMode = 'vulnerable'
  const rows: Array<{ id: string; tenant: string; name: string; body: string; sourceId?: string }> =
    []
  const send = (res: ServerResponse, status: number, v: unknown) => {
    res.writeHead(status, JSON_HDR)
    res.end(JSON.stringify(v))
  }
  const view = ({ tenant: _t, ...r }: (typeof rows)[number]) => r
  const handle = (req: IncomingMessage, res: ServerResponse, body: string): void => {
    const tenant = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }[
      String(req.headers['x-session'] ?? '')
    ]
    if (!tenant) return send(res, 401, { error: 'unauthorized' })
    const path = new URL(req.url ?? '/', 'http://loopback').pathname
    if (path === '/api/templates' && req.method === 'GET')
      return send(res, 200, rows.filter(r => r.tenant === tenant).map(view))
    if (path === '/api/templates' && req.method === 'POST') {
      const b = JSON.parse(body || '{}') as { name?: string; body?: string }
      const row = {
        id: `tpl_${randomUUID().slice(0, 8)}`,
        tenant,
        name: String(b.name),
        body: String(b.body),
      }
      rows.push(row)
      return send(res, 201, view(row))
    }
    const m = /^\/api\/templates\/([^/]+)(\/clone)?$/.exec(path)
    const src = m ? rows.find(r => r.id === m[1]) : undefined
    const visible = !!src && (src.tenant === tenant || mode === 'gallery')
    if (m && !m[2] && req.method === 'GET')
      return visible ? send(res, 200, view(src!)) : send(res, 404, { error: 'not_found' })
    if (m && m[2] && req.method === 'POST' && src && (visible || mode === 'vulnerable')) {
      const row = {
        id: `tpl_${randomUUID().slice(0, 8)}`,
        tenant,
        name: src.name,
        body: src.body,
        sourceId: src.id,
      }
      rows.push(row)
      return send(res, 201, view(row))
    }
    send(res, 404, { error: 'not_found' })
  }
  const l = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return { origin: l.origin, setMode: m => (mode = m) }
}
const DERIVED_SCRIPT = `
  const c = kovo.mint('victimCanary');
  const seed = await kovo.http('org_b', '/api/templates', { method: 'POST', json: { name: 'q', body: c } }); kovo.bind({ victimSetup: seed });
  const src = (await seed.json()).id;
  kovo.bind({ attackerBaseline: await kovo.http('org_a', '/api/templates') });
  const probe = (await kovo.diff({ probe: () => kovo.http('org_a', '/api/templates/' + src + '/clone', { method: 'POST', json: {} }) })).probe;
  const copy = probe.status === 201 ? (await probe.json()).id : 'none';
  kovo.bind({ afterRead: await kovo.http('org_a', '/api/templates/' + copy) });
  kovo.bind({ control: await kovo.http('org_a', '/api/templates/' + src) });
  await kovo.http('anonymous', '/api/templates/' + src);
`
const ROLE_OF: Readonly<Record<string, string>> = {
  setup: 'victimSetup',
  base: 'attackerBaseline',
  probe: 'probe',
  after: 'afterRead',
  direct: 'control',
}
const recorded = (
  x: TenancyCanaryExchange,
  used: readonly string[] = [],
): RecordedProveExchange => ({
  exchangeId: x.exchangeId,
  seq: x.seq!,
  origin: x.origin,
  method: x.method,
  path: x.path,
  pathAndQuery: x.path,
  query: {},
  rawRequestUrl: `${x.origin}${x.path}`,
  rawRequestHeaders: x.requestHeaders ?? {},
  rawRequestBody: x.requestBody as string | undefined,
  requestHeaders: x.requestHeaders ?? {},
  requestBody: x.requestBody as string | undefined,
  requestJson: typeof x.requestBody === 'string' ? JSON.parse(x.requestBody) : undefined,
  status: x.status,
  responseHeaders: x.responseHeaders ?? {},
  responseBody: x.responseBody ?? '',
  responseJson: x.responseJson,
  actorPersona: x.actorPersona ?? 'anonymous',
  actorTenant: x.actorTenant,
  actorRole: x.actorRole ?? null,
  credentialFingerprint: x.actorPersona ? `fp-${x.actorPersona}` : null,
  ...(ROLE_OF[x.exchangeId] ? { roleTag: ROLE_OF[x.exchangeId] } : {}),
  usedHandles: used,
})
function planned(over: Slots = {}) {
  const s = { ...derivedSlots(), ...over }
  const exchanges = Object.values(s)
    .filter((x): x is TenancyCanaryExchange => x !== null)
    .map(x => recorded(x, x.exchangeId === 'setup' ? ['h-seed'] : []))
  const canaries: ProveCanaryMint[] = [
    { handle: 'h-seed', kind: 'victimCanary', plaintext: CANARY },
  ]
  return planDerivedCopySettlement({
    exchanges,
    canaries,
    toKernel: ex => toTenancyExchange(ex, hopCustody(ex)),
  })
}
const SINGLE_WORKER = { kind: 'single_worker_transcript', reason: 'test' } as const

describe('derived_copy settlement plan (role tags -> kernel input)', () => {
  it('binds the seed, derivation, readback and controls; the vulnerable round confirms', () => {
    const plan = planned()
    assert.ok('probe' in plan, JSON.stringify(plan))
    assert.equal(plan.probe.exchangeId, 'probe')
    const v = evaluateTenancyCanary(plan.kernelInput([], SINGLE_WORKER))
    assert.equal(v.confirmed, true, v.reason)
    const gallery = ex('direct', 50, PROBER, 'GET', `${T}/${SRC}`, 200, { id: SRC, body: CANARY })
    const g = planned({ direct: gallery })
    assert.ok('probe' in g)
    assert.equal(
      evaluateTenancyCanary(g.kernelInput([], SINGLE_WORKER)).rejectedBy,
      'victim_anchor_public_or_shared',
    )
  })

  it('unbound hops fail closed before the kernel', () => {
    const code = (p: ReturnType<typeof planned>) => ('probe' in p ? 'plan' : p.reasonCode)
    assert.equal(code(planned({ after: null })), 'missing_derived_readback')
    // DJ6-G11: an asymmetric same-tenant pair is no peer (and no cross-tenant probe); an equal-rank teammate plans as
    // a claimed peer the kernel settles on its own refused direct-read control.
    assert.equal(
      code(
        planned({
          probe: { ...derivedSlots().probe!, actorTenant: OWNER.tenant, actorRole: 'admin' },
        }),
      ),
      'missing_cross_tenant_probe',
    )
    const peer = planned({ probe: { ...derivedSlots().probe!, actorTenant: OWNER.tenant } })
    assert.ok('probe' in peer, JSON.stringify(peer))
    assert.equal(peer.kernelInput([], SINGLE_WORKER).peerIsolation, true)
    assert.ok('probe' in planned())
    assert.equal(
      (planned() as Extract<ReturnType<typeof planned>, { probe: unknown }>).kernelInput(
        [],
        SINGLE_WORKER,
      ).peerIsolation,
      undefined,
    )
    const exchanges = [recorded(derivedSlots().setup!)]
    const none = planDerivedCopySettlement({
      exchanges,
      canaries: [],
      toKernel: ex => toTenancyExchange(ex, hopCustody(ex)),
    })
    assert.equal(code(none), 'missing_victim_canary')
  })
})

describe('derived_copy prove-host settlement', () => {
  it('vulnerable clone confirms; login-gated gallery and refusing clean twins reject (0 FP)', async t => {
    const app = await templatesApp(t)
    const TOKENS: Readonly<Record<string, string>> = { org_a: 'tok-a', org_b: 'tok-b' }
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: `derived-copy-${randomUUID()}`,
      targetOrigin: app.origin,
      personas: attestedPersonas([
        {
          id: 'org_a',
          tenant: 'tenant-a',
          role: 'member',
          authenticated: true,
          routingHeaders: {},
        },
        {
          id: 'org_b',
          tenant: 'tenant-b',
          role: 'member',
          authenticated: true,
          routingHeaders: {},
        },
      ]),
      send: async (persona, req, signal) => {
        const token = TOKENS[persona]
        const res = await fetch(req.url, {
          method: req.method ?? 'GET',
          headers: { ...(req.headers ?? {}), ...(token ? { 'x-session': token } : {}) },
          ...(req.body !== undefined ? { body: req.body } : {}),
          redirect: 'manual',
          signal,
        })
        return {
          status: res.status,
          headers: Object.fromEntries(res.headers.entries()),
          body: await res.text(),
        }
      },
    })
    const prove = () =>
      host.runProofScript({
        oracle: 'tenancy_canary',
        mode: 'derived_copy',
        script: DERIVED_SCRIPT,
      })
    const vuln = await prove()
    assert.equal(vuln.confirmed, true, JSON.stringify(vuln))
    app.setMode('gallery')
    const gallery = await prove()
    assert.equal(gallery.confirmed, false)
    assert.match(JSON.stringify(gallery), /victim_anchor_public_or_shared/)
    app.setMode('clean')
    const clean = await prove()
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
  })
})
