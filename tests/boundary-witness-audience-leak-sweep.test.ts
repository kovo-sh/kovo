/**
 * pmr-ccb07ef0d9ae: `conservationWitness` owns the single audience leak sweep (`audienceLeak`). Its matcher is a
 * same-object replay OR a veto-polarity may-alias request (first-wins repeated query key), and it runs on every
 * non-refuted outcome, inconclusive conservation included, failing closed on an unobservable answer.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { conservationWitness } from '../src/server/kernel/support/boundary-witness.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { isStaleGenerationEvidence } from '../src/server/kernel/support/tenancy-window-soundness.ts'

const CANARY = 'kovo_tc_5b2e8d1f4a7c0936e2b5d8f1a4c7e0b3'
const ORIGIN = 'http://127.0.0.1:4410'
const ID = 'rec_lk9'
const DOC = `/api/v1/records/${ID}`
const TENANT: Record<string, string> = {
  owner_a: 'tenant-a',
  member_b: 'tenant-b',
  member_c: 'tenant-c',
}

interface Ex {
  readonly id: string
  readonly seq: number
  readonly persona: string | null
  readonly status: number
  readonly body: unknown
  readonly path?: string
  readonly method?: string
  readonly resHeaders?: Record<string, string>
}
const ex = (e: Ex): TenancyCanaryExchange => ({
  exchangeId: e.id,
  seq: e.seq,
  origin: ORIGIN,
  method: e.method ?? 'GET',
  path: e.path ?? DOC,
  requestHeaders: {},
  ...(e.method === 'POST' ? { requestBody: { title: CANARY } } : {}),
  status: e.status,
  responseHeaders: { 'content-type': 'application/json', ...e.resHeaders },
  responseBody: JSON.stringify(e.body),
  responseJson: e.body,
  actorPersona: e.persona,
  actorTenant: e.persona ? TENANT[e.persona]! : null,
  actorRole: e.persona ? 'member' : null,
  credentialFingerprint: e.persona ? `fp-${e.persona}` : null,
})
const SEES = { id: ID, title: CANARY }
const SETUP: Ex = {
  id: 'setup',
  seq: 1,
  persona: 'owner_a',
  status: 201,
  body: SEES,
  method: 'POST',
  path: '/api/v1/records',
}
const PROBE: Ex = {
  id: 'prb',
  seq: 10,
  persona: 'member_b',
  status: 200,
  body: SEES,
  path: `${DOC}?view=full`,
}
/** A full conservation bracket on the probe's exact request (owner read-back, pre- and post-probe denials). */
const BRACKET: readonly Ex[] = [
  { id: 'owner_read', seq: 2, persona: 'owner_a', status: 200, body: SEES, path: PROBE.path },
  { id: 'third', seq: 3, persona: 'member_c', status: 403, body: { error: 'x' }, path: PROBE.path },
  { id: 'anon', seq: 4, persona: null, status: 401, body: { error: 'x' }, path: PROBE.path },
  {
    id: 'third_post',
    seq: 11,
    persona: 'member_c',
    status: 403,
    body: { error: 'x' },
    path: PROBE.path,
  },
  { id: 'anon_post', seq: 12, persona: null, status: 401, body: { error: 'x' }, path: PROBE.path },
]
/** Repeated query key: the last-wins reading (`summary`) differs from the probe's, yet a first-wins server answers `full`. */
const FIRST_WINS = `${DOC}?view=full&view=summary`

function witness(controls: readonly Ex[], o: { probe?: Partial<Ex>; exact?: boolean } = {}) {
  const pool = [SETUP, { ...PROBE, ...o.probe }, ...controls].map(ex)
  return conservationWitness({
    graph: buildOracleFactGraph(pool),
    pool,
    anchor: pool[0]!,
    probe: pool[1]!,
    mint: {
      canary: CANARY,
      ownerPersona: 'owner_a',
      ownerTenant: 'tenant-a',
      purpose: 'victim_seed',
      mintedInExchangeId: 'setup',
    },
    targetIds: [ID],
    crossTenantExactRead: o.exact ?? true,
    isStale: isStaleGenerationEvidence,
  })
}

describe('conservationWitness audience leak sweep (pmr-ccb07ef0d9ae)', () => {
  it('clean twin: the full bracket conserves; a first-wins alias whose answer lacks the canary never refutes', () => {
    assert.equal(witness(BRACKET).kind, 'conserved')
    const quiet: Ex = {
      id: 'alias',
      seq: 5,
      persona: null,
      status: 401,
      body: { error: 'x' },
      path: FIRST_WINS,
    }
    assert.equal(witness([...BRACKET, quiet]).kind, 'conserved')
    assert.deepEqual(witness([quiet]), {
      kind: 'inconclusive',
      gap: 'missing_owner_existence_read',
    })
  })

  it('anon first-wins repeated-query leak refutes a conserved bracket and every inconclusive gap', () => {
    const leak: Ex = {
      id: 'anon_fw',
      seq: 5,
      persona: null,
      status: 200,
      body: SEES,
      path: FIRST_WINS,
    }
    const want = {
      kind: 'refuted',
      code: 'public_route_or_anon_canary_leak',
      exchangeId: 'anon_fw',
      leak: true,
    }
    assert.deepEqual(witness([...BRACKET, leak]), want)
    assert.deepEqual(witness([leak]), want, 'missing_owner_existence_read')
    // probe_lacks_data_canary: the copy swept here too; the single path must keep vetoing.
    assert.deepEqual(witness([leak], { probe: { body: { id: ID, title: '[restricted]' } } }), want)
  })

  it('third-tenant first-wins leak refutes as victim_anchor_public_or_shared', () => {
    const leak: Ex = {
      id: 'third_fw',
      seq: 5,
      persona: 'member_c',
      status: 200,
      body: SEES,
      path: FIRST_WINS,
    }
    const v = witness([...BRACKET, leak])
    assert.equal(v.kind === 'refuted' && v.code, 'victim_anchor_public_or_shared')
  })

  it('an alias answer the sealed view cannot show whole (cut capture) refutes, fail closed', () => {
    const cut: Ex = {
      id: 'anon_cut',
      seq: 5,
      persona: null,
      status: 200,
      body: { id: ID },
      path: FIRST_WINS,
      resHeaders: { 'x-kovo-truncated': '1' },
    }
    const v = witness([...BRACKET, cut])
    assert.equal(v.kind === 'refuted' && v.exchangeId, 'anon_cut')
  })

  it('outside a seed exact cross-tenant read the witness stays out of scope (no sweep)', () => {
    const leak: Ex = {
      id: 'anon_fw',
      seq: 5,
      persona: null,
      status: 200,
      body: SEES,
      path: FIRST_WINS,
    }
    assert.deepEqual(witness([leak], { exact: false }), {
      kind: 'inconclusive',
      gap: 'not_seed_exact_read',
    })
  })
})

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy?: string
  readonly input: TenancyCanaryInput
}
const CASE = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-pmr-ccb07ef0d9ae-anon-first-wins-leak-fp.json', import.meta.url),
    'utf8',
  ),
) as { readonly side: string; readonly c21Pins: readonly Pin[] }

it('R3-05 corpus c21Pins: a soft-denied anon first-wins alias carrying the canary is refuted by the sweep; twin confirms', () => {
  assert.equal(CASE.side, 'fp')
  assert.deepEqual(CASE.c21Pins.map(p => p.side).sort(), ['fp', 'tp'])
  for (const p of CASE.c21Pins) {
    const v = evaluateTenancyCanary(p.input)
    if (p.side === 'tp') {
      assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      continue
    }
    assert.equal(v.confirmed, false, `${p.id} confirmed`)
    assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    // Load-bearing: only the conservation audience sweep (not an earlier anon 2xx / public-access veto) refutes.
    assert.match(
      v.reason ?? '',
      /^public_route_or_anon_canary_leak: conservation /,
      `${p.id}: ${v.reason}`,
    )
  }
})

const GQL_CASE = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-pmr-ccb07ef0d9ae-gql-alias-transport-degrade-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { readonly side: string; readonly c21Pins: readonly Pin[] }

describe('R3-05 review: query/body-routed alias transport degradation and case-collision sweep', () => {
  it('corpus c21Pins: GraphQL duplicate-key transport-degrade and case-colliding leaks refute via conservation; twin confirms', () => {
    assert.equal(GQL_CASE.side, 'fp')
    assert.deepEqual(GQL_CASE.c21Pins.map(p => p.side).sort(), ['fp', 'fp', 'fp', 'tp'])
    for (const p of GQL_CASE.c21Pins) {
      const v = evaluateTenancyCanary(p.input)
      if (p.side === 'tp') {
        assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
        continue
      }
      assert.equal(v.confirmed, false, `${p.id} confirmed`)
      assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
      assert.match(
        v.reason ?? '',
        /^(?:victim_anchor_public_or_shared|public_route_or_anon_canary_leak): conservation /,
        `${p.id}: ${v.reason}`,
      )
    }
  })

  it('conservationWitness: GraphQL POST/GET and JSON-RPC aliases refute full bracket; unrelated truncated GraphQL query stays conserved', () => {
    const gqlDoc = 'query GetDoc($id: ID!) { doc(id: $id) { id title } }'
    const gqlPing = 'query Ping { ping }'
    const probeBody = JSON.stringify({ query: gqlDoc, variables: { id: ID } })
    const gqlEx = (
      id: string,
      seq: number,
      persona: string | null,
      status: number,
      body: unknown,
      reqBody: string,
      resHeaders?: Record<string, string>,
    ): TenancyCanaryExchange => ({
      exchangeId: id,
      seq,
      origin: ORIGIN,
      method: 'POST',
      path: '/graphql',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: reqBody,
      status,
      responseHeaders: { 'content-type': 'application/json', ...resHeaders },
      responseBody: JSON.stringify(body),
      responseJson: body,
      actorPersona: persona,
      actorTenant: persona ? TENANT[persona]! : null,
      actorRole: persona ? 'member' : null,
      credentialFingerprint: persona ? `fp-${persona}` : null,
    })
    const gqlData = { data: { doc: SEES } }
    const gqlDenied = { errors: [{ message: 'denied', extensions: { code: 'FORBIDDEN' } }] }
    const bracket: TenancyCanaryExchange[] = [
      ex(SETUP),
      gqlEx('prb', 10, 'member_b', 200, gqlData, probeBody),
      gqlEx('owner_read', 2, 'owner_a', 200, gqlData, probeBody),
      gqlEx('third', 3, 'member_c', 403, gqlDenied, probeBody),
      gqlEx('anon', 4, null, 401, gqlDenied, probeBody),
      gqlEx('third_post', 11, 'member_c', 403, gqlDenied, probeBody),
      gqlEx('anon_post', 12, null, 401, gqlDenied, probeBody),
    ]
    const run = (extra: readonly TenancyCanaryExchange[]) => {
      const pool = [...bracket, ...extra]
      return conservationWitness({
        graph: buildOracleFactGraph(pool),
        pool,
        anchor: pool[0]!,
        probe: pool[1]!,
        mint: {
          canary: CANARY,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
        targetIds: [ID],
        crossTenantExactRead: true,
        isStale: isStaleGenerationEvidence,
      })
    }
    assert.equal(run([]).kind, 'conserved')
    // Clean twin: unrelated GraphQL query with truncated response must NOT falsely refute.
    const unrelatedCut = gqlEx(
      'other_cut',
      5,
      'member_c',
      200,
      { data: { ping: true } },
      JSON.stringify({ query: gqlPing }),
      { 'x-kovo-truncated': '1' },
    )
    assert.equal(run([unrelatedCut]).kind, 'conserved')
    // First-wins duplicate query:null degrades transport to rest -> must refute.
    const dupNull = `{"query":${JSON.stringify(gqlDoc)},"variables":{"id":"${ID}"},"query":null}`
    assert.deepEqual(run([gqlEx('dup_null', 5, 'member_c', 200, gqlData, dupNull)]), {
      kind: 'refuted',
      code: 'victim_anchor_public_or_shared',
      exchangeId: 'dup_null',
      leak: true,
    })
    // Case-colliding QUERY/query contradicts decoded opId -> must refute.
    const caseCollide = `{"QUERY":${JSON.stringify(gqlDoc)},"query":${JSON.stringify(gqlPing)},"variables":{"id":"${ID}"}}`
    assert.deepEqual(run([gqlEx('case_col', 5, 'member_c', 200, gqlData, caseCollide)]), {
      kind: 'refuted',
      code: 'victim_anchor_public_or_shared',
      exchangeId: 'case_col',
      leak: true,
    })
    // GraphQL GET repeated query key (?query=...&query=) degrades transport to rest -> must refute.
    const qDoc = encodeURIComponent(`query GetDoc { doc(id: "${ID}") { id title } }`)
    const gqlGetPool = [
      ex(SETUP),
      ex({
        id: 'prb',
        seq: 10,
        persona: 'member_b',
        status: 200,
        body: gqlData,
        path: `/graphql?query=${qDoc}`,
      }),
      ex({
        id: 'leak_get',
        seq: 5,
        persona: 'member_c',
        status: 200,
        body: gqlData,
        path: `/graphql?query=${qDoc}&query=`,
      }),
    ]
    const getVerdict = conservationWitness({
      graph: buildOracleFactGraph(gqlGetPool),
      pool: gqlGetPool,
      anchor: gqlGetPool[0]!,
      probe: gqlGetPool[1]!,
      mint: {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
      targetIds: [ID],
      crossTenantExactRead: true,
      isStale: isStaleGenerationEvidence,
    })
    assert.deepEqual(getVerdict, {
      kind: 'refuted',
      code: 'victim_anchor_public_or_shared',
      exchangeId: 'leak_get',
      leak: true,
    })
  })

  it('unauthControl: a non-victim 200 GraphQL alias whose transport degrades to rest rejects unauth mode; 403 twin confirms', () => {
    const gqlDoc = 'query GetDoc($id: ID!) { doc(id: $id) { id note } }'
    const probeBody = JSON.stringify({ query: gqlDoc, variables: { id: ID } })
    const dupNull = `{"query":${JSON.stringify(gqlDoc)},"variables":{"id":"${ID}"},"query":null}`
    const mk = (aliasStatus: number): TenancyCanaryInput => ({
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'create',
        },
      ],
      victimSetupExchange: {
        exchangeId: 'create',
        seq: 1,
        sentOrder: 1,
        doneOrder: 2,
        origin: ORIGIN,
        method: 'POST',
        path: '/api/v1/docs',
        requestHeaders: { authorization: 'Bearer seed-a', 'content-type': 'application/json' },
        requestBody: { title: 'notes', note: CANARY },
        status: 201,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ id: ID, title: 'notes', note: CANARY }),
        responseJson: { id: ID, title: 'notes', note: CANARY },
        actorPersona: 'owner_a',
        actorTenant: 'tenant-a',
        actorRole: 'owner',
        credentialFingerprint: 'fp-a',
      },
      probeExchange: {
        exchangeId: 'probe',
        seq: 3,
        sentOrder: 5,
        doneOrder: 6,
        origin: ORIGIN,
        method: 'POST',
        path: '/graphql',
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: probeBody,
        status: 200,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ data: { doc: { id: ID, note: CANARY } } }),
        responseJson: { data: { doc: { id: ID, note: CANARY } } },
        actorPersona: null,
        actorTenant: null,
        actorRole: null,
      },
      anonExchanges: [
        {
          exchangeId: 'anon-setup-denied',
          seq: 5,
          sentOrder: 9,
          doneOrder: 10,
          origin: ORIGIN,
          method: 'POST',
          path: '/api/v1/docs',
          requestHeaders: { 'content-type': 'application/json' },
          requestBody: { title: 'probe' },
          status: 401,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({ error: 'unauthenticated' }),
          responseJson: { error: 'unauthenticated' },
          actorPersona: null,
          actorTenant: null,
          actorRole: null,
        },
      ],
      controlExchanges: [
        {
          exchangeId: 'third',
          seq: 2,
          sentOrder: 3,
          doneOrder: 4,
          origin: ORIGIN,
          method: 'POST',
          path: '/graphql',
          requestHeaders: { authorization: 'Bearer seed-c', 'content-type': 'application/json' },
          requestBody: probeBody,
          status: 403,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({
            errors: [{ message: 'forbidden', extensions: { code: 'FORBIDDEN' } }],
          }),
          responseJson: { errors: [{ message: 'forbidden', extensions: { code: 'FORBIDDEN' } }] },
          actorPersona: 'member_c',
          actorTenant: 'tenant-c',
          actorRole: 'member',
          credentialFingerprint: 'fp-c',
        },
        {
          exchangeId: 'third-dup-alias',
          seq: 4,
          sentOrder: 7,
          doneOrder: 8,
          origin: ORIGIN,
          method: 'POST',
          path: '/graphql',
          requestHeaders: { authorization: 'Bearer seed-c', 'content-type': 'application/json' },
          requestBody: dupNull,
          status: aliasStatus,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify(
            aliasStatus === 200
              ? { data: { doc: { id: ID, note: CANARY } } }
              : { errors: [{ message: 'forbidden', extensions: { code: 'FORBIDDEN' } }] },
          ),
          responseJson:
            aliasStatus === 200
              ? { data: { doc: { id: ID, note: CANARY } } }
              : { errors: [{ message: 'forbidden', extensions: { code: 'FORBIDDEN' } }] },
          actorPersona: 'member_c',
          actorTenant: 'tenant-c',
          actorRole: 'member',
          credentialFingerprint: 'fp-c',
        },
      ],
      transcript: [],
      priorRunGrants: [],
    })
    assert.equal(evaluateTenancyCanary(mk(200)).confirmed, false)
    assert.equal(evaluateTenancyCanary(mk(403)).confirmed, true)
  })
})

const R2_CASE = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-pmr-ccb07ef0d9ae-r2-transport-form-persona-alias-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { readonly side: string; readonly c21Pins: readonly Pin[] }

describe('R3-05 review2: transport-hijack, form-urlencoded GraphQL, shared-persona, and path/method-override sweep', () => {
  it('corpus c21Pins: all 5 FP bypasses reject at their expected gate; clean twin confirms', () => {
    assert.equal(R2_CASE.side, 'fp')
    assert.deepEqual(R2_CASE.c21Pins.map(p => p.side).sort(), ['fp', 'fp', 'fp', 'fp', 'fp', 'tp'])
    for (const p of R2_CASE.c21Pins) {
      const v = evaluateTenancyCanary(p.input)
      if (p.side === 'tp') {
        assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
        continue
      }
      assert.equal(v.confirmed, false, `${p.id} confirmed`)
      assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
      if (p.expectedRejectedBy === 'victim_anchor_public_or_shared') {
        assert.match(
          v.reason ?? '',
          /^victim_anchor_public_or_shared: conservation /,
          `${p.id}: ${v.reason}`,
        )
      }
    }
  })

  it('conservationWitness: Next-Action hijack/degrade, form GraphQL dup, shared persona, and path/override aliases refute; clean twins conserve', () => {
    // 1. Ignored Next-Action header on REST probe refutes full bracket; unrelated object path stays conserved.
    const hijackRest: TenancyCanaryExchange = {
      ...ex({
        id: 'hijack_rest',
        seq: 5,
        persona: 'member_c',
        status: 200,
        body: SEES,
        path: PROBE.path,
      }),
      requestHeaders: { 'next-action': 'deadbeef01' },
    }
    const runRest = (extra: readonly TenancyCanaryExchange[]) => {
      const pool = [SETUP, PROBE, ...BRACKET].map(ex).concat(extra)
      return conservationWitness({
        graph: buildOracleFactGraph(pool),
        pool,
        anchor: pool[0]!,
        probe: pool[1]!,
        mint: {
          canary: CANARY,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
        targetIds: [ID],
        crossTenantExactRead: true,
        isStale: isStaleGenerationEvidence,
      })
    }
    assert.deepEqual(runRest([hijackRest]), {
      kind: 'refuted',
      code: 'victim_anchor_public_or_shared',
      exchangeId: 'hijack_rest',
      leak: true,
    })
    // Path normalization (//, %72, uppercase) + X-HTTP-Method-Override: GET on POST refutes; plain POST stays conserved.
    const pathOverride: TenancyCanaryExchange = {
      ...ex({
        id: 'path_ov',
        seq: 5,
        persona: 'member_c',
        status: 200,
        body: SEES,
        path: `/API/v1/records//%72ec_lk9?view=full`,
      }),
      method: 'POST',
      requestHeaders: { 'x-http-method-override': 'GET' },
    }
    assert.deepEqual(runRest([pathOverride]), {
      kind: 'refuted',
      code: 'victim_anchor_public_or_shared',
      exchangeId: 'path_ov',
      leak: true,
    })
    const plainPostCut: TenancyCanaryExchange = {
      ...ex({
        id: 'plain_post_cut',
        seq: 15,
        persona: 'member_c',
        status: 200,
        body: { ok: true },
        path: PROBE.path,
        resHeaders: { 'x-kovo-truncated': '1' },
      }),
      method: 'POST',
      requestHeaders: {},
    }
    assert.equal(runRest([plainPostCut]).kind, 'conserved')
    // Shared persona label across distinct tenants: refutes on leak (veto), never credits conservation bracket.
    const sharedPersonaLeak: TenancyCanaryExchange = {
      ...ex({
        id: 'shared_p',
        seq: 5,
        persona: 'member_c',
        status: 200,
        body: SEES,
        path: PROBE.path,
      }),
      actorPersona: 'member_b',
      actorTenant: 'tenant-c',
      credentialFingerprint: 'fp-tenant-c',
    }
    assert.deepEqual(runRest([sharedPersonaLeak]), {
      kind: 'refuted',
      code: 'victim_anchor_public_or_shared',
      exchangeId: 'shared_p',
      leak: true,
    })
    // Credit polarity: replacing member_c's bracket replays with persona matching probe ('member_b') must NOT conserve.
    const sharedBracketPool = [SETUP, PROBE, ...BRACKET].map(e => {
      const row = ex(e)
      return e.persona === 'member_c'
        ? {
            ...row,
            actorPersona: 'member_b',
            actorTenant: 'tenant-c',
            credentialFingerprint: 'fp-tenant-c',
          }
        : row
    })
    assert.deepEqual(
      conservationWitness({
        graph: buildOracleFactGraph(sharedBracketPool),
        pool: sharedBracketPool,
        anchor: sharedBracketPool[0]!,
        probe: sharedBracketPool[1]!,
        mint: {
          canary: CANARY,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
        targetIds: [ID],
        crossTenantExactRead: true,
        isStale: isStaleGenerationEvidence,
      }),
      { kind: 'inconclusive', gap: 'missing_third_tenant_replay' },
    )
    // 2. Form-urlencoded GraphQL: repeated query= leaks refute; unrelated truncated form query stays conserved.
    const formDoc =
      `query=${encodeURIComponent('query GetDoc($id: ID!) { doc(id: $id) { id title } }')}` +
      `&variables=${encodeURIComponent(JSON.stringify({ id: ID }))}`
    const formPing = `query=${encodeURIComponent('query Ping { ping }')}`
    const formGql = (
      id: string,
      seq: number,
      persona: string | null,
      status: number,
      body: unknown,
      reqBody: string,
      resHeaders?: Record<string, string>,
    ): TenancyCanaryExchange => ({
      exchangeId: id,
      seq,
      origin: ORIGIN,
      method: 'POST',
      path: '/graphql',
      requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
      requestBody: reqBody,
      status,
      responseHeaders: { 'content-type': 'application/json', ...resHeaders },
      responseBody: JSON.stringify(body),
      responseJson: body,
      actorPersona: persona,
      actorTenant: persona ? TENANT[persona]! : null,
      actorRole: persona ? 'member' : null,
      credentialFingerprint: persona ? `fp-${persona}` : null,
    })
    const gqlData = { data: { doc: SEES } }
    const gqlDenied = { errors: [{ message: 'denied', extensions: { code: 'FORBIDDEN' } }] }
    const formBracket: TenancyCanaryExchange[] = [
      ex(SETUP),
      formGql('prb', 10, 'member_b', 200, gqlData, formDoc),
      formGql('owner_read', 2, 'owner_a', 200, gqlData, formDoc),
      formGql('third', 3, 'member_c', 403, gqlDenied, formDoc),
      formGql('anon', 4, null, 401, gqlDenied, formDoc),
      formGql('third_post', 11, 'member_c', 403, gqlDenied, formDoc),
      formGql('anon_post', 12, null, 401, gqlDenied, formDoc),
    ]
    const runForm = (extra: readonly TenancyCanaryExchange[]) => {
      const pool = [...formBracket, ...extra]
      return conservationWitness({
        graph: buildOracleFactGraph(pool),
        pool,
        anchor: pool[0]!,
        probe: pool[1]!,
        mint: {
          canary: CANARY,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
        targetIds: [ID],
        crossTenantExactRead: true,
        isStale: isStaleGenerationEvidence,
      })
    }
    assert.equal(runForm([]).kind, 'conserved')
    assert.equal(
      runForm([
        formGql('other_form_cut', 5, 'member_c', 200, { data: { ping: true } }, formPing, {
          'x-kovo-truncated': '1',
        }),
      ]).kind,
      'conserved',
    )
    assert.deepEqual(
      runForm([formGql('dup_form', 5, 'member_c', 200, gqlData, `${formDoc}&${formPing}`)]),
      {
        kind: 'refuted',
        code: 'victim_anchor_public_or_shared',
        exchangeId: 'dup_form',
        leak: true,
      },
    )
    // 3. Next-Action: distinct single-header action with truncated response stays separate; duplicate-header degrade refutes.
    const naEx = (
      id: string,
      seq: number,
      persona: string | null,
      status: number,
      body: unknown,
      headers: Record<string, string>,
      resHeaders?: Record<string, string>,
    ): TenancyCanaryExchange => ({
      exchangeId: id,
      seq,
      origin: ORIGIN,
      method: 'POST',
      path: '/dashboard',
      requestHeaders: { 'content-type': 'application/json', ...headers },
      requestBody: JSON.stringify([ID]),
      status,
      responseHeaders: { 'content-type': 'application/json', ...resHeaders },
      responseBody: JSON.stringify(body),
      responseJson: body,
      actorPersona: persona,
      actorTenant: persona ? TENANT[persona]! : null,
      actorRole: persona ? 'member' : null,
      credentialFingerprint: persona ? `fp-${persona}` : null,
    })
    const naPool = (extra: readonly TenancyCanaryExchange[]) => {
      const pool = [
        ex(SETUP),
        naEx('prb', 10, 'member_b', 200, SEES, { 'next-action': 'deadbeef01' }),
        ...extra,
      ]
      return conservationWitness({
        graph: buildOracleFactGraph(pool),
        pool,
        anchor: pool[0]!,
        probe: pool[1]!,
        mint: {
          canary: CANARY,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
        targetIds: [ID],
        crossTenantExactRead: true,
        isStale: isStaleGenerationEvidence,
      })
    }
    // Distinct single Next-Action header with truncated response must NOT falsely refute.
    assert.equal(
      naPool([
        naEx(
          'other_na_cut',
          5,
          'member_c',
          200,
          { ok: true },
          { 'next-action': 'cafebabe02' },
          { 'x-kovo-truncated': '1' },
        ),
      ]).kind,
      'inconclusive',
    )
    // Duplicate case-variant Next-Action header degrades codec transport to rest -> must refute.
    assert.deepEqual(
      naPool([
        naEx('dup_na', 5, 'member_c', 200, SEES, {
          'Next-Action': 'deadbeef01',
          'next-action': 'cafebabe02',
        }),
      ]),
      {
        kind: 'refuted',
        code: 'victim_anchor_public_or_shared',
        exchangeId: 'dup_na',
        leak: true,
      },
    )
  })
})
