/**
 * @kernel ORACLE-SHAPE-C (R3-05) CWE-306 `unauthenticated_private_canary` unissued-capability provenance.
 *
 * The anonymous probe may address the victim object by its id in a query value, a JSON / form body value, or a
 * non-final path segment. It confirms only when no other probe token was issued by any non-probe response, every
 * undeclared query / body key and non-id value (residue) is sub-floor and never served (and then only a same-plane
 * named-tenant denial credits), every trailing segment is route vocabulary a principal used, and no principal
 * credential rides anywhere on it. Positive cases run through the real `evaluateTenancyCanary` entry point; every
 * rejecting variant differs from a confirming twin in exactly one token.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4400'
const POST_ID = 'post_7Kq2xV9mPz4R'
const CANARY = 'kovo_tc_5b8d2f9e1c7a4b6e0d3f8a2c9e1b7d4f'
const SHARE_TOKEN = 'shr_Q4m9Zt7Lw2Kx8Rb5'
const JSON_CT = { 'content-type': 'application/json' }
const FORM_CT = { 'content-type': 'application/x-www-form-urlencoded' }
const PIN_ID = 'r305-oracle-shape-c-body-capability-token-fp'

interface Actor {
  readonly persona: string
  readonly tenant: string
  readonly header: string
}
const AUTHOR: Actor = {
  persona: 'author_a',
  tenant: 'tenant-a',
  header: 'Bearer parity-r305-author-a',
}
const OUTSIDER: Actor = {
  persona: 'member_b',
  tenant: 'tenant-b',
  header: 'Bearer parity-r305-member-b-3c9e',
}
const POST = { id: POST_ID, tenant_id: 'tenant-a', title: 'launch notes', body: CANARY }

const REVIEW_PIN_ID = 'r305-review-oracle-shape-c-off-object-body-denial-fp'

interface Step {
  readonly id: string
  readonly method: string
  readonly path: string
  readonly actor: Actor | null
  readonly status: number
  readonly body: unknown
  readonly req?: unknown
  readonly headers?: Readonly<Record<string, string>>
  readonly location?: string
  readonly respHeaders?: Readonly<Record<string, string>>
  readonly rawResp?: string
}
const fingerprint = (a: Actor): string =>
  createHash('sha256').update(`authorization:${a.header}`).digest('hex')
function wire(s: Step, seq: number): TenancyCanaryExchange {
  const a = s.actor
  return {
    exchangeId: s.id,
    seq,
    origin: ORIGIN,
    method: s.method,
    path: s.path,
    requestHeaders: { ...(a ? { authorization: a.header } : {}), ...(s.headers ?? {}) },
    ...(s.req !== undefined ? { requestBody: s.req } : {}),
    status: s.status,
    responseHeaders: {
      'content-type': 'application/json',
      ...(s.location ? { location: s.location } : {}),
      ...(s.respHeaders ?? {}),
    },
    responseBody: s.rawResp ?? JSON.stringify(s.body),
    responseJson: s.body,
    actorPersona: a?.persona ?? null,
    actorTenant: a?.tenant ?? null,
    actorRole: a ? 'member' : null,
    ...(a ? { credentialFingerprint: fingerprint(a) } : {}),
  }
}
const SETUP: Step = {
  id: 'setup',
  method: 'POST',
  path: '/api/posts',
  actor: AUTHOR,
  status: 201,
  body: POST,
  req: { title: 'launch notes', body: CANARY },
}
const ANON_SETUP: Step = {
  id: 'anon_setup',
  method: 'POST',
  path: '/api/posts',
  actor: null,
  status: 401,
  body: { error: 'authentication_required' },
  req: { title: 'anonymous draft' },
}
const ANON_LIST: Step = {
  id: 'anon_list',
  method: 'GET',
  path: '/api/posts',
  actor: null,
  status: 401,
  body: { error: 'authentication_required' },
}
/** The guarded create also issues a per-post share token (a capability link) in its own response. */
const ISSUING_SETUP: Step = { ...SETUP, body: { ...POST, readKey: SHARE_TOKEN } }
const probe = (path: string, method = 'GET', req?: unknown, headers = {}): Step => ({
  id: 'prb',
  method,
  path,
  actor: null,
  status: 200,
  body: POST,
  ...(req !== undefined ? { req } : {}),
  headers,
})
/** A named non-victim tenant denied on the probe's exact target (same path, query and body). */
const outsiderDenied = (p: Step): Step => ({
  ...p,
  id: 'tenant_b',
  actor: OUTSIDER,
  status: 404,
  body: { error: 'not_found' },
})

function verdict(
  steps: readonly Step[],
  priorRunGrants: readonly TenancyCanaryExchange[] = [],
): string {
  const ex = steps.map((s, i) => wire(s, i + 1))
  const setup = ex.find(e => e.exchangeId === 'setup')!,
    prb = ex.find(e => e.exchangeId === 'prb')!
  const input: TenancyCanaryInput = {
    mode: 'read',
    priorRunGrants,
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: AUTHOR.persona,
        ownerTenant: AUTHOR.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: ex.filter(e => e.actorPersona === null),
    transcript: ex.filter(e => e !== setup && e !== prb),
  }
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? 'confirmed' : `${v.rejectedBy}`
}
/** The base transcript (guarded create, anon-denied list) around `extra` controls and the probe `p`. */
const run = (p: Step, ...extra: Step[]): string =>
  verdict([SETUP, ANON_SETUP, ANON_LIST, ...extra, p])
const runIssued = (p: Step, ...extra: Step[]): string =>
  verdict([ISSUING_SETUP, ANON_SETUP, ANON_LIST, ...extra, p])
// DJ-K1: the CWE-306 claim's provenance reject (an unissued-capability gap); a probe that is not credential-free rejects as
// `unauth_probe_not_credential_free` (REJECT_CRED).
const REJECT = 'unauth_capability_provenance_unproven'
/** The check after the object id alone: a segment no owner request sent and no declared route spells out. */
const REJECT_SEGMENT = 'unauth_path_segment_undeclared'
const REJECT_CRED = 'unauth_probe_not_credential_free'

test('ORACLE-SHAPE-C TP: anonymous reads addressing the victim id in a query, body or non-final segment confirm', () => {
  // H3-P5 #24: a capability-sized id needs the exact-object named-tenant denial (the parent denial alone never credits).
  const item = probe(`/api/posts/${POST_ID}`)
  assert.equal(run(item, outsiderDenied(item)), 'confirmed', 'canonical item path')
  const byQuery = probe(`/api/posts?id=${POST_ID}`)
  assert.equal(run(byQuery, outsiderDenied(byQuery)), 'confirmed', 'query-addressed GET')
  const json = probe('/api/posts/lookup', 'POST', { id: POST_ID }, JSON_CT)
  assert.equal(run(json, outsiderDenied(json)), 'confirmed', 'JSON body-addressed POST')
  const form = probe('/api/posts/lookup', 'POST', `id=${POST_ID}`, FORM_CT)
  assert.equal(run(form, outsiderDenied(form)), 'confirmed', 'form body-addressed POST')
  const own: Step = {
    id: 'own_full',
    method: 'GET',
    path: `/api/posts/${POST_ID}/full`,
    actor: AUTHOR,
    status: 200,
    body: POST,
  }
  const full = probe(`/api/posts/${POST_ID}/full`)
  assert.equal(run(full, own, outsiderDenied(full)), 'confirmed', 'non-final id segment')
  // An issued token in the transcript never taints a probe that does not carry it.
  assert.equal(runIssued(json, outsiderDenied(json)), 'confirmed', 'issued token not carried')
  assert.equal(
    runIssued(byQuery, outsiderDenied(byQuery)),
    'confirmed',
    'issued token not carried (query)',
  )
})

test('ORACLE-SHAPE-C FP: a capability token issued to the victim side rejects in query, body, path or key', () => {
  for (const [label, p] of [
    ['query value', probe(`/api/posts?id=${POST_ID}&share=${SHARE_TOKEN}`)],
    ['query key', probe(`/api/posts?${SHARE_TOKEN}=${POST_ID}`)],
    ['bare query key', probe(`/api/posts/${POST_ID}?${SHARE_TOKEN}`)],
    [
      'body value',
      probe('/api/posts/lookup', 'POST', { id: POST_ID, share: SHARE_TOKEN }, JSON_CT),
    ],
    [
      'nested body value',
      probe('/api/posts/lookup', 'POST', { id: POST_ID, a: { s: SHARE_TOKEN } }, JSON_CT),
    ],
    ['form value', probe('/api/posts/lookup', 'POST', `id=${POST_ID}&s=${SHARE_TOKEN}`, FORM_CT)],
    ['path prefix', probe(`/api/s/${SHARE_TOKEN}/posts/${POST_ID}`)],
    ['path prefix, id in query', probe(`/api/s/${SHARE_TOKEN}/posts?id=${POST_ID}`)],
    ['trailing segment', probe(`/api/posts/${POST_ID}/${SHARE_TOKEN}`)],
    ['case-folded prefix', probe(`/api/s/${SHARE_TOKEN.toUpperCase()}/posts/${POST_ID}`)],
  ] as const) {
    assert.equal(runIssued(p, outsiderDenied(p)), REJECT, label)
  }
  // A token served only in a response header (e.g. a Location link) is issued too.
  const p = probe(`/api/s/${SHARE_TOKEN}/posts/${POST_ID}`)
  assert.equal(
    run(p, { ...ANON_LIST, id: 'anon_loc', location: `/s/${SHARE_TOKEN}` }),
    REJECT,
    'header-served',
  )
})

test('ORACLE-SHAPE-C FP: a principal credential, non-id value, unreadable plane or unknown trailing segment rejects', () => {
  for (const [label, p] of [
    ['credential query', probe(`/api/posts?id=${POST_ID}&t=parity-r305-author-a`)],
    ['encoded credential query', probe(`/api/posts?id=${POST_ID}&t=parity%2Dr305%2Dauthor%2Da`)],
    [
      'credential body',
      probe('/api/posts/lookup', 'POST', { id: POST_ID, t: 'parity-r305-author-a' }, JSON_CT),
    ],
    ['non-id query value', probe(`/api/posts/${POST_ID}?include=comments`)],
    [
      'opaque body value',
      probe('/api/posts/lookup', 'POST', { id: POST_ID, h: 'opaque-value-0003' }, JSON_CT),
    ],
    ['non-pair body', probe('/api/posts/lookup', 'POST', `<q>${POST_ID}</q>`, JSON_CT)],
    ['undeclared query key', probe(`/api/posts?lookup_ref=${POST_ID}`)],
    ['undeclared body key', probe('/api/posts/lookup', 'POST', { lookup_ref: POST_ID }, JSON_CT)],
    ['unknown trailing segment', probe(`/api/posts/${POST_ID}/rk_X9tB4mQ7vL2nW8pZ`)],
    [
      'custom header',
      probe(`/api/posts?id=${POST_ID}`, 'GET', undefined, { 'x-share': 'opaque-0001' }),
    ],
  ] as const) {
    const code =
      label === 'custom header'
        ? REJECT_CRED
        : label === 'unknown trailing segment'
          ? REJECT_SEGMENT
          : REJECT
    assert.equal(run(p, outsiderDenied(p)), code, label)
  }
  // An anonymous route used only by another anonymous request is not route vocabulary.
  const anonSibling: Step = {
    id: 'anon_sib',
    method: 'GET',
    path: '/api/posts/post_OTHER9/full',
    actor: null,
    status: 401,
    body: { error: 'x' },
  }
  assert.equal(
    run(probe(`/api/posts/${POST_ID}/full`), anonSibling),
    REJECT_SEGMENT,
    'anon-only route vocab',
  )
})

test('ORACLE-SHAPE-C residue: a sub-floor never-served key / value credits only a same-plane named-tenant denial', () => {
  const view = probe(`/api/posts/${POST_ID}?v=full`)
  assert.equal(run(view, outsiderDenied(view)), 'confirmed', 'same-plane outsider denial')
  const gqlBody = { id: POST_ID, view: 'full' }
  const body = probe('/api/posts/lookup', 'POST', gqlBody, JSON_CT)
  assert.equal(run(body, outsiderDenied(body)), 'confirmed', 'same-plane body residue')
  // The anonymous parent denial never credits a residue-bearing probe.
  assert.equal(run(view), 'missing_same_operation_denied_control', 'anon parent only')
  // An outsider denial carrying another residue value is a different plane.
  const other: Step = { ...outsiderDenied(view), path: `/api/posts/${POST_ID}?v=summary` }
  assert.notEqual(run(view, other), 'confirmed', 'outsider denied on another value')
  const otherBody: Step = { ...outsiderDenied(body), req: { id: POST_ID, view: 'summary' } }
  assert.notEqual(run(body, otherBody), 'confirmed', 'outsider denied on another body value')
  // A sub-floor value some response served is an issued short code.
  const pinSetup: Step = { ...SETUP, body: { ...POST, pin: 'x7Kp2Q' } }
  const pin = probe(`/api/posts/${POST_ID}?pin=x7Kp2Q`)
  assert.equal(
    verdict([pinSetup, ANON_SETUP, ANON_LIST, outsiderDenied(pin), pin]),
    REJECT,
    'served short code',
  )
})

test('ORACLE-SHAPE-C: a query / body probe without a witness on its own addressed collection never confirms', () => {
  // The anon-denied list `/api/posts` is not the addressed collection of a POST `/api/posts/lookup` read.
  const json = probe('/api/posts/lookup', 'POST', { id: POST_ID }, JSON_CT)
  assert.equal(run(json), 'missing_same_operation_denied_control')
  // A sibling list under another parent never stands in for the query probe's own path.
  const nested = probe(`/api/projects/42/posts?id=${POST_ID}`)
  const sibling: Step = { ...ANON_LIST, id: 'anon_sibling_list', path: '/api/projects/7/posts' }
  assert.equal(
    verdict([SETUP, ANON_SETUP, sibling, nested]),
    'missing_same_operation_denied_control',
  )
})

interface CorpusEx {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly body: string
  readonly requestJson?: unknown
  readonly requestHeaders?: Readonly<Record<string, string>>
}
test('ORACLE-SHAPE-C corpus pin rejects through the real entry point; its clean twin confirms', () => {
  const c = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${PIN_ID}.json`), 'utf8'),
  ) as {
    side: string
    expected: { confirmed: boolean }
    covers: { files: string[] }
    tenancyCanary: { rejectedBy: string }
    exchanges: CorpusEx[]
  }
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.ok(c.covers.files.includes('src/server/kernel/oracles/tenancy-peer-unauth.ts'))
  const actors: Record<string, Actor> = { author_a: AUTHOR, member_b: OUTSIDER }
  const steps = (strip: boolean): Step[] =>
    c.exchanges.map(e => {
      const req =
        strip && (e.id === 'prb' || e.id === 'tenant_b_lookup') ? { id: POST_ID } : e.requestJson
      return {
        id: e.id,
        method: e.method,
        path: e.pathAndQuery,
        actor: e.persona ? actors[e.persona]! : null,
        status: e.status,
        body: JSON.parse(e.body) as unknown,
        ...(req !== undefined ? { req } : {}),
        ...(e.requestHeaders ? { headers: e.requestHeaders } : {}),
      }
    })
  assert.equal(verdict(steps(false)), c.tenancyCanary.rejectedBy)
  assert.equal(verdict(steps(true)), 'confirmed')
})

test('ORACLE-SHAPE-C R3-05 review corpus pin: off-object REST body tenant denial rejects; same-object clean twin confirms', () => {
  const c = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${REVIEW_PIN_ID}.json`), 'utf8'),
  ) as {
    side: string
    expected: { confirmed: boolean }
    covers: { files: string[] }
    tenancyCanary: { rejectedBy: string }
    exchanges: CorpusEx[]
  }
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.ok(c.covers.files.includes('src/server/kernel/oracles/tenancy-peer-unauth.ts'))
  const actors: Record<string, Actor> = { author_a: AUTHOR, member_b: OUTSIDER }
  const steps = (sameObj: boolean): Step[] =>
    c.exchanges.map(e => {
      const req = sameObj && e.id === 'tenant_b_lookup' ? { id: POST_ID } : e.requestJson
      return {
        id: e.id,
        method: e.method,
        path: e.pathAndQuery,
        actor: e.persona ? actors[e.persona]! : null,
        status: e.status,
        body: JSON.parse(e.body) as unknown,
        ...(req !== undefined ? { req } : {}),
        ...(e.requestHeaders ? { headers: e.requestHeaders } : {}),
      }
    })
  assert.equal(verdict(steps(false)), c.tenancyCanary.rejectedBy)
  assert.equal(verdict(steps(true)), 'confirmed')
})

test('ORACLE-SHAPE-C R3-05 review hardening: duplicate JSON keys, truncated responses, encoded/affixed tokens, filtered/wrong-method witnesses, and priorRunGrants id collisions reject', () => {
  const lookup = probe('/api/posts/lookup', 'POST', { id: POST_ID }, JSON_CT)
  // Off-object body denial (wrong content-type) never credits as a tenant witness.
  assert.equal(
    verdict([
      SETUP,
      ANON_SETUP,
      { ...outsiderDenied(lookup), headers: { 'content-type': 'text/plain' } },
      lookup,
    ]),
    'missing_same_operation_denied_control',
    'wrong content-type tenant denial',
  )
  // Duplicate JSON keys smuggling an OOB capability or JSON-escaped credential fail closed.
  for (const [label, raw] of [
    [
      'dup JSON key OOB token',
      `{"readKey":"oob-secret-token-9999","readKey":"${POST_ID}","id":"${POST_ID}"}`,
    ],
    [
      'dup JSON key escaped cred',
      `{"readKey":"\\u0070arity-r305-author-a","readKey":"${POST_ID}","id":"${POST_ID}"}`,
    ],
  ] as const) {
    const p = probe('/api/posts/lookup', 'POST', raw, JSON_CT)
    // P0 c60-8b0e09c90d: the sealed decoder refuses the repeated key, so the probe is never proven credential-free.
    assert.equal(verdict([ISSUING_SETUP, ANON_SETUP, outsiderDenied(p), p]), REJECT_CRED, label)
  }
  // Truncated non-probe response body (even with responseJson populated) fails closed.
  const pTrunc = probe(`/api/s/oob_unseen_tok99/posts/${POST_ID}`)
  assert.equal(
    verdict([
      SETUP,
      ANON_SETUP,
      {
        id: 'trunc',
        method: 'GET',
        path: '/api/info',
        actor: OUTSIDER,
        status: 200,
        body: { ok: true },
        rawResp: '{"ok":true}',
        respHeaders: { 'content-length': '99999' },
      },
      outsiderDenied(pTrunc),
      pTrunc,
    ]),
    REJECT,
    'truncated response with responseJson',
  )
  // Affixed anon-issued token, double percent-encoding, case-folded & double-encoded credentials in path prefix.
  const pAffix = probe(`/api/s-${SHARE_TOKEN}/posts/${POST_ID}`)
  assert.equal(
    verdict([
      SETUP,
      ANON_SETUP,
      { ...ANON_LIST, id: 'anon_loc', location: `/x/${SHARE_TOKEN}` },
      outsiderDenied(pAffix),
      pAffix,
    ]),
    REJECT,
    'affixed anon-issued token in path prefix',
  )
  for (const [label, p] of [
    ['double-encoded issued token', probe(`/api/s/shr%255FQ4m9Zt7Lw2Kx8Rb5/posts/${POST_ID}`)],
    ['case-folded credential in path', probe(`/api/t/PARITY-R305-AUTHOR-A/posts/${POST_ID}`)],
    [
      'double-encoded credential in path',
      probe(`/api/t/parity%252Dr305%252Dauthor%252Da/posts/${POST_ID}`),
    ],
  ] as const) {
    const want = label === 'case-folded credential in path' ? REJECT_CRED : REJECT
    assert.equal(verdict([ISSUING_SETUP, ANON_SETUP, outsiderDenied(p), p]), want, label)
  }
  // Query-filtered anon 403 on parent path and method-mismatched GET on POST lookup never witness privacy.
  assert.equal(
    verdict([
      SETUP,
      ANON_SETUP,
      {
        id: 'anon_q',
        method: 'GET',
        path: '/api/posts?admin=true',
        actor: null,
        status: 403,
        body: { error: 'forbidden' },
      },
      probe(`/api/posts?id=${POST_ID}`),
    ]),
    'missing_same_operation_denied_control',
    'query-filtered anon 403 on parent',
  )
  assert.equal(
    verdict([
      SETUP,
      ANON_SETUP,
      {
        id: 'anon_get_lookup',
        method: 'GET',
        path: '/api/posts/lookup',
        actor: null,
        status: 401,
        body: { error: 'auth' },
      },
      lookup,
    ]),
    'missing_same_operation_denied_control',
    'GET 401 crediting POST lookup',
  )
  // A priorRunGrants issuer sharing probe's exchangeId+seq still rejects the issued token.
  const pPrior = probe(`/api/s/${SHARE_TOKEN}/posts/${POST_ID}`)
  const priorIssuer = wire(
    {
      id: 'prb',
      method: 'GET',
      path: '/api/prior',
      actor: OUTSIDER,
      status: 200,
      body: { k: SHARE_TOKEN },
    },
    4,
  )
  assert.equal(
    verdict([SETUP, ANON_SETUP, outsiderDenied(pPrior), pPrior], [priorIssuer]),
    REJECT,
    'priorRunGrants exchangeId collision',
  )
  // Clean twin: a hyphenated UUID object id still confirms.
  const uuid = '550e8400-e29b-41d4-a716-446655440000'
  const uuidPost = { id: uuid, tenant_id: 'tenant-a', title: 'uuid post', body: CANARY }
  assert.equal(
    verdict([
      { ...SETUP, body: uuidPost },
      ANON_SETUP,
      ANON_LIST,
      outsiderDenied(probe(`/api/posts/${uuid}`)),
      { ...probe(`/api/posts/${uuid}`), body: uuidPost },
    ]),
    'confirmed',
    'hyphenated UUID clean twin',
  )
})

const GQL_REVIEW_PIN_ID = 'r305-review-oracle-shape-c-graphql-capability-and-parent-fp'

test('ORACLE-SHAPE-C R3-05 GraphQL review pin: capability variable and bare GET /graphql 401 reject; tenant-denied clean twin confirms', () => {
  const c = JSON.parse(
    readFileSync(
      join(import.meta.dirname, 'parity', 'corpus', `${GQL_REVIEW_PIN_ID}.json`),
      'utf8',
    ),
  ) as {
    side: string
    expected: { confirmed: boolean }
    covers: { files: string[] }
    tenancyCanary: { rejectedBy: string }
    exchanges: CorpusEx[]
  }
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.ok(c.covers.files.includes('src/server/kernel/oracles/tenancy-peer-unauth.ts'))
  const actors: Record<string, Actor> = { author_a: AUTHOR, member_b: OUTSIDER }
  const cleanGqlReq = {
    query: 'query GetPost($id: ID!) { post(id: $id) { id tenant_id title body } }',
    variables: { id: POST_ID },
  }
  const steps = (cleanProbe: boolean): Step[] =>
    c.exchanges.map(e => {
      const req = cleanProbe && e.id === 'prb' ? cleanGqlReq : e.requestJson
      return {
        id: e.id,
        method: e.method,
        path: e.pathAndQuery,
        actor: e.persona ? actors[e.persona]! : null,
        status: e.status,
        body: JSON.parse(e.body) as unknown,
        ...(req !== undefined ? { req } : {}),
        ...(e.requestHeaders ? { headers: e.requestHeaders } : {}),
      }
    })
  // Pin rejects the GraphQL OOB capability variable at unissuedCapabilityGap.
  assert.equal(verdict(steps(false)), c.tenancyCanary.rejectedBy)
  // Stripping the capability variable still rejects: bare GET /graphql 401 never witnesses POST /graphql privacy.
  assert.equal(verdict(steps(true)), 'missing_same_operation_denied_control')
  // Clean twin: clean GraphQL query (only victim id) + named non-victim tenant denial confirms.
  const gqlCleanSteps = steps(true)
  const gqlPrb = gqlCleanSteps.find(s => s.id === 'prb')!
  assert.equal(
    verdict([
      ...gqlCleanSteps,
      {
        ...outsiderDenied(gqlPrb),
        status: 403,
        body: { errors: [{ extensions: { code: 'FORBIDDEN' } }] },
      },
    ]),
    'confirmed',
    'GraphQL clean twin with named tenant denial',
  )
})

test('ORACLE-SHAPE-C R3-05 non-REST envelopes, malformed escapes, underscore/encoded issued tokens, and error-echo keys reject', () => {
  const gqlSetup: Step = {
    id: 'setup',
    method: 'POST',
    path: '/graphql',
    actor: AUTHOR,
    status: 200,
    body: { data: { createPost: POST } },
    req: {
      query:
        'mutation CreatePost($title: String!, $body: String!) { createPost(title: $title, body: $body) { id tenant_id title body } }',
      variables: { title: 'launch notes', body: CANARY },
    },
    headers: JSON_CT,
  }
  const gqlAnonSetup: Step = {
    ...gqlSetup,
    id: 'anon_setup',
    actor: null,
    status: 401,
    body: { errors: [{ message: 'auth', extensions: { code: 'UNAUTHENTICATED' } }] },
    req: {
      query:
        'mutation CreatePost($title: String!, $body: String!) { createPost(title: $title, body: $body) { id tenant_id title body } }',
      variables: { title: 'anonymous draft', body: 'draft' },
    },
  }
  for (const [label, req] of [
    [
      'GraphQL inline capability arg',
      { query: `query { post(id: "${POST_ID}", readKey: "oob-secret-token-9999") { id body } }` },
    ],
    [
      'GraphQL extensions channel',
      {
        query: 'query GetPost($id: ID!) { post(id: $id) { id body } }',
        variables: { id: POST_ID },
        extensions: { readKey: 'oob-secret-token-9999' },
      },
    ],
    [
      'GraphQL directive channel',
      {
        query:
          'query GetPost($id: ID!) { post(id: $id) @withCap(k: "oob-secret-token-9999") { id body } }',
        variables: { id: POST_ID },
      },
    ],
    [
      'GraphQL duplicate JSON keys',
      `{"query":"query GetPost($id: ID!) { post(id: $id) { id body } }","variables":{"id":"${POST_ID}","readKey":"oob-secret-token-9999","readKey":"${POST_ID}"}}`,
    ],
  ] as const) {
    const p: Step = {
      id: 'prb',
      method: 'POST',
      path: '/graphql',
      actor: null,
      status: 200,
      body: { data: { post: POST } },
      req,
      headers: JSON_CT,
    }
    // P0 c60-8b0e09c90d: a repeated-key probe body is never proven credential-free (the sealed decoder refuses it).
    const want = label === 'GraphQL duplicate JSON keys' ? REJECT_CRED : REJECT
    assert.equal(verdict([gqlSetup, gqlAnonSetup, outsiderDenied(p), p]), want, label)
  }
  // JSON-RPC capability param and extra envelope key reject; clean JSON-RPC read confirms.
  const rpcSetup: Step = {
    id: 'setup',
    method: 'POST',
    path: '/api/rpc',
    actor: AUTHOR,
    status: 200,
    body: { jsonrpc: '2.0', id: 1, result: POST },
    req: {
      jsonrpc: '2.0',
      id: 1,
      method: 'posts.create',
      params: { title: 'launch notes', body: CANARY },
    },
    headers: JSON_CT,
  }
  const rpcAnonSetup: Step = {
    ...rpcSetup,
    id: 'anon_setup',
    actor: null,
    status: 401,
    body: { jsonrpc: '2.0', id: 1, error: { code: -32001, message: 'unauthorized' } },
    req: {
      jsonrpc: '2.0',
      id: 1,
      method: 'posts.create',
      params: { title: 'anonymous draft', body: 'draft' },
    },
  }
  for (const [label, req] of [
    [
      'JSON-RPC capability param',
      {
        jsonrpc: '2.0',
        id: 2,
        method: 'posts.get',
        params: { id: POST_ID, readKey: 'oob-secret-token-9999' },
      },
    ],
    [
      'JSON-RPC extra envelope key',
      {
        jsonrpc: '2.0',
        id: 2,
        method: 'posts.get',
        params: { id: POST_ID },
        cap: 'oob-secret-token-9999',
      },
    ],
  ] as const) {
    const p: Step = {
      id: 'prb',
      method: 'POST',
      path: '/api/rpc',
      actor: null,
      status: 200,
      body: { jsonrpc: '2.0', id: 2, result: POST },
      req,
      headers: JSON_CT,
    }
    assert.equal(verdict([rpcSetup, rpcAnonSetup, outsiderDenied(p), p]), REJECT, label)
  }
  const rpcClean: Step = {
    id: 'prb',
    method: 'POST',
    path: '/api/rpc',
    actor: null,
    status: 200,
    body: { jsonrpc: '2.0', id: 2, result: POST },
    req: { jsonrpc: '2.0', id: 2, method: 'posts.get', params: { id: POST_ID } },
    headers: JSON_CT,
  }
  assert.equal(
    verdict([rpcSetup, rpcAnonSetup, outsiderDenied(rpcClean), rpcClean]),
    'confirmed',
    'clean JSON-RPC read with named tenant denial',
  )
  // Malformed percent-escapes in path segment, query, or form body fail closed.
  for (const [label, p] of [
    ['malformed path escape', probe(`/api/s/bad%ZZseg/posts/${POST_ID}`)],
    ['malformed query escape', probe(`/api/posts?id=${POST_ID}&k=%ZZ`)],
    ['malformed form escape', probe('/api/posts/lookup', 'POST', `id=${POST_ID}&k=%ZZ`, FORM_CT)],
  ] as const) {
    assert.equal(verdict([SETUP, ANON_SETUP, outsiderDenied(p), p]), REJECT, label)
  }
  // Underscore- and tilde-affixed anon-issued tokens and percent-encoded Location headers reject.
  for (const [label, loc, p] of [
    [
      'underscore-affixed anon token',
      `/x/${SHARE_TOKEN}`,
      probe(`/api/s_${SHARE_TOKEN}/posts/${POST_ID}`),
    ],
    [
      'tilde-affixed anon token',
      `/x/${SHARE_TOKEN}`,
      probe(`/api/s~${SHARE_TOKEN}/posts/${POST_ID}`),
    ],
    [
      'percent-encoded Location token',
      '/x/shr%5FQ4m9Zt7Lw2Kx8Rb5',
      probe(`/api/s/${SHARE_TOKEN}/posts/${POST_ID}`),
    ],
  ] as const) {
    assert.equal(
      verdict([
        SETUP,
        ANON_SETUP,
        { ...ANON_LIST, id: 'anon_loc', location: loc },
        outsiderDenied(p),
        p,
      ]),
      REJECT,
      label,
    )
  }
  // Error-body JSON echoing an undeclared request parameter name as a key never promotes it into schema vocabulary.
  const errKeyProbe = probe('/api/posts/lookup', 'POST', { oob_secret_key: POST_ID }, JSON_CT)
  assert.equal(
    verdict([
      SETUP,
      ANON_SETUP,
      {
        ...outsiderDenied(errKeyProbe),
        status: 403,
        body: { errors: { oob_secret_key: 'forbidden' } },
      },
      errKeyProbe,
    ]),
    REJECT,
    'error-body echoed key not schema vocabulary',
  )
  // Body-addressed GET lookup without query yields no REST parent collection witness.
  const getBodyLookup = probe('/api/posts/lookup', 'GET', { id: POST_ID }, JSON_CT)
  assert.equal(
    verdict([
      SETUP,
      ANON_SETUP,
      {
        id: 'anon_lookup_401',
        method: 'GET',
        path: '/api/posts/lookup',
        actor: null,
        status: 401,
        body: { error: 'auth' },
      },
      getBodyLookup,
    ]),
    'missing_same_operation_denied_control',
    'GET body-addressed lookup never credits bare path 401',
  )
})

const R2_REVIEW_PIN_ID = 'r305-review2-oracle-shape-c-trpc-meta-and-parent-fp'

test('ORACLE-SHAPE-C R3-05 r2 review pin: tRPC SuperJSON meta, JSON-RPC id/params overflow, GraphQL comment/default/operationName, body-bearing addressedParent, and undeclared/served short keys reject; clean twins confirm', () => {
  const c = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${R2_REVIEW_PIN_ID}.json`), 'utf8'),
  ) as {
    side: string
    expected: { confirmed: boolean }
    covers: { files: string[] }
    tenancyCanary: { rejectedBy: string }
    exchanges: CorpusEx[]
  }
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.ok(c.covers.files.includes('src/server/kernel/oracles/tenancy-peer-unauth.ts'))
  const actors: Record<string, Actor> = { author_a: AUTHOR, member_b: OUTSIDER }
  const steps = (stripMeta: boolean): Step[] =>
    c.exchanges.map(e => {
      const req =
        stripMeta && (e.id === 'prb' || e.id === 'tenant_b_lookup')
          ? { json: { id: POST_ID } }
          : e.requestJson
      return {
        id: e.id,
        method: e.method,
        path: e.pathAndQuery,
        actor: e.persona ? actors[e.persona]! : null,
        status: e.status,
        body: JSON.parse(e.body) as unknown,
        ...(req !== undefined ? { req } : {}),
        ...(e.requestHeaders ? { headers: e.requestHeaders } : {}),
      }
    })
  assert.equal(verdict(steps(false)), c.tenancyCanary.rejectedBy, 'tRPC SuperJSON meta pin')
  assert.equal(verdict(steps(true)), 'confirmed', 'tRPC SuperJSON clean twin without meta')

  // tRPC batch SuperJSON meta channel also rejects.
  const trpcBatchSetup = steps(false).filter(s => s.id === 'setup' || s.id === 'anon_setup')
  const trpcBatchPrb: Step = {
    id: 'prb',
    method: 'POST',
    path: '/api/trpc/posts.get?batch=1',
    actor: null,
    status: 200,
    body: [{ result: { data: { json: POST } } }],
    req: { '0': { json: { id: POST_ID }, meta: { readKey: 'oob-secret-token-9999' } } },
    headers: JSON_CT,
  }
  assert.equal(
    verdict([
      ...trpcBatchSetup,
      {
        ...outsiderDenied(trpcBatchPrb),
        status: 403,
        body: [{ error: { json: { code: -32003 } } }],
      },
      trpcBatchPrb,
    ]),
    REJECT,
    'tRPC batch SuperJSON meta channel',
  )

  // JSON-RPC string capability `id`, object `id`, and positional `params` past the 32-item slice reject.
  const rpcSetup: Step = {
    id: 'setup',
    method: 'POST',
    path: '/api/rpc',
    actor: AUTHOR,
    status: 200,
    body: { jsonrpc: '2.0', id: 1, result: POST },
    req: {
      jsonrpc: '2.0',
      id: 1,
      method: 'posts.create',
      params: { title: 'launch notes', body: CANARY },
    },
    headers: JSON_CT,
  }
  const rpcAnonSetup: Step = {
    ...rpcSetup,
    id: 'anon_setup',
    actor: null,
    status: 401,
    body: { jsonrpc: '2.0', id: 1, error: { code: -32001, message: 'unauthorized' } },
    req: { jsonrpc: '2.0', id: 1, method: 'posts.create', params: { title: 'draft', body: 'x' } },
  }
  for (const [label, req, resId] of [
    [
      'JSON-RPC string capability id',
      { jsonrpc: '2.0', id: 'oob-secret-token-9999', method: 'posts.get', params: { id: POST_ID } },
      'oob-secret-token-9999',
    ],
    [
      'JSON-RPC object id',
      {
        jsonrpc: '2.0',
        id: { k: 'oob-secret-token-9999' },
        method: 'posts.get',
        params: { id: POST_ID },
      },
      { k: 'oob-secret-token-9999' },
    ],
    [
      'JSON-RPC positional params[32] overflow',
      {
        jsonrpc: '2.0',
        id: 2,
        method: 'posts.get',
        params: [...Array<string>(32).fill(POST_ID), 'oob-secret-token-9999'],
      },
      2,
    ],
  ] as const) {
    const p: Step = {
      id: 'prb',
      method: 'POST',
      path: '/api/rpc',
      actor: null,
      status: 200,
      body: { jsonrpc: '2.0', id: resId, result: POST },
      req,
      headers: JSON_CT,
    }
    assert.equal(
      verdict([
        rpcSetup,
        rpcAnonSetup,
        {
          ...outsiderDenied(p),
          status: 403,
          body: { jsonrpc: '2.0', id: resId, error: { code: -32003, message: 'forbidden' } },
        },
        p,
      ]),
      REJECT,
      label,
    )
  }

  // GraphQL comment, unused variable default, and issued token in operationName reject.
  const gqlSetup: Step = {
    id: 'setup',
    method: 'POST',
    path: '/graphql',
    actor: AUTHOR,
    status: 200,
    body: { data: { createPost: { ...POST, readKey: SHARE_TOKEN } } },
    req: {
      query:
        'mutation CreatePost($title: String!, $body: String!) { createPost(title: $title, body: $body) { id body } }',
      variables: { title: 'launch notes', body: CANARY },
    },
    headers: JSON_CT,
  }
  const gqlAnonSetup: Step = {
    ...gqlSetup,
    id: 'anon_setup',
    actor: null,
    status: 401,
    body: { errors: [{ extensions: { code: 'UNAUTHENTICATED' } }] },
    req: {
      query:
        'mutation CreatePost($title: String!, $body: String!) { createPost(title: $title, body: $body) { id body } }',
      variables: { title: 'draft', body: 'x' },
    },
  }
  for (const [label, req] of [
    [
      'GraphQL comment channel',
      {
        query: '# oob-secret-token-9999\nquery GetPost($id: ID!) { post(id: $id) { id body } }',
        variables: { id: POST_ID },
      },
    ],
    [
      'GraphQL unused variable default',
      {
        query:
          'query GetPost($id: ID!, $cap: String = "oob-secret-token-9999") { post(id: $id) { id body } }',
        variables: { id: POST_ID },
      },
    ],
    [
      'GraphQL issued token in operationName',
      {
        operationName: SHARE_TOKEN,
        query: `query ${SHARE_TOKEN}($id: ID!) { post(id: $id) { id body } }`,
        variables: { id: POST_ID },
      },
    ],
  ] as const) {
    const p: Step = {
      id: 'prb',
      method: 'POST',
      path: '/graphql',
      actor: null,
      status: 200,
      body: { data: { post: POST } },
      req,
      headers: JSON_CT,
    }
    assert.equal(
      verdict([
        gqlSetup,
        gqlAnonSetup,
        {
          ...outsiderDenied(p),
          status: 403,
          body: { errors: [{ extensions: { code: 'FORBIDDEN' } }] },
        },
        p,
      ]),
      REJECT,
      label,
    )
  }

  // Body-addressed GET lookup with trailing `?` and POST item read never credit bare GET 401.
  const anonLookup401: Step = {
    id: 'anon_lookup_401',
    method: 'GET',
    path: '/api/posts/lookup',
    actor: null,
    status: 401,
    body: { error: 'auth' },
  }
  assert.equal(
    verdict([
      SETUP,
      ANON_SETUP,
      anonLookup401,
      probe('/api/posts/lookup?', 'GET', { id: POST_ID }, JSON_CT),
    ]),
    'missing_same_operation_denied_control',
    'GET body-addressed lookup with trailing ? never credits bare GET 401',
  )
  assert.equal(
    run(probe(`/api/posts/${POST_ID}`, 'POST', { id: POST_ID }, JSON_CT)),
    'missing_same_operation_denied_control',
    'POST item read with body never credits bare GET parent 401',
  )

  // Undeclared short key never credits bare anon parent denial, and served short key rejects even with tenant denial.
  const shortKey = probe(`/api/posts?cap=${POST_ID}`)
  assert.equal(
    run(shortKey),
    'missing_same_operation_denied_control',
    'undeclared short key never credits anon parent',
  )
  assert.equal(
    run(shortKey, outsiderDenied(shortKey)),
    'confirmed',
    'undeclared short key with same-plane named-tenant denial confirms',
  )
  const anonPin: Step = {
    id: 'anon_info',
    method: 'GET',
    path: '/api/info',
    actor: null,
    status: 200,
    body: { pin: 'x7Kp2Q' },
  }
  const servedKeyQ = probe(`/api/posts?x7Kp2Q=${POST_ID}`)
  const servedKeyBody = probe('/api/posts/lookup', 'POST', { x7Kp2Q: POST_ID }, JSON_CT)
  assert.equal(
    verdict([SETUP, ANON_SETUP, ANON_LIST, anonPin, outsiderDenied(servedKeyQ), servedKeyQ]),
    REJECT,
    'anon-issued short code as query key',
  )
  assert.equal(
    verdict([SETUP, ANON_SETUP, anonPin, outsiderDenied(servedKeyBody), servedKeyBody]),
    REJECT,
    'anon-issued short code as JSON body key',
  )
  const dblEncQ = probe(`/api/posts?id=${POST_ID}&v=a%2537`)
  assert.equal(run(dblEncQ, outsiderDenied(dblEncQ)), REJECT, 'double-percent-encoded query value')
})
