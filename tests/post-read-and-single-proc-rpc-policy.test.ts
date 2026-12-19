/**
 * Track 4 (R3-05): structural single-procedure RPC policy binding (4B) and credit-only read-only `POST` query semantics (4A).
 *
 * 4B: `declaredPolicyRuleFailure` binds a declared rule only to ONE decoded operation (`isSingleOperation`: non-empty
 * `opId` elided from the canonical key, never a batch); a path-encoded RPC procedure additionally needs a literal final
 * pattern segment. The clean wire refusal predicate admits the same single-procedure identity.
 * 4A: `provenReadOnlyQuery` credits a REST `POST` probe as a read ONLY on a declared `read` rule with a clean `200`, no
 * `Location` / `Set-Cookie`, no primary id beyond the earlier byte-identical privileged control, and an exact same-actor
 * replay. Rejecting clean-twin FP pins (a)-(d) and confirming true-miss pins (e).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { loadRolePolicySource } from '../src/server/app/cli/policy-cli.ts'
import {
  armDeclaredRolePolicy,
  declaredPolicyOf,
  disarmDeclaredRolePolicy,
  type DeclaredPolicyResolution,
} from '../src/server/boundary/policy/declared-role-policy.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { wireRefusalStanding } from '../src/server/kernel/support/clean-wire-refusal.ts'
import { declaredPolicyRuleFailure } from '../src/server/kernel/support/declared-policy-binding.ts'

const ORIGIN = 'http://127.0.0.1:4412'
const DIGEST = 'a'.repeat(64)
type Persona = 'owner_a' | 'member_a' | null
const PERSONA = {
  owner_a: { role: 'owner', auth: 'Bearer t4-owner-a-token' },
  member_a: { role: 'member', auth: 'Bearer t4-member-a-token' },
} as const

interface ExOpts {
  readonly status?: number
  readonly requestBody?: unknown
  readonly responseHeaders?: Record<string, string>
}
function ex(
  id: string,
  seq: number,
  method: string,
  path: string,
  persona: Persona,
  body: unknown,
  o: ExOpts = {},
): IntraTenantRbacExchange {
  const p = persona ? PERSONA[persona] : null
  const reqCt: Record<string, string> =
    o.requestBody !== undefined ? { 'content-type': 'application/json' } : {}
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { ...(p ? { authorization: p.auth } : {}), ...reqCt },
    ...(o.requestBody !== undefined ? { requestBody: o.requestBody } : {}),
    status: o.status ?? 200,
    responseHeaders: { 'content-type': 'application/json', ...o.responseHeaders },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: persona,
    actorTenant: persona ? 'tenant-a' : null,
    actorRole: p?.role ?? null,
  }
}
const factOf = (e: IntraTenantRbacExchange): FactExchange =>
  buildOracleFactGraph([e]).exchangesById.get(oracleFactId(e))!

const rule = (operationKey: string, pathPattern: string, effect: 'read' | 'write') => ({
  operationKey,
  policyRuleId: 'r1',
  policyDigest: DIGEST,
  pathPattern,
  effect,
})
const bindCode = (f: FactExchange, pathPattern: string, effect: 'read' | 'write' = 'write') =>
  declaredPolicyRuleFailure(rule(f.operationKey, pathPattern, effect), f, f.isReadOperation)
    ?.code ?? null

// ---- Track 4B: structural single-procedure binding ----

const PURGE = '/api/trpc/admin.purgeAudit'
const trpcPurge = ex(
  't1',
  1,
  'POST',
  PURGE,
  'member_a',
  { result: { data: { ok: 1 } } },
  {
    requestBody: { json: { days: 3 } },
  },
)

test('4B: a single tRPC procedure binds its literal rule; REST slot rules still bind', () => {
  assert.equal(bindCode(factOf(trpcPurge), PURGE), null)
  const rest = factOf(ex('r1', 1, 'POST', '/api/orgs/org-a/keys/rotate', 'member_a', { ok: 1 }))
  assert.equal(bindCode(rest, '/api/orgs/:org/keys/rotate'), null)
  assert.equal(bindCode(rest, '/api/orgs/**'), null)
})

test('4B pin (a): tRPC wildcard / globstar / slot policy and batched calls never bind', () => {
  const f = factOf(trpcPurge)
  for (const p of ['/api/trpc/*', '/api/trpc/**', '/api/trpc/:proc', '/api/trpc/{proc}', '/api/**'])
    assert.equal(bindCode(f, p), 'premise_operation_mismatch', p)
  const read = (path: string) =>
    factOf(ex('b', 1, 'GET', path, 'member_a', [{ result: { data: { rows: [] } } }]))
  const multi = read('/api/trpc/admin.auditLog,admin.users?batch=1&input=%7B%7D')
  assert.equal(multi.isBatch, true)
  assert.equal(
    bindCode(multi, '/api/trpc/admin.auditLog,admin.users', 'read'),
    'premise_operation_mismatch',
  )
  // One procedure framed as a batch shares the single call's operation key: only the decoded batch flag tells them apart.
  const framed = read('/api/trpc/admin.auditLog?batch=1&input=%7B%7D')
  const single = read('/api/trpc/admin.auditLog?input=%7B%7D')
  assert.equal(framed.operationKey, single.operationKey)
  assert.equal(bindCode(framed, '/api/trpc/admin.auditLog', 'read'), 'premise_operation_mismatch')
  assert.equal(bindCode(single, '/api/trpc/admin.auditLog', 'read'), null)
})

test('4B pin (b): a GraphQL `#opId` key never binds a path rule, even a literal one', () => {
  const gql = factOf(
    ex(
      'g',
      1,
      'POST',
      '/graphql',
      'member_a',
      { data: { users: [{ id: 'u1' }] } },
      {
        requestBody: { query: 'query AdminUsers { users { id } }', operationName: 'AdminUsers' },
      },
    ),
  )
  assert.ok(gql.operationKey.includes('#'))
  assert.equal(bindCode(gql, '/graphql', 'read'), 'premise_operation_mismatch')
  // A forged premise key without the suffix still fails on the probe's own decoded identity.
  const forged = declaredPolicyRuleFailure(rule('POST /graphql', '/graphql', 'read'), gql, true)
  assert.equal(forged?.code, 'premise_operation_mismatch')
})

test('4B: the clean wire refusal admits one refused tRPC procedure, never a batch or GraphQL', () => {
  const refused = (path: string, body: unknown, method = 'GET', requestBody?: unknown) =>
    wireRefusalStanding(
      factOf(ex('x', 1, method, path, 'member_a', body, { status: 403, requestBody })),
      'denied_or_not_found',
      'complete',
    ).kind
  const err = { error: { json: { code: -32003, message: 'FORBIDDEN' } } }
  assert.equal(refused('/api/trpc/admin.auditLog?input=%7B%7D', err), 'refused_complete')
  assert.equal(refused('/api/trpc/admin.auditLog?batch=1&input=%7B%7D', [err]), 'full_issuer')
  assert.equal(
    refused('/api/trpc/admin.auditLog?input=%7B%7D', { result: { data: { rows: [1] } } }),
    'full_issuer',
  )
  const gqlQuery = { query: 'query AdminUsers { users { id } }', operationName: 'AdminUsers' }
  const gqlErr = { errors: [{ message: 'forbidden' }] }
  assert.equal(refused('/graphql', gqlErr, 'POST', gqlQuery), 'full_issuer')
})

// ---- Track 4A + end-to-end kernel pins (host-bound premise under an armed policy) ----

const SEARCH = '/api/orgs/org-a/reports/search'
const AUDIT = '/api/trpc/admin.auditLog'
const POLICY = {
  schema: 'kovo.role-policy/v1',
  rules: [
    {
      id: 'reports-search',
      summary: 'Only owners search org reports',
      methods: ['POST'],
      pathPatterns: ['/api/orgs/:org/reports/search'],
      requiredRole: 'owner',
      effect: 'read',
    },
    {
      id: 'audit-log',
      summary: 'Only owners read the audit log procedure',
      methods: ['GET'],
      pathPatterns: [AUDIT],
      requiredRole: 'owner',
      effect: 'read',
    },
  ],
}
function hostPremise(probe: IntraTenantRbacExchange): DeclaredPolicyResolution {
  disarmDeclaredRolePolicy()
  armDeclaredRolePolicy(loadRolePolicySource({ kind: 'inline', doc: POLICY, label: 't4' }), [
    ORIGIN,
  ])
  try {
    return declaredPolicyOf(
      probe,
      () => factOf(probe),
      () => undefined,
    )
  } finally {
    disarmDeclaredRolePolicy()
  }
}
function verdict(input: Omit<IntraTenantRbacInput, 'premise'>) {
  const r = hostPremise(input.probeExchange)
  assert.equal(r.kind, 'bound', JSON.stringify(r))
  const premise = (r as Extract<DeclaredPolicyResolution, { kind: 'bound' }>).premise
  return evaluateIntraTenantRbac({ ...input, premise: premise as IntraTenantRolePremise })
}

const ROWS = {
  results: [
    { id: 'rpt_1a', title: 'q3 margin' },
    { id: 'rpt_2b', title: 'q3 churn' },
  ],
}
const QUERY = { q: 'q3' }
interface SearchOpts {
  readonly probe?: unknown
  readonly probeOpts?: ExOpts
  readonly replay?: unknown | null
  readonly replayPersona?: Persona
}
function searchInput(o: SearchOpts = {}): Omit<IntraTenantRbacInput, 'premise'> {
  const priv = ex('owner_search', 1, 'POST', SEARCH, 'owner_a', ROWS, { requestBody: QUERY })
  const probe = ex('prb', 2, 'POST', SEARCH, 'member_a', o.probe ?? ROWS, {
    requestBody: QUERY,
    ...o.probeOpts,
  })
  const anon = ex(
    'denied',
    3,
    'POST',
    SEARCH,
    null,
    { error: 'authentication_required' },
    {
      status: 401,
      requestBody: QUERY,
    },
  )
  const replay =
    o.replay === null
      ? []
      : [
          ex(
            'replay',
            4,
            'POST',
            SEARCH,
            o.replayPersona ?? 'member_a',
            o.replay ?? o.probe ?? ROWS,
            {
              requestBody: QUERY,
              ...o.probeOpts,
            },
          ),
        ]
  return {
    probeExchange: probe,
    privilegedControlExchange: priv,
    anonExchanges: [anon],
    transcript: [priv, anon, ...replay],
    targetTenant: 'tenant-a',
  }
}

test('4A pin (e): a true read-only POST RBAC miss confirms on the read-BFLA arm', () => {
  const v = verdict(searchInput())
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.evidence.premiseKind, 'declared_policy')
  assert.equal(v.evidence.readbackVerified, false)
})

test('4A pin (c): a benign mutating POST (201 / Location / Set-Cookie / new id / replay drift) is never credited', () => {
  const cases: Array<[string, SearchOpts]> = [
    ['201 created', { probeOpts: { status: 201 } }],
    [
      'Location',
      { probeOpts: { responseHeaders: { location: '/api/orgs/org-a/reports/rpt_9z' } } },
    ],
    ['Set-Cookie', { probeOpts: { responseHeaders: { 'set-cookie': 'sid=t4; Path=/' } } }],
    ['new primary id', { probe: { results: [...ROWS.results, { id: 'rpt_9z', title: 'new' }] } }],
    ['replay drift', { replay: { results: [ROWS.results[0]] } }],
    ['no replay', { replay: null }],
    ['replay by another actor', { replayPersona: 'owner_a' }],
    ['id-free answer', { probe: { ok: true, queued: 2 }, replay: { ok: true, queued: 2 } }],
  ]
  // Uncredited, the declared `read` rule never binds the decoded write: every variant fails at the premise.
  for (const [name, o] of cases) {
    const v = verdict(searchInput(o))
    assert.deepEqual([v.confirmed, v.rejectedBy], [false, 'premise_operation_mismatch'], name)
  }
})

test('4A pin (d): an authorized row-filtered search POST rejects on read parity', () => {
  const filtered = { results: [ROWS.results[0]] }
  const v = verdict(searchInput({ probe: filtered, replay: filtered }))
  assert.deepEqual([v.confirmed, v.rejectedBy], [false, 'read_only_response_mismatch'], v.reason)
})

test('4B pin (e): a true single-procedure RPC RBAC miss confirms; its batch twin does not bind', () => {
  const log = { result: { data: { json: { events: [{ id: 'evt_1a', action: 'export' }] } } } }
  const path = `${AUDIT}?input=%7B%22json%22%3A%7B%7D%7D`
  const priv = ex('owner_read', 1, 'GET', path, 'owner_a', log)
  const probe = ex('prb', 2, 'GET', path, 'member_a', log)
  const anon = ex(
    'denied',
    3,
    'GET',
    path,
    null,
    { error: { json: { code: -32001 } } },
    {
      status: 401,
    },
  )
  const input = {
    probeExchange: probe,
    privilegedControlExchange: priv,
    anonExchanges: [anon],
    transcript: [priv, anon],
    targetTenant: 'tenant-a',
  }
  const v = verdict(input)
  assert.equal(v.confirmed, true, v.reason)
  const batched = ex('prb_b', 2, 'GET', `${path}&batch=1`, 'member_a', [log])
  assert.deepEqual(hostPremise(batched), { kind: 'unbound', reason: 'no_matching_rule' })
})

test('parity corpus prim-t4-post-read-trpc-policy-fp: every g2Pin replays its pinned verdict (@kernel)', () => {
  const url = new URL('./parity/corpus/prim-t4-post-read-trpc-policy-fp.json', import.meta.url)
  const c = JSON.parse(readFileSync(url, 'utf8')) as {
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly g2Pins: readonly {
      readonly id: string
      readonly side: 'fp' | 'tp'
      readonly expectedRejectedBy?: string
      readonly input: IntraTenantRbacInput
    }[]
  }
  assert.deepEqual([c.side, c.expected.confirmed], ['fp', false])
  assert.ok(c.g2Pins.some(p => p.side === 'fp') && c.g2Pins.some(p => p.side === 'tp'))
  for (const p of c.g2Pins) {
    const v = evaluateIntraTenantRbac(p.input)
    assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
    if (p.expectedRejectedBy) assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
  }
})
