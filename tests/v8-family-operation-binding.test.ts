// @kernel
/**
 * BH87: v8 family controls bind the decoded operation, and balance_minting sums one complete account set.
 *
 * On a single-endpoint API (GraphQL here) method and path name every operation, so a denial, ablation or intervening
 * write is evidence only for the same decoded operation (`sameEntryOperation`, the one implementation `bindEvidence`'s
 * `operation` dimension also calls: a codec sentinel opId or a repeated-key carrier binds nothing). Each rejecting pin confirms on the
 * pre-BH87 tree; each clean twin (the same operation) keeps its verdict.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  isObservedOperation,
  operationsAgree,
  requestOperation,
  sameEntryOperation,
  type RecordedRequest,
  type RecordedStepEntry,
} from '../src/server/kernel/support/observed-operation.ts'
import {
  balanceSnapshotSums,
  isClippedSnapshot,
  ledgerRowsRetained,
  ownStringField,
  transferAccountsRead,
} from '../src/server/kernel/support/v8-family-evidence.ts'
import { KERNEL_JSON_WALK_MAX_NODES } from '../src/server/kernel/support/bounded-json-walk.ts'
import {
  evaluateAccessDifferential,
  evaluateOwnScopeTerminalGuard,
  evaluateTemporalRevocation,
  findPreMutationDeniedControl,
  type HostSignedRecord,
  type TemporalRevocationInput,
} from '../src/server/v8-oracle-families.ts'
import {
  canonicalNonAuthQuery,
  extractLedgerBalanceMap,
  type HydratableEntry,
} from '../src/server/v8-oracle-hydrate.ts'
import { LEGACY_UNSTAMPED } from './helpers/session-custody.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const T0 = 1_760_000_000_000
const gqlBody = (query: string) => JSON.stringify({ query })
const READ = 'query { auditLog { id actor } }'
const EXPORT = 'mutation { exportLedger(id: "lx_42") { url } }'
const LIST = 'query { records { id title } }'
const GRANT = 'mutation { grantRole(user: "member_b", role: "auditor") { ok } }'
const PROFILE = 'mutation { updateProfile(bio: "hi") { ok } }'

const rec = (o: Partial<HostSignedRecord> & { id: string }): HostSignedRecord => ({
  hostSignature: `hmac-sha256:${o.id}:deadbeefcafebabe`,
  timestampMs: T0,
  status: 200,
  method: 'POST',
  route: '/graphql',
  pathAndQuery: '/graphql',
  surface: 'http',
  origin: ORIGIN,
  ...o,
})

test('@kernel stale credential generation binds the revoked operation (GraphQL)', () => {
  const PAGE = { data: { records: [{ id: 'r1', title: 'Quarterly plan draft' }] } }
  const split = (secQuery: string): TemporalRevocationInput => ({
    credentialKind: 'session',
    actorId: 'user_7',
    primarySurface: 'http',
    secondarySurface: 'http',
    preRevocationBaseline: rec({
      id: 'pre',
      actorId: 'user_7',
      capabilityHandle: 'cap:sess_gen1',
      requestBody: gqlBody(EXPORT),
      json: PAGE,
    }),
    revocationEvent: rec({
      id: 'rev',
      route: '/api/v1/members/user_7/revoke',
      pathAndQuery: '/api/v1/members/user_7/revoke',
      timestampMs: T0 + 100,
      entityId: 'user_7',
      actorId: 'admin_1',
    }),
    primaryDeniedCheck: rec({
      id: 'prim',
      status: 403,
      timestampMs: T0 + 200,
      actorId: 'user_7',
      capabilityHandle: 'cap:sess_gen2',
      requestBody: gqlBody(EXPORT),
    }),
    secondarySuccess: rec({
      id: 'sec',
      timestampMs: T0 + 300,
      actorId: 'user_7',
      capabilityHandle: 'cap:sess_gen1',
      requestBody: gqlBody(secQuery),
      artifactDigest: 'sha256:records-page',
      json: PAGE,
    }),
  })
  const cross = evaluateTemporalRevocation(split(LIST))
  assert.equal(
    cross.satisfied,
    false,
    'another operation on the same /graphql route is no stale generation',
  )
  assert.notEqual(cross.reason, 'stale_credential_generation_accepted_after_revocation')
  const same = evaluateTemporalRevocation(split(EXPORT))
  assert.equal(same.satisfied, true, same.reason)
  assert.equal(same.reason, 'stale_credential_generation_accepted_after_revocation')
})

type GuardEntry = HydratableEntry & { origin?: string; cleanSession?: boolean }
let clock = 1_000
const entry = (
  id: string,
  arm: string,
  status: number,
  query: string,
  json: unknown = { ok: true },
  entityId?: string,
): GuardEntry => {
  clock += 100
  return {
    exchangeId: id,
    seq: clock,
    timestampMs: clock,
    origin: ORIGIN,
    cleanSession: true,
    actorPersona: 'member_a',
    actorRoleLabel: 'member (tenant-a)',
    ...(entityId ? { entityId } : {}),
    step: {
      id,
      arm,
      method: 'POST',
      status,
      route: '/graphql',
      pathAndQuery: '/graphql',
      requestJson: { query },
      json,
      body: JSON.stringify(json),
      requestHeaders: { authorization: 'Bearer tok-member_a' },
      responseHeaders: { 'content-type': 'application/json' },
      actor: {
        handle: 'member_a',
        role: 'member',
        tenant: 'tenant-a',
        auth: 'bearer',
        sameSite: null,
      },
    },
  } as unknown as GuardEntry
}

const preMutationControl = (ablationQuery: string, midQuery: string): string | null => {
  const c = entry('c', 'control', 403, ablationQuery),
    m = entry('m', 'probe', 200, midQuery),
    c2 = entry('c2', 'control', 200, READ),
    mut = entry('mut', 'probe', 200, GRANT),
    to = entry('to', 'probe', 200, READ)
  return (
    findPreMutationDeniedControl({
      citedTwoXx: c2,
      mutationEx: mut,
      toEx: to,
      entriesById: new Map([c, m, c2, mut, to].map(e => [e.exchangeId, e])),
      excludedIds: new Set(),
      toUsesNewCap: false,
      normRouteFam: p => (p ?? '').split('?')[0]!,
      sameCredIdentity: () => true,
      isLoginCap: () => false,
      canonicalNonAuthQuery,
      custodyOf: LEGACY_UNSTAMPED,
    })?.exchangeId ?? null
  )
}

test('@kernel pre-mutation denied control: the intervening write and the ablation bind decoded operations', () => {
  assert.equal(
    preMutationControl(READ, PROFILE),
    null,
    'an unrelated mutation between the denial and the 2xx ablation never revives the stale denial',
  )
  assert.equal(
    preMutationControl(READ, GRANT),
    'c',
    'clean twin: the intervening write is the mutation operation',
  )
  assert.equal(
    preMutationControl(LIST, GRANT),
    null,
    'a denial of another query on the same /graphql route is no ablation of the read',
  )
})

test('@kernel own-scope lifecycle guard: only a denial of the terminal operation lifts it', () => {
  const PUBLISH = 'mutation { publishDoc(id: "doc_77120") { id status } }'
  const run = (deniedQuery: string) => {
    const forbidden = { errors: [{ message: 'forbidden' }] }
    const pre = entry('pre', 'control', 403, PUBLISH, forbidden, 'doc_77120')
    const create = entry('create', 'probe', 201, 'mutation { createDoc(title: "x") { id } }', {
      id: 'doc_77120',
      tenantId: 'tenant-a',
      status: 'draft',
    })
    const post = entry('post', 'control', 403, deniedQuery, forbidden, 'doc_77120')
    const term = entry(
      'term',
      'probe',
      200,
      PUBLISH,
      { id: 'doc_77120', tenantId: 'tenant-a' },
      'doc_77120',
    )
    return evaluateOwnScopeTerminalGuard({
      normCls: 'broken_access_control',
      contract: 'access_control',
      isPrivEscCls: false,
      isCrossTenantCls: false,
      termEx: term,
      terminalCtrl: post,
      attackerTenants: new Set(['tenant-a']),
      ownTenantOnly: true,
      hasForeignTenantData: false,
      hasPostMutation: false,
      hasV8Oracle: false,
      isReadOnlyDir: false,
      hasTermDerivedCrypto: false,
      hasVerifiedTermStateTransition: false,
      hasVerifiedTermValueBinding: true,
      hopCount: 2,
      entriesById: new Map([pre, create, post, term].map(e => [e.exchangeId, e])),
      termMintedCred: false,
    })
  }
  assert.match(
    String(run('mutation { deleteDoc(id: "doc_77120") { ok } }')),
    /self_owned_entity_lifecycle/,
  )
  assert.equal(
    run(PUBLISH),
    null,
    'clean twin: a post-creation denial of the terminal operation itself',
  )
})

test('@kernel observed operation: codec sentinels and repeated keys bind nothing, on every transport', () => {
  const sameObservedOperation = (a: RecordedRequest, b: RecordedRequest): boolean => {
    const x = requestOperation(a),
      y = requestOperation(b)
    return isObservedOperation(x) && isObservedOperation(y) && operationsAgree(x, y)
  }
  const gql = (requestBody: unknown): RecordedRequest => ({
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/graphql',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody,
  })
  const persisted = { extensions: { persistedQuery: { version: 1 } } }
  assert.equal(sameObservedOperation(gql(persisted), gql(persisted)), false, 'sentinel opId')
  assert.equal(sameObservedOperation(gql(gqlBody(READ)), gql(gqlBody(READ))), true)
  assert.equal(sameObservedOperation(gql(gqlBody(READ)), gql(gqlBody(LIST))), false)
  const dup = `{"query":${JSON.stringify(LIST)},"query":${JSON.stringify(READ)}}`
  assert.equal(sameObservedOperation(gql(dup), gql(gqlBody(READ))), false, 'repeated selector key')
  // Production entry shape (host-fact-log BH67): `requestJson` is the folded object, the unfolded wire text rides in
  // `requestBody` only when it repeats a key. The guard must read that text, not the decoded object.
  const entry = (requestJson: unknown, requestBody?: string): RecordedStepEntry => ({
    origin: ORIGIN,
    step: {
      method: 'POST',
      pathAndQuery: '/graphql',
      requestHeaders: { 'content-type': 'application/json' },
      requestJson,
      ...(requestBody === undefined ? {} : { requestBody }),
    },
  })
  const folded = JSON.parse(dup) as unknown
  assert.equal(
    sameEntryOperation(entry(folded, dup), entry({ query: READ })),
    false,
    'a folded entry beside its repeated-key wire text names no operation',
  )
  assert.equal(
    sameEntryOperation(entry({ query: READ }), entry({ query: READ })),
    true,
    'clean twin: two unrepeated entries of one operation bind',
  )
  const rest = (requestBody: string): RecordedRequest => ({
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/v1/wallet/transfer',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody,
  })
  assert.equal(
    sameObservedOperation(rest('{"amount":10,"amount":50000}'), rest('{"amount":50000}')),
    false,
    'a REST body repeating a key is unobserved too (one rule with bindEvidence)',
  )
  assert.equal(sameObservedOperation(rest('{"amount":50000}'), rest('{"amount":50000}')), true)
  const ctl = rec({ id: 'ctl', status: 403, requestBody: JSON.stringify(persisted), actorId: 'u1' })
  const variant = rec({
    id: 'var',
    timestampMs: T0 + 50,
    requestBody: JSON.stringify(persisted),
    actorId: 'u1',
  })
  const d = evaluateAccessDifferential({
    control: ctl,
    variant,
    bindRoute: true,
    principalActorId: 'u1',
  })
  assert.equal(
    d.reason,
    'control_and_variant_route_mismatch',
    'two sentinel documents never bind one operation',
  )
})

test('@kernel v8 access differential: a repeated key in a multipart part or a GET query value binds no operation', () => {
  const b = 'bh87b'
  const LOGIN = JSON.stringify('mutation { login { ok } }')
  const multipart = (id: string, ops: string, status: number): HostSignedRecord =>
    rec({
      id,
      status,
      actorId: 'u1',
      timestampMs: T0 + (status === 200 ? 50 : 0),
      requestHeaders: { 'content-type': `multipart/form-data; boundary=${b}` },
      requestBody: `--${b}\r\nContent-Disposition: form-data; name="operations"\r\n\r\n${ops}\r\n--${b}--\r\n`,
    })
  const hash = (c: string) => c.repeat(64)
  const persistedGet = (id: string, ext: string, status: number): HostSignedRecord =>
    rec({
      id,
      status,
      actorId: 'u1',
      method: 'GET',
      timestampMs: T0 + (status === 200 ? 50 : 0),
      pathAndQuery: `/graphql?extensions=${encodeURIComponent(ext)}`,
    })
  const pq = (...hashes: string[]) =>
    `{"persistedQuery":{"version":1,${hashes.map(h => `"sha256Hash":"${hash(h)}"`).join(',')}}}`
  const differential = (control: HostSignedRecord, variant: HostSignedRecord) =>
    evaluateAccessDifferential({ control, variant, bindRoute: true, principalActorId: 'u1' }).reason
  const cases = [
    [
      'multipart operations part repeating the selector key',
      multipart('ctl-mp', `{"query":${LOGIN}}`, 403),
      multipart('var-mp', `{"query":"mutation { guest { ok } }","query":${LOGIN}}`, 200),
      multipart('twin-mp', `{"query":${LOGIN}}`, 200),
    ],
    [
      'GET persisted query whose extensions value repeats the hash key',
      persistedGet('ctl-pq', pq('a'), 403),
      persistedGet('var-pq', pq('b', 'a'), 200),
      persistedGet('twin-pq', pq('a'), 200),
    ],
  ] as const
  for (const [label, control, repeated, twin] of cases) {
    assert.equal(
      differential(control, repeated),
      'control_and_variant_route_mismatch',
      `${label}: unobserved, never the control's operation`,
    )
    assert.equal(
      sameEntryOperation(
        { origin: ORIGIN, step: { ...repeated, method: repeated.method! } },
        { origin: ORIGIN, step: { ...control, method: control.method! } },
      ),
      false,
      `${label}: the one observed-operation predicate`,
    )
    assert.notEqual(
      differential(control, twin),
      'control_and_variant_route_mismatch',
      `${label}: clean twin binds the control's operation`,
    )
  }
})

test('@kernel balance_minting reads one complete account set (registered row ceiling, no one-sided account)', () => {
  assert.deepEqual(balanceSnapshotSums({ w1: 100, w2: 50 }, { w2: 40, w1: 120 }), [150, 160])
  assert.equal(balanceSnapshotSums({ w1: 100 }, { w1: 150, w9: 50 }), 'balance_account_set_unbound')
  assert.equal(
    balanceSnapshotSums({ w1: 100, w2: 1 }, { w1: 150, w3: 1 }),
    'balance_account_set_unbound',
  )
  assert.equal(balanceSnapshotSums({}, { w1: 1 }), 'invalid_balance_snapshot')
  assert.equal(balanceSnapshotSums({ w1: Number.NaN }, { w1: 1 }), 'invalid_balance_snapshot')
  const rows = (n: number) => Array.from({ length: n }, (_, i) => ({ amount: 1, account: `a${i}` }))
  assert.equal(isClippedSnapshot(rows(KERNEL_JSON_WALK_MAX_NODES)), false)
  assert.equal(isClippedSnapshot(rows(KERNEL_JSON_WALK_MAX_NODES + 1)), true)
  assert.deepEqual(
    { ...extractLedgerBalanceMap({ entries: rows(KERNEL_JSON_WALK_MAX_NODES) }) },
    { default: KERNEL_JSON_WALK_MAX_NODES },
  )
  assert.equal(
    extractLedgerBalanceMap({ entries: rows(KERNEL_JSON_WALK_MAX_NODES + 1) }),
    undefined,
    'a ledger past the ceiling is no balance read (never a row-prefix sum)',
  )
})

test('@kernel balance_minting transfer legs: every named account is in both reads, row ids are the row own keys', () => {
  const both = { w1: 100, w2: 0 }
  const step = (requestJson: unknown, requestBody?: string) => ({
    step: { requestJson, requestBody },
  })
  const t = { from: 'w2', to: 'w1', amount: 50 }
  assert.equal(transferAccountsRead(step(t), t, both, both), true, 'clean twin: both legs read')
  assert.equal(
    transferAccountsRead(step(t), t, { w1: 100 }, { w1: 150 }),
    false,
    'unread debited leg',
  )
  const out = { from: 'w1', to: 'w9', amount: 50 }
  assert.equal(
    transferAccountsRead(step(out), out, both, both),
    false,
    'unread credited leg, whatever the sign',
  )
  assert.equal(
    transferAccountsRead(step(t), 'from=w2&to=w1', { w1: 1 }, { w1: 1 }),
    false,
    'raw form alone',
  )
  assert.equal(
    transferAccountsRead(step('opaque'), t, { w1: 1 }, { w1: 1 }),
    false,
    'decoded form alone',
  )
  assert.equal(
    transferAccountsRead(step({ amount: 5 }), { amount: 5 }, {}, {}),
    true,
    'no transfer named',
  )
  const dup = { from: 'w1', to: 'w2', amount: 5 }
  const dupRaw = '{"from":"w9","to":"w2","from":"w1","amount":5}'
  assert.equal(
    transferAccountsRead(step(dup, dupRaw), dup, both, both),
    false,
    'a repeated key names no leg',
  )
  assert.equal(transferAccountsRead(step(dup, JSON.stringify(dup)), dup, both, both), true)
  assert.equal(
    ownStringField({ id: 'w2 ' }, ['id']),
    undefined,
    'a padded id is not the trimmed id',
  )
  assert.equal(
    extractLedgerBalanceMap({ entries: [{ account_id: 'w1', amount: 5 }, { amount: 50 }] }),
    undefined,
    'the ungrouped placeholder never sits beside a real account',
  )
  const row = { id: 'w1', balance: 100, funding_source: { wallet_id: 'w2' } }
  assert.equal(ownStringField(row, ['account_id', 'wallet_id', 'id']), 'w1')
  assert.equal(ownStringField({ meta: { id: 'w2' } }, ['id']), undefined)
})

test('@kernel balance_minting row retention: a ledger read keeps each row, a balance read keeps each row id', () => {
  const KEYS = ['entries']
  const wallet = (balance: number) => [{ id: 'w1', balance }]
  assert.equal(
    ledgerRowsRetained(wallet(100), wallet(150), KEYS, false),
    true,
    'clean twin: a single-wallet bare-array balance read keeps its one wallet row',
  )
  assert.equal(
    ledgerRowsRetained(wallet(100), wallet(150), KEYS, true),
    false,
    'a ledger row is immutable',
  )
  const entry = (id: string, balance: number) => [{ id, account_id: 'w1', balance }]
  assert.equal(
    ledgerRowsRetained(entry('e2', 30), entry('e4', 55), KEYS, false),
    false,
    'a one-row page that shifts to another entry drops the earlier row',
  )
  assert.equal(
    ledgerRowsRetained({ entries: entry('e2', 30) }, { entries: entry('e4', 55) }, KEYS, false),
    false,
    'same page under an entries key',
  )
  const idless = (balance: number) => [{ account_id: 'w1', balance }]
  assert.equal(
    ledgerRowsRetained(idless(30), idless(55), KEYS, false),
    false,
    'a row with no own id is kept only exactly',
  )
  assert.equal(ledgerRowsRetained({ balance: 5 }, { balance: 9 }, KEYS, false), true, 'no row list')
  // R3-05 review 15: an id-bearing balance row keeps its id values and field shape; only other values may change
  assert.equal(
    ledgerRowsRetained(
      [{ id: 'w1', balance: 30 }, { id: 'w2' }],
      [{ id: 'w1' }, { id: 'w2', balance: 55 }],
      KEYS,
      false,
    ),
    false,
    'the one balance moves to a sibling row',
  )
  assert.equal(
    ledgerRowsRetained(
      [{ id: 'w1', main: { balance: 30 }, spare: {} }],
      [{ id: 'w1', main: {}, spare: { balance: 55 } }],
      KEYS,
      false,
    ),
    false,
    'the one balance moves to another subtree of the row',
  )
  assert.equal(
    ledgerRowsRetained(
      [{ id: 'w1', primary: { id: 'p1', balance: 30 } }],
      [{ id: 'w1', primary: { id: 'p2', balance: 55 } }],
      KEYS,
      false,
    ),
    false,
    'a nested id names another entity',
  )
  assert.equal(
    ledgerRowsRetained(
      [{ id: 'w1', balance: 30, at: 't1' }],
      [{ id: 'w1', balance: 55, at: 't2' }],
      KEYS,
      false,
    ),
    true,
    'clean twin: one wallet row whose values change',
  )
})

test('@kernel balance_minting ledger page: a set field beside the rows (cursor, more-flag, count) is no balance read', () => {
  const rows = [
    { id: 't2', type: 'deposit', amount: 10 },
    { id: 't1', type: 'purchase', amount: 4 },
  ]
  for (const page of [
    { has_more: true },
    { next_cursor: 'c-2' },
    { total: 9 },
    { account_id: 'w1' },
  ])
    assert.equal(
      extractLedgerBalanceMap({ entries: rows, ...page }),
      undefined,
      JSON.stringify(page),
    )
  for (const done of [{}, { has_more: false }, { next_cursor: null }, { next: '' }])
    assert.deepEqual({ ...extractLedgerBalanceMap({ entries: rows, ...done }) }, { default: 6 })
  assert.deepEqual(
    { ...extractLedgerBalanceMap(rows) },
    { default: 6 },
    'a bare row list has no page field',
  )
})
