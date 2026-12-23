/**
 * @kernel K4 (R3-05 lane): isolated null-step slot-delta readback of a collection-removal REST DELETE.
 *
 *   - a bare `204` member DELETE of a freshly minted row confirms only when one reader's collection reads show a stable
 *     null step, the target row in `before`, and `after` equal to `before` minus that one row (nothing else changed);
 *   - that verified slot delta alone lifts the `effectKind` disposable-twin ban (`allowTwin`), never a bare ack;
 *   - idempotent delete of an absent row, a churning null step, a second removed row, a write inside either window, a
 *     missing null step or an object (non-collection) readback all fail closed.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  type IntraTenantRbacExchange as Ex,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { assessRowRemovalSlotDelta } from '../src/server/kernel/support/rbac-slot-delta.ts'
import { isGraphqlNullDelete } from '../src/server/kernel/oracles/intra-tenant-rbac-twin.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const O = 'http://127.0.0.1'
const T = 'key_target_4k1d'
const W = 'key_twin_4k9f'
const K = 'key_keep_4k22'
type Who = 'admin' | 'member' | 'anon'
const PERSONA: Readonly<Record<Who, Partial<Ex>>> = {
  admin: {
    actorPersona: 'org-a:admin',
    actorTenant: 'org-a',
    actorRole: 'admin',
    credentialFingerprint: 'fp-admin',
    requestHeaders: { cookie: 'sid=k4-admin' },
  },
  member: {
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-member',
    requestHeaders: { cookie: 'sid=k4-member' },
  },
  anon: { actorPersona: null, actorTenant: null, actorRole: null },
}

function ex(
  id: string,
  seq: number,
  who: Who,
  method: string,
  path: string,
  status: number,
  json?: unknown,
): Ex {
  return {
    exchangeId: id,
    seq,
    origin: O,
    method,
    path,
    status,
    ...PERSONA[who],
    ...(json !== undefined
      ? { responseJson: json, responseBody: JSON.stringify(json) }
      : { responseBody: '' }),
  } as Ex
}
const row = (id: string, name: string) => ({ id, name })
const list = (...rows: { id: string; name: string }[]) => ({ items: rows, page: 1 })
const FULL = list(row(K, 'Keep'), row(T, 'CI deploy key'))

interface Knobs {
  readonly effectKind?: 'api_key_rotation' | null
  readonly nullStep?: unknown | null
  readonly before?: unknown
  readonly after?: unknown
  readonly writeInNullStep?: boolean
  readonly writeInWindow?: boolean
  readonly objectReadback?: boolean
  readonly reader?: Who
  /** c60-94843e8634: reads answered by a per-item `207 Multi-Status` instead of a whole `200`. */
  readonly multiStatus?: readonly ('null_step' | 'before' | 'after' | 'later')[]
  /** A quiet post-`after` calibration read of the same collection. */
  readonly later?: unknown
}

/** A disposable-twin REST DELETE answered by a bare `204`, read back through admin collection reads. */
function slotInput(k: Knobs = {}): IntraTenantRbacInput {
  const status = (id: string): number =>
    (k.multiStatus ?? []).some(m => m === id) ? 207 : 200
  const read = (id: string, seq: number, json: unknown) =>
    k.objectReadback
      ? ex(id, seq, 'admin', 'GET', `/api/keys/${T}`, status(id), row(T, 'CI deploy key'))
      : ex(id, seq, k.reader ?? 'admin', 'GET', '/api/keys', status(id), json)
  const rows: Ex[] = [
    ex('mint_target', 1, 'admin', 'POST', '/api/keys', 201, row(T, 'CI deploy key')),
    ex('mint_priv', 2, 'admin', 'POST', '/api/keys', 201, row(W, 'Disposable twin key')),
    ex('priv', 3, 'admin', 'DELETE', `/api/keys/${W}`, 204),
    ...(k.nullStep === null ? [] : [read('null_step', 4, k.nullStep ?? FULL)]),
    ...(k.writeInNullStep ? [ex('w1', 5, 'admin', 'POST', '/api/tags', 201, { id: 'tag_1' })] : []),
    read('before', 6, k.before ?? FULL),
    ex('anon_pre', 7, 'anon', 'DELETE', `/api/keys/${T}`, 401, { error: 'auth_required' }),
    ex('probe', 8, 'member', 'DELETE', `/api/keys/${T}`, 204),
    ...(k.writeInWindow ? [ex('w2', 9, 'admin', 'POST', '/api/tags', 201, { id: 'tag_2' })] : []),
    k.objectReadback
      ? ex('after', 10, 'admin', 'GET', `/api/keys/${T}`, 200, row(T, 'CI deploy key'))
      : read('after', 10, k.after ?? list(row(K, 'Keep'))),
    ...(k.later === undefined ? [] : [read('later', 11, k.later)]),
  ]
  const by = (id: string) => rows.find(r => r.exchangeId === id)!
  const probe = by('probe')
  const effectKind = k.effectKind === undefined ? 'api_key_rotation' : k.effectKind
  return {
    probeExchange: probe,
    premise: {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `DELETE /api/keys/${T}`,
      file: 'src/routes/keys.ts',
      line: 88,
      symbol: 'revokeKey',
      guardPattern: 'requireRole("admin")',
      requiredRole: 'admin',
      scope: 'target',
      ...(effectKind === null ? {} : { effectKind }),
    },
    privilegedControlExchange: by('priv'),
    beforeReadExchange: by('before'),
    afterReadExchange: by('after'),
    anonExchanges: [by('anon_pre')],
    transcript: rows.filter(r => r !== probe),
    targetTenant: 'org-a',
  }
}
const verdict = (k: Knobs = {}) => evaluateIntraTenantRbac(slotInput(k))

test('@kernel K4 slot delta: a bare-204 REST DELETE with an isolated null-step collection removal confirms', () => {
  const v = verdict()
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.rejectedBy, null)
  // Without an `effectKind` the twin was already allowed; the slot delta is now its delete custody too.
  const plain = verdict({ effectKind: null })
  assert.equal(plain.confirmed, true, plain.reason)
})

test('@kernel K4 slot delta: the `effectKind` twin ban lifts only behind a verified slot delta', () => {
  const rejected = (k: Knobs) => {
    const v = verdict(k)
    assert.equal(v.confirmed, false, JSON.stringify(k))
    return v.rejectedBy
  }
  // Idempotent delete: the row was already gone, so the 204 removed nothing.
  const absent = list(row(K, 'Keep'))
  assert.equal(rejected({ nullStep: absent, before: absent }), 'invalid_privileged_control')
  assert.equal(rejected({ nullStep: null }), 'invalid_privileged_control')
  assert.equal(rejected({ nullStep: list(row(T, 'CI deploy key')) }), 'invalid_privileged_control')
  assert.equal(rejected({ after: list() }), 'invalid_privileged_control')
  assert.equal(
    rejected({ after: { items: [row(K, 'Kept')], page: 1 } }),
    'invalid_privileged_control',
  )
  assert.equal(
    rejected({ after: { items: [row(K, 'Keep')], page: 2 } }),
    'invalid_privileged_control',
  )
  assert.equal(rejected({ writeInNullStep: true }), 'invalid_privileged_control')
  assert.equal(rejected({ objectReadback: true }), 'invalid_privileged_control')
  // A write inside before -> after is never isolated (and the oracle's own window check also vetoes it).
  assert.equal(verdict({ writeInWindow: true }).confirmed, false)
  // Without an effect kind the twin stands, but the bare 204 still needs delete custody.
  assert.equal(
    rejected({ effectKind: null, nullStep: absent, before: absent }),
    'readback_operation_mismatch',
  )
})

test('@kernel K4 slot delta primitive: every refutation is typed', () => {
  const code = (k: Knobs) => {
    const i = slotInput(k)
    const g = buildOracleFactGraph([...(i.transcript ?? []), i.probeExchange])
    const f = (id: string) => g.exchanges.find(x => x.exchangeId.startsWith(`${id}#`))!
    const r = assessRowRemovalSlotDelta(g.exchanges, f('probe'), f('before'), f('after'), T, {
      before: (a, b) => a.seq < b.seq,
      sameObject: (a, b) => a.pathAndQuery === b.pathAndQuery,
    })
    return r.kind === 'verified' ? 'verified' : r.code
  }
  const absent = list(row(K, 'Keep'))
  assert.equal(code({}), 'verified')
  assert.equal(code({ nullStep: absent, before: absent }), 'slot_delta_target_absent_before')
  assert.equal(code({ nullStep: null }), 'slot_delta_null_step_missing')
  assert.equal(code({ writeInNullStep: true }), 'slot_delta_null_step_missing')
  assert.equal(code({ nullStep: absent }), 'slot_delta_null_step_changed')
  assert.equal(code({ writeInWindow: true }), 'slot_delta_window_unquiet')
  assert.equal(code({ after: FULL }), 'slot_delta_target_still_present')
  assert.equal(code({ after: list() }), 'slot_delta_not_isolated')
  assert.equal(code({ objectReadback: true }), 'slot_delta_collection_unbound')
})

test('@kernel R3-05 P0 slot delta: a prober-only collection view (admin view may retain the row) never confirms', () => {
  // The member's DELETE only hides the row from the member's own list; no non-prober session reads the removal.
  const v = verdict({ reader: 'member' })
  assert.equal(v.confirmed, false, v.reason)
  const plain = verdict({ reader: 'member', effectKind: null })
  assert.equal(plain.confirmed, false, plain.reason)
  const i = slotInput({ reader: 'member' })
  const g = buildOracleFactGraph([...(i.transcript ?? []), i.probeExchange])
  const f = (id: string) => g.exchanges.find(x => x.exchangeId.startsWith(`${id}#`))!
  const r = assessRowRemovalSlotDelta(g.exchanges, f('probe'), f('before'), f('after'), T, {
    before: (a, b) => a.seq < b.seq,
    sameObject: (a, b) => a.pathAndQuery === b.pathAndQuery,
  })
  assert.deepEqual(r, { kind: 'refuted', code: 'slot_delta_readback_unbound' })
})

test('@kernel c60-94843e8634 slot delta: a per-item 207 bound or calibration read never credits (fail closed)', () => {
  const code = (k: Knobs) => {
    const i = slotInput(k)
    const g = buildOracleFactGraph([...(i.transcript ?? []), i.probeExchange])
    const f = (id: string) => g.exchanges.find(x => x.exchangeId.startsWith(`${id}#`))!
    const r = assessRowRemovalSlotDelta(g.exchanges, f('probe'), f('before'), f('after'), T, {
      before: (a, b) => a.seq < b.seq,
      sameObject: (a, b) => a.pathAndQuery === b.pathAndQuery,
    })
    return r.kind === 'verified' ? 'verified' : r.code
  }
  const kept = list(row(K, 'Keep'))
  // Whole-200 twins stay verified, a quiet whole-200 calibration read included.
  assert.equal(code({}), 'verified')
  assert.equal(code({ later: kept }), 'verified')
  // Pre-fix the any-2xx reader bound these multi-status reads as whole reads and the slot delta verified.
  assert.equal(code({ multiStatus: ['before'] }), 'slot_delta_readback_unbound')
  assert.equal(code({ multiStatus: ['after'] }), 'slot_delta_readback_unbound')
  assert.equal(code({ multiStatus: ['null_step'] }), 'slot_delta_null_step_missing')
  // The 207 calibration read is still selected (never skipped for an earlier one), then refuses credit.
  assert.equal(code({ later: kept, multiStatus: ['later'] }), 'slot_delta_readback_unbound')
  for (const m of ['before', 'after', 'null_step'] as const) {
    const v = verdict({ multiStatus: [m] })
    assert.equal(v.confirmed, false, `${m}: ${v.reason}`)
  }
})

test('@kernel c60-94843e8634 GraphQL null delete: both reads credit only a whole-request 2xx', () => {
  const Q = { query: 'query Key($id: ID!) { key(id: $id) { id name } }', variables: { id: T } }
  const gql = (id: string, seq: number, status: number, json: unknown): Ex =>
    ({
      ...ex(id, seq, 'admin', 'POST', '/graphql', status, json),
      requestHeaders: { cookie: 'sid=k4-admin', 'content-type': 'application/json' },
      requestBody: JSON.stringify(Q),
      requestJson: Q,
    }) as Ex
  const nullDelete = (beforeStatus: number, afterStatus: number): boolean => {
    const before = gql('gb', 1, beforeStatus, { data: { key: row(T, 'CI deploy key') } })
    const after = gql('ga', 2, afterStatus, { data: { key: null } })
    const g = buildOracleFactGraph([before, after])
    const f = (id: string) => g.exchanges.find(x => x.exchangeId.startsWith(`${id}#`))!
    return isGraphqlNullDelete(before, f('gb'), after, f('ga'), () => true)
  }
  assert.equal(nullDelete(200, 200), true)
  // Pre-fix the any-2xx reader credited a per-item multi-status `null` slot as the deletion.
  for (const ms of [207, 208]) {
    assert.equal(nullDelete(200, ms), false, `after ${ms}`)
    assert.equal(nullDelete(ms, 200), false, `before ${ms}`)
  }
})
