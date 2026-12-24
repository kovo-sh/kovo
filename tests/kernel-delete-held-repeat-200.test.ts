/**
 * @kernel R3-05 proof (P1 candidate 10, over-veto): `deleteHeld` credits only a later wire `404` / `410`, but the
 * slot-delta path proves a REST delete by a whole `200` collection read minus the row. A repeated identical quiet
 * `200` owner read of that collection (still without the row) must not veto the delete; a later read that lists the
 * row again (transient absence) still must.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  type IntraTenantRbacExchange as Ex,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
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
  const status = (id: string): number => ((k.multiStatus ?? []).some(m => m === id) ? 207 : 200)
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

const kept = list(row(K, 'Keep'))

test('@kernel R3-05 proof: a repeated quiet 200 collection read without the deleted row keeps the slot-delta delete confirmed', () => {
  // Baseline: without the calibration read the delete confirms.
  const base = verdict()
  assert.equal(base.confirmed, true, base.reason)
  // TP twin: the admin re-reads the same 200 list, still without the target row.
  const v = verdict({ later: kept })
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
})

test('@kernel R3-05 proof clean twin: a later owner read listing the row again (transient absence) rejects', () => {
  const v = verdict({ later: FULL })
  assert.equal(v.confirmed, false, v.reason)
})

test('@kernel R3-05 proof clean twin: a later per-item 207 read of the same collection fails closed', () => {
  const v = verdict({ later: kept, multiStatus: ['later'] })
  assert.equal(v.confirmed, false, v.reason)
})

test('@kernel R3-05 proof clean twin: a repeated quiet read listing the row first, then without it, still rejects', () => {
  const rows = slotInput({ later: FULL })
  const again = { ...rows.transcript!.at(-1)!, exchangeId: 'later2', seq: 12, responseJson: kept }
  const v = evaluateIntraTenantRbac({
    ...rows,
    transcript: [...rows.transcript!, { ...again, responseBody: JSON.stringify(kept) }],
  })
  assert.equal(v.confirmed, false, v.reason)
})
