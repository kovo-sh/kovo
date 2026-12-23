/**
 * W2A-1 (Lens 8) exact-equivalence pins for two kernel simplifications. Each test runs the pre-change implementation
 * (copied verbatim below as a frozen reference) next to the live kernel function over an exhaustive or seeded input
 * space and requires identical output:
 *
 * - `resourceIdsInJson` (`oracle-invariants-3.ts`): the deleted `NON_RESOURCE_ID_KEY_RE` veto could never fire. The
 *   accept regex is a finite (case-folded) language and no word in it ends in a tenant/user/owner/... `_id` scope suffix.
 * - `routeFamily` (`oracle-invariants-5.ts`): of the old pass-through word list only `v\d+` is ever id-shaped with a
 *   qualifying length (`v1` matches `^[a-z]\d{1,3}$`); every other word already fell through unchanged.
 * - W2A gap G1 method / prototype-key dedup: the kernel's `MUTATING_METHODS` and `PROTO_KEYS` are the core
 *   `CRUD_MUTATION_METHODS` / `RESERVED_PROTO_KEYS` tables, and every predicate over them keeps the deleted literals'
 *   exact (case-sensitive, untrimmed) membership.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { routeFamily } from '../src/server/oracle-invariants.ts'
// Loaded after the barrel so the oracle-invariants-* module cycle initializes in production order.
import { resourceIdsInJson } from '../src/server/kernel/invariants/oracle-invariants-3.ts'
import { flattenJson } from '../src/server/proof-kernel/reflection.ts'
import { CRUD_MUTATION_METHODS } from '../src/server/core/http/crud-methods.ts'
import { RESERVED_PROTO_KEYS } from '../src/server/core/js/proto-keys.ts'
import { isMutatingMethod } from '../src/server/kernel/invariants/oracle-invariants-1.ts'
import {
  isMutating,
  isPrototypeSegment,
} from '../src/server/kernel/oracles/protocol-state-helpers.ts'
import { MUTATING_METHODS } from '../src/server/kernel/support/missing-authentication-anon-carriers.ts'
import { PROTO_KEYS } from '../src/server/kernel/support/v8-family-evidence.ts'

/** Deterministic seeded PRNG (mulberry32) so every run walks the same input space. */
function rng(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}
const pick = <T>(r: () => number, xs: readonly T[]): T => xs[Math.floor(r() * xs.length)]!
const caseVariants = (w: string): string[] => [w, w.toUpperCase(), w[0]!.toUpperCase() + w.slice(1)]

// --- resourceIdsInJson -------------------------------------------------------------------------------------------

const OLD_RESOURCE_ID_KEY_RE =
  /^(?:id|_id|uuid|(?:job|order|item|resource|record|entity|invoice|task)_id)$/i
const OLD_NON_RESOURCE_ID_KEY_RE = /(?:tenant|user|owner|account|workspace|organization|org)_id$/i
function oldResourceIdsInJson(value: unknown): Set<string> {
  const ids = new Set<string>()
  if (value === undefined || value === null) return ids
  for (const [path, raw] of flattenJson(value)) {
    const key = path.split('.').pop() ?? ''
    const id = raw.trim()
    if (
      OLD_RESOURCE_ID_KEY_RE.test(key) &&
      !OLD_NON_RESOURCE_ID_KEY_RE.test(key) &&
      id.length > 0 &&
      id.length <= 128
    )
      ids.add(id)
  }
  return ids
}
const ACCEPTED_KEYS = [
  'id',
  '_id',
  'uuid',
  ...['job', 'order', 'item', 'resource', 'record', 'entity', 'invoice', 'task'].map(
    w => `${w}_id`,
  ),
]
const SCOPE_WORDS = ['tenant', 'user', 'owner', 'account', 'workspace', 'organization', 'org']

test('@kernel the accepted resource-id key language never ends in a scope `_id` suffix (veto unreachable)', () => {
  for (const key of ACCEPTED_KEYS)
    for (const v of caseVariants(key)) {
      assert.ok(OLD_RESOURCE_ID_KEY_RE.test(v), v)
      assert.equal(OLD_NON_RESOURCE_ID_KEY_RE.test(v), false, v)
    }
})

test('@kernel resourceIdsInJson matches the pre-change veto on every key shape', () => {
  const keys = [
    ...ACCEPTED_KEYS,
    ...SCOPE_WORDS.flatMap(w => [`${w}_id`, `${w}Id`, `parent_${w}_id`]),
    'order_user_id',
    'record_org_id',
    'id_org',
    'ID',
    'Uuid',
    'name',
    '',
  ].flatMap(k => (k ? caseVariants(k) : [k]))
  const r = rng(0x18)
  for (let i = 0; i < 4000; i += 1) {
    const doc: Record<string, unknown> = {}
    for (let j = 0; j < 1 + Math.floor(r() * 4); j += 1)
      doc[pick(r, keys)] = pick(r, ['a1', ' x9 ', '', 'z'.repeat(128), 'z'.repeat(129), 7])
    const nested = { data: doc, items: [doc] }
    for (const v of [doc, nested])
      assert.deepEqual([...resourceIdsInJson(v)], [...oldResourceIdsInJson(v)], JSON.stringify(v))
  }
  assert.deepEqual([...resourceIdsInJson(null)], [])
  assert.deepEqual([...resourceIdsInJson(undefined)], [])
})

// --- routeFamily -------------------------------------------------------------------------------------------------

function oldRouteFamily(pathAndQuery: string | null | undefined): string {
  if (!pathAndQuery) return ''
  const path =
    ((pathAndQuery.split('?')[0] ?? '').split('#')[0] ?? '')
      .replace(/\/{2,}/g, '/')
      .replace(/\/+$/, '')
      .toLowerCase() || '/'
  return (
    path
      .split('/')
      .map(segment => {
        if (
          !segment ||
          /^(?:api|rest|v\d+|read|public|admin|me|settings|login|logout|auth|token|refresh|verify|mfa|2fa|otp|session)$/i.test(
            segment,
          )
        )
          return segment
        const idShaped =
          /(?:^|[-_.])\d|^[0-9a-f]{8,}$|^[a-z]{2,10}_[A-Za-z0-9_-]{4,}$|^[A-Za-z0-9_-]*\d[A-Za-z0-9_-]*$/.test(
            segment,
          )
        if (idShaped && (segment.length >= 4 || /^[a-z]\d{1,3}$/i.test(segment))) return ':id'
        return segment
      })
      .join('/') || '/'
  )
}
const OLD_PASS_WORDS = [
  'api',
  'rest',
  'read',
  'public',
  'admin',
  'me',
  'settings',
  'login',
  'logout',
  'auth',
  'token',
  'refresh',
  'verify',
  'mfa',
  '2fa',
  'otp',
  'session',
  'v1',
  'v2',
  'v10',
  'v2024',
  'v1234567',
]

test('@kernel routeFamily keeps every pre-change pass-through word and version segment', () => {
  for (const w of OLD_PASS_WORDS)
    for (const v of caseVariants(w)) {
      const pq = `/${v}/orders/ord_12345`
      assert.equal(routeFamily(pq), oldRouteFamily(pq), pq)
      assert.equal(routeFamily(pq).split('/')[1], v.toLowerCase(), pq)
    }
})

test('@kernel routeFamily matches the pre-change implementation on seeded paths', () => {
  const alphabet = 'abcdefv0123456789_-.ABZxyz'
  const segment = (r: () => number): string => {
    const roll = r()
    if (roll < 0.25) return pick(r, OLD_PASS_WORDS)
    if (roll < 0.35) return `v${Math.floor(r() * 10_000)}`
    if (roll < 0.45)
      return pick(r, ['deadbeef', 'cafebabe01', 'usr_abcd', 'a1', 'a12', 'x9999', '1'])
    let s = ''
    for (let n = Math.floor(r() * 12); n > 0; n -= 1) s += pick(r, [...alphabet])
    return s
  }
  const r = rng(0x5)
  for (let i = 0; i < 20_000; i += 1) {
    let pq = ''
    for (let n = Math.floor(r() * 6); n > 0; n -= 1) pq += pick(r, ['/', '//', '/']) + segment(r)
    if (r() < 0.2) pq += '/'
    if (r() < 0.2) pq += `?q=${segment(r)}`
    if (r() < 0.1) pq += `#${segment(r)}`
    assert.equal(routeFamily(pq), oldRouteFamily(pq), pq)
  }
  for (const edge of [null, undefined, '', '/', '//', '?x=1', '#f', '/V1/', '/API/2FA'])
    assert.equal(routeFamily(edge), oldRouteFamily(edge), String(edge))
})

test('@kernel G1 dedup: kernel MUTATING_METHODS / PROTO_KEYS are the core tables with the deleted literal membership', () => {
  const deletedMutating = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
  const deletedProto = new Set(['__proto__', 'constructor', 'prototype'])
  assert.equal(MUTATING_METHODS, CRUD_MUTATION_METHODS)
  assert.equal(PROTO_KEYS, RESERVED_PROTO_KEYS)
  assert.deepEqual([...CRUD_MUTATION_METHODS].sort(), [...deletedMutating].sort())
  assert.deepEqual([...RESERVED_PROTO_KEYS].sort(), [...deletedProto].sort())
  const methods = [
    'GET',
    'HEAD',
    'OPTIONS',
    'QUERY',
    'TRACE',
    'CONNECT',
    'PURGE',
    ...deletedMutating,
  ]
  for (const m of methods.flatMap(w => [...caseVariants(w), ` ${w}`, `${w} `, '']))
    for (const raw of [m, null, undefined]) {
      assert.equal(
        isMutatingMethod(raw),
        deletedMutating.has((raw ?? '').toUpperCase()),
        String(raw),
      )
      if (typeof raw === 'string')
        assert.equal(
          isMutating({ origin: 'https://a.test', method: raw, path: '/' }),
          deletedMutating.has(raw),
          raw,
        )
    }
  for (const k of [...deletedProto].flatMap(w => [...caseVariants(w), ` ${w}`, `${w}_`, '']))
    assert.equal(isPrototypeSegment(k), deletedProto.has(k), k)
})
