/**
 * CC-R4 Item 3 (host, Rung-1, <1s, zero LLM): `thirdTenantControlOf` (`support/cross-tenant-controls.ts`) plans a
 * small-domain claim's third-tenant outsider as `canonical_op_denied` only on the denied peer's own served same
 * operation on another object recorded before the anchor; every other shape keeps the bare `peer_denied` (the kernel
 * already rejects a twin inside the anchor..probe window or after it as an uncited window write). The live loopback
 * twin (`tests/canaryless-cross-tenant-write-loopback-twin.test.ts`) settles the planned canonical outsider end to end.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { ForeignPeerControlOutcome } from '../src/server/verify/coding-prove/tactics/third-tenant-control.tactic.ts'
import { thirdTenantControlOf } from '../src/server/verify/coding-prove/support/cross-tenant-controls.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const ORIGIN = 'https://app.example.test'
const TENANT_OF: Readonly<Record<string, string>> = {
  owner: 't-a',
  prober: 't-b',
  outsider: 't-c',
  other: 't-d',
}

interface Step {
  readonly id: string
  readonly who: string
  readonly method: string
  readonly path: string
  readonly status: number
}

function recorded(s: Step, seq: number): RecordedProveExchange {
  const body = s.method === 'GET' ? undefined : '{"archived":true}'
  const headers = {
    accept: 'application/json',
    cookie: `sid=${s.who}`,
    ...(body === undefined ? {} : { 'content-type': 'application/json' }),
  }
  return {
    exchangeId: s.id,
    seq,
    origin: ORIGIN,
    method: s.method,
    path: s.path,
    pathAndQuery: s.path,
    query: {},
    rawRequestUrl: `${ORIGIN}${s.path}`,
    rawRequestHeaders: headers,
    rawRequestBody: body,
    requestHeaders: headers,
    requestBody: body,
    requestJson: body === undefined ? undefined : JSON.parse(body),
    status: s.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{}',
    responseJson: {},
    actorPersona: s.who,
    actorTenant: TENANT_OF[s.who] ?? null,
    actorRole: 'member',
    credentialFingerprint: `fp-${s.who}`,
    usedHandles: [],
  }
}

type Slot = 'before_create' | 'in_window' | 'after_probe'
interface Twin {
  readonly at?: Slot
  readonly who?: string
  readonly status?: number
  readonly method?: string
  readonly path?: string
}

/** One round: the owner's create + reads, the denied outsider replay, the prober's probe, optionally one twin. */
function plan(twin: Twin | null) {
  const own: Step | null =
    twin === null
      ? null
      : {
          id: 'peerOwn',
          who: twin.who ?? 'outsider',
          method: twin.method ?? 'PATCH',
          path: twin.path ?? '/api/items/97',
          status: twin.status ?? 200,
        }
  const slot = (s: Slot): Step[] =>
    own !== null && (twin?.at ?? 'before_create') === s ? [own] : []
  const steps: Step[] = [
    ...slot('before_create'),
    { id: 'create', who: 'owner', method: 'POST', path: '/api/items', status: 201 },
    { id: 'before', who: 'owner', method: 'GET', path: '/api/items/41', status: 200 },
    { id: 'outsider', who: 'outsider', method: 'PATCH', path: '/api/items/41', status: 403 },
    ...slot('in_window'),
    { id: 'probe', who: 'prober', method: 'PATCH', path: '/api/items/41', status: 200 },
    ...slot('after_probe'),
  ]
  const xs = steps.map((s, i) => recorded(s, i + 1))
  const by = (id: string) => xs.find(e => e.exchangeId === id)!
  const outsider: Extract<ForeignPeerControlOutcome, { readonly ok: true }> = {
    ok: true,
    source: 'recorded',
    peerPersona: 'outsider',
    exchangeId: 'outsider',
    exchange: by('outsider'),
    tenancy: 'cross_tenant',
  }
  const claim = { create: by('create'), baseline: by('before'), probe: by('probe') }
  return thirdTenantControlOf(xs, claim, outsider)
}

const BARE = { kind: 'peer_denied', exchangeId: 'outsider', tenancy: 'cross_tenant' } as const

describe('CC-R4 Item 3: the host plans canonical_op_denied', () => {
  test('TP: the peer served the same operation on its own object before the anchor -> its twin is cited', () => {
    assert.deepEqual(plan({}), {
      kind: 'canonical_op_denied',
      exchangeId: 'outsider',
      peerOwn: 'peerOwn',
      tenancy: 'cross_tenant',
    })
  })

  test('no twin keeps the bare peer_denied', () => {
    assert.deepEqual(plan(null), BARE)
  })
})

describe('CC-R4 Item 3: a twin the kernel could not admit is never cited (bare peer_denied)', () => {
  const cases: ReadonlyArray<readonly [string, Twin]> = [
    ['inside the anchor..probe window', { at: 'in_window' }],
    ['after the probe', { at: 'after_probe' }],
    ['sent by another principal', { who: 'other' }],
    ['refused (a role-gated peer holds no capability)', { status: 403 }],
    ['another method', { method: 'PUT' }],
    ['another operation', { path: '/api/boards/97' }],
    ['the probe target itself', { path: '/api/items/41' }],
  ]
  for (const [name, twin] of cases)
    test(name, () => {
      assert.deepEqual(plan(twin), BARE)
    })
})
