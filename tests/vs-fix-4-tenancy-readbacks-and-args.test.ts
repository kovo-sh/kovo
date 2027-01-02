/**
 * VS-FIX-4 Rung-1 (`<5s`, `$0`, pure selectors): owner-persona readbacks, adopted-write re-anchoring, decoded
 * protocol args as probe targets, RBAC privileged-control precedence + operation-scoped fallback, query-differential
 * baseline actor/method scoping with named missing arms, and `compute_expr` expected roles.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import type { BooleanPairRecordView } from '../src/server/verify/coding-prove/prove-byte-parity.ts'
import { resolveBooleanPairArms } from '../src/server/verify/coding-prove/prove-byte-parity.ts'
import type { BooleanOperandsMintRecord } from '../src/server/verify/coding-prove/prove-byte-parity.ts'
import { toAuthenticatedPersona } from '../src/server/verify/coding-prove/persona-aliases.ts'
import { resolveQueryDifferentialArms } from '../src/server/verify/coding-prove/prove-query-diff-arms.ts'
import { selectPrivilegedControl } from '../src/server/verify/coding-prove/support/rbac-privileged-control.ts'
import {
  rejectedProofOutcome,
  type RecordedProveExchange,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { requestTargetsOf } from '../src/server/verify/coding-prove/prove-request-targets.ts'
import { adoptedOwnerBinding } from '../src/server/verify/coding-prove/support/owner-canary-binding.ts'
import { selectOwnerReadbacks } from '../src/server/verify/coding-prove/support/settlement-probe.ts'

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'x',
  seq: 1,
  origin: 'http://o',
  method: 'GET',
  path: '/api/notes/n-9f3c',
  pathAndQuery: '/api/notes/n-9f3c',
  query: {},
  rawRequestUrl: '/api/notes/n-9f3c',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'owner_a',
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: 'fp-owner-a',
  usedHandles: [],
  ...over,
})

const asB = {
  actorPersona: 'member_b',
  actorTenant: 'tenant-b',
  credentialFingerprint: 'fp-b',
} as const
const memberA = { actorPersona: 'member_a', credentialFingerprint: 'fp-member-a' } as const

describe('VS-FIX-4 owner readbacks are scoped to ONE owner persona, latest tagged first', () => {
  const setup = ex({
    exchangeId: 'setup',
    seq: 1,
    method: 'POST',
    status: 201,
    roleTag: 'victimSetup',
  })
  const early = ex({ exchangeId: 'early', seq: 2, roleTag: 'beforeRead' })
  const late = ex({ exchangeId: 'late', seq: 3, roleTag: 'beforeRead' })
  const sibling = ex({ exchangeId: 'sibling', seq: 4, ...memberA })
  const probe = ex({ exchangeId: 'probe', seq: 5, method: 'PATCH', roleTag: 'probe', ...asB })
  const siblingAfter = ex({ exchangeId: 'sib-after', seq: 6, ...memberA })
  const ownerAfter = ex({ exchangeId: 'owner-after', seq: 7 })
  const all = [setup, early, late, sibling, probe, siblingAfter, ownerAfter]
  const write = { mode: 'write', canary: null } as const

  it('picks the latest tagged beforeRead and never a sibling persona of the owner tenant', () => {
    const owner = toAuthenticatedPersona('owner_a')!
    const r = selectOwnerReadbacks(all, probe, 'tenant-a', write, owner)
    assert.equal(r.beforeRead?.exchangeId, 'late')
    assert.equal(r.beforeReadBasis, 'tagged')
    assert.equal(
      r.afterRead?.exchangeId,
      'owner-after',
      'a second persona never stands in after the probe',
    )
  })

  it("without an explicit owner, the tenant's tagged victimSetup persona scopes the readbacks", () => {
    const untagged = all.map(e => (e.roleTag === 'beforeRead' ? { ...e, roleTag: undefined } : e))
    const r = selectOwnerReadbacks(untagged, untagged[4]!, 'tenant-a', write)
    assert.equal(r.beforeRead?.exchangeId, 'late', 'latest owner_a read, never sibling #4')
    assert.equal(r.afterRead?.exchangeId, 'owner-after')
  })
})

describe('VS-FIX-4 adopted ids from a write re-anchor on the same persona tagged beforeRead', () => {
  const created = ex({
    exchangeId: 'create',
    seq: 1,
    method: 'POST',
    path: '/api/notes',
    status: 201,
  })
  const reread = ex({
    exchangeId: 'reread',
    seq: 2,
    roleTag: 'beforeRead',
    responseBody: '{"id":"n-9f3c","title":"x"}',
  })
  const probe = ex({ exchangeId: 'probe', seq: 3, roleTag: 'probe', ...asB })
  const adopted = [{ value: 'n-9f3c', exchangeId: 'create' }]

  it('anchors on the owner GET readback that returns the adopted id', () => {
    const bound = adoptedOwnerBinding([created, reread, probe], adopted)
    assert.equal(bound?.anchor.exchangeId, 'reread')
    assert.equal(bound?.ownerPersona, 'owner_a')
  })

  it('a sibling persona readback or a read that never returned the id keeps the write anchor', () => {
    const sibling = { ...reread, ...memberA }
    assert.equal(
      adoptedOwnerBinding([created, sibling, probe], adopted)?.anchor.exchangeId,
      'create',
    )
    const blind = { ...reread, responseBody: '{}' }
    assert.equal(adoptedOwnerBinding([created, blind, probe], adopted)?.anchor.exchangeId, 'create')
  })
})

describe('VS-FIX-4 decoded protocol args are probe targets', () => {
  const owner = ex({
    exchangeId: 'owner',
    seq: 1,
    path: '/api/notes',
    responseBody: '[{"id":"n-9f3c"}]',
  })
  const adopted = [{ value: 'n-9f3c', exchangeId: 'owner' }]

  it('binds a tRPC ?input={"json":{"id":...}} probe', () => {
    const input = JSON.stringify({ json: { id: 'n-9f3c' } })
    const probe = ex({
      exchangeId: 'probe',
      seq: 2,
      path: '/api/trpc/note.byId',
      query: { input },
      roleTag: 'probe',
      ...asB,
    })
    assert.equal(adoptedOwnerBinding([owner, probe], adopted)?.canary, 'n-9f3c')
  })

  it('binds an inline GraphQL literal item(id: "...") probe and lists it as a target', () => {
    const body = { query: 'query { note(id: "n-9f3c") { title } }' }
    const probe = ex({
      exchangeId: 'probe',
      seq: 2,
      method: 'POST',
      path: '/graphql',
      requestHeaders: { 'content-type': 'application/json' },
      requestJson: body,
      requestBody: JSON.stringify(body),
      roleTag: 'probe',
      ...asB,
    })
    assert.ok(requestTargetsOf(probe).includes('n-9f3c'))
    assert.equal(adoptedOwnerBinding([owner, probe], adopted)?.canary, 'n-9f3c')
  })
})

describe('VS-FIX-4 RBAC privileged control precedence and operation-scoped fallback', () => {
  const outranks = (a: string, b: string) => a === 'admin_a' && b === 'viewer_a'
  const admin = {
    actorPersona: 'admin_a',
    actorRole: 'admin',
    credentialFingerprint: 'fp-admin',
  } as const
  const probe = ex({
    exchangeId: 'probe',
    seq: 9,
    method: 'DELETE',
    actorPersona: 'viewer_a',
    actorRole: 'viewer',
    credentialFingerprint: 'fp-v',
    roleTag: 'probe',
  })

  it('privilegedControl wins over an earlier control tag', () => {
    const control = ex({ exchangeId: 'control', seq: 1, roleTag: 'control', ...admin })
    const priv = ex({ exchangeId: 'priv', seq: 2, roleTag: 'privilegedControl', ...admin })
    assert.equal(
      selectPrivilegedControl([control, priv, probe], probe, outranks)?.exchangeId,
      'priv',
    )
  })

  it("untagged: the latest earlier same-operation same-path K3-admitted control, never admin's setup call", () => {
    const setupCall = ex({
      exchangeId: 'setup',
      seq: 1,
      method: 'POST',
      path: '/api/notes',
      ...admin,
    })
    const sameOp = ex({ exchangeId: 'same-op', seq: 2, method: 'DELETE', ...admin })
    const later = ex({ exchangeId: 'later', seq: 10, method: 'DELETE', ...admin })
    const denied = ex({ exchangeId: 'denied', seq: 3, method: 'DELETE', status: 403, ...admin })
    const xs = [setupCall, sameOp, denied, probe, later]
    assert.equal(selectPrivilegedControl(xs, probe, outranks)?.exchangeId, 'same-op')
    assert.equal(selectPrivilegedControl([setupCall, probe], probe, outranks), undefined)
  })
})

describe('VS-FIX-4 query-differential baseline scoping and named missing arms', () => {
  const [HA, HE, HU] = ['a', 'e', 'f'].map(c => `__KOVO_MINT_${c.repeat(16)}__`) as [
    string,
    string,
    string,
  ]
  const rec: BooleanOperandsMintRecord = {
    challengeId: 'c',
    aHandle: HA,
    bEqualHandle: HE,
    bUnequalHandle: HU,
    format: 'numeric',
    aValue: '123',
    bEqualValue: '123',
    bUnequalValue: '456',
    entropyBits: 39,
  }
  const get = (id: string, seq: number, url: string, handles: string[], over = {}) =>
    ex({ exchangeId: id, seq, path: '/search', rawRequestUrl: url, usedHandles: handles, ...over })

  it('the untagged baseline is the latest earlier same-method same-actor request', () => {
    const setup = get('setup', 1, '/search', [], { method: 'POST' })
    const otherActor = get('other', 2, '/search?a=1&b=1', [], memberA)
    const base = get('base', 3, '/search?a=1&b=1', [])
    const t = get('true', 4, `/search?a=${HA}&b=${HE}`, [HA, HE])
    const f = get('false', 5, `/search?a=${HA}&b=${HU}`, [HA, HU])
    const r = resolveQueryDifferentialArms([], [rec], [setup, otherActor, base, t, f], 'http://o')
    assert.ok(r.ok, JSON.stringify(r))
    assert.equal(r.baselineEx.exchangeId, 'base')
    const noBase = resolveQueryDifferentialArms([], [rec], [setup, otherActor, t, f], 'http://o')
    assert.equal(noBase.ok, false)
    if (!noBase.ok) {
      assert.equal(noBase.reasonCode, 'missing_baseline_exchange')
      assert.match(noBase.hint, /Missing arm: base/)
    }
  })

  it('names the exact missing operand arm', () => {
    const t = get('true', 1, `/search?a=${HA}&b=${HE}`, [HA, HE])
    const r = resolveQueryDifferentialArms([], [rec], [t], 'http://o')
    assert.equal(r.ok, false)
    if (!r.ok) assert.match(r.hint, /Missing minted operand arm\(s\): falseArm —/)
  })

  it('names the exact missing booleanPair arm', () => {
    const bp = { baseHandle: 'PB', trueHandle: 'PT', falseHandle: 'PF' } as BooleanPairRecordView
    const r = resolveBooleanPairArms([bp], [get('b', 1, '/search?q=PB', ['PB'])], 'http://o')
    assert.equal(r.ok, false)
    if (!r.ok) assert.match(r.hint, /^Missing arm\(s\): trueArm, falseArm —/)
  })
})

describe('VS-FIX-4 compute_expr expected roles', () => {
  // expectedRoles is the ORACLE_SPEC_REGISTRY mode projection (advisory): no mode leaves the multi-mode
  // compute_expr route unresolved (no demanded tag); the `stored` row declares its `afterRead` renders.
  it('same-exchange demands no role tag; stored mode projects its registry roles', () => {
    const empty = {
      probeAdjudication: null,
      exchanges: [],
      mintKinds: [],
      browserRoleTags: [],
      boundParams: [],
      console: [],
      scrub: (t: string) => t,
    }
    const missingOf = (mode: { readonly mode?: string }) =>
      rejectedProofOutcome({
        round: 1,
        round1: empty,
        input: { oracle: 'compute_expr', script: '', ...mode },
        result: { reasonCode: 'x' },
        notes: new Map(),
        onCounter: undefined,
        detail: [],
      }).expectedRoles?.missing
    assert.deepEqual(missingOf({}), [])
    assert.deepEqual(missingOf({ mode: 'stored' }), ['afterRead'])
  })
})
