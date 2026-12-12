/**
 * Resource-scoped persona order: per-scope behavioral dominance from custody-bound fact-log witnesses, never from a
 * global role string. Two personas sharing one global role dominate each other on different resources.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { describe, test } from 'node:test'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import {
  createScopedPersonaRankPort,
  type ScopedAccessWitness,
} from '../src/server/core/auth/scoped-persona-rank.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  extractResourceScopedWitnesses,
  scopedPersonaRankFromFactLog,
} from '../src/server/verify/inline/live-resource-scoped-witnesses.ts'

const ORIGIN = 'http://127.0.0.1:4310'
const T = 'tenant-a'

const allow = (persona: string, scopeId: string, opKey: string): ScopedAccessWitness => ({
  outcome: 'allow',
  tenant: T,
  scopeId,
  opKey,
  persona,
})
const deny = (
  persona: string,
  scopeId: string,
  opKey: string,
  by: string[],
): ScopedAccessWitness => ({
  outcome: 'deny',
  tenant: T,
  scopeId,
  opKey,
  persona,
  planeMatchedAllowers: by,
})

describe('createScopedPersonaRankPort', () => {
  test('equal global role: asymmetric dominance flips between resources', () => {
    const port = createScopedPersonaRankPort({
      witnesses: [
        allow('alice', 'R2', 'read'),
        allow('bob', 'R2', 'read'),
        allow('alice', 'R2', 'archive'),
        deny('bob', 'R2', 'archive', ['alice']),
        allow('bob', 'R1', 'read'),
        allow('alice', 'R1', 'read'),
        allow('bob', 'R1', 'archive'),
        deny('alice', 'R1', 'archive', ['bob']),
      ],
    })
    assert.equal(port.outranksOnScope('alice', 'bob', T, 'R2'), true)
    assert.equal(port.outranksOnScope('bob', 'alice', T, 'R2'), false)
    assert.equal(port.outranksOnScope('bob', 'alice', T, 'R1'), true)
    assert.equal(port.outranksOnScope('alice', 'bob', T, 'R1'), false)
    assert.equal(
      port.outranksOnScope('alice', 'bob', 'tenant-b', 'R2'),
      false,
      'scope is tenant-bound',
    )
    assert.equal(port.outranksOnScope('alice', 'alice', T, 'R2'), false)
  })

  test('symmetric clean twins never order', () => {
    const symmetric = createScopedPersonaRankPort({
      witnesses: [
        allow('alice', 'R1', 'read'),
        allow('bob', 'R1', 'read'),
        allow('carol', 'R1', 'archive'),
        deny('alice', 'R1', 'archive', ['carol']),
        deny('bob', 'R1', 'archive', ['carol']),
      ],
    })
    assert.equal(symmetric.outranksOnScope('alice', 'bob', T, 'R1'), false)
    assert.equal(symmetric.outranksOnScope('bob', 'alice', T, 'R1'), false)
    const horizontal = createScopedPersonaRankPort({
      witnesses: [
        allow('alice', 'R1', 'a'),
        deny('bob', 'R1', 'a', ['alice']),
        allow('bob', 'R1', 'b'),
        deny('alice', 'R1', 'b', ['bob']),
      ],
    })
    assert.equal(horizontal.outranksOnScope('alice', 'bob', T, 'R1'), false, 'direct-pair veto')
    assert.equal(horizontal.outranksOnScope('bob', 'alice', T, 'R1'), false, 'direct-pair veto')
  })

  test('fail closed: unprobed capability, unmatched plane, contradictory cell', () => {
    const uncovered = createScopedPersonaRankPort({
      witnesses: [
        allow('alice', 'R1', 'a'),
        deny('bob', 'R1', 'a', ['alice']),
        allow('bob', 'R1', 'b'),
      ],
    })
    assert.equal(
      uncovered.outranksOnScope('alice', 'bob', T, 'R1'),
      false,
      'bob op b never seen for alice',
    )
    const unmatched = createScopedPersonaRankPort({
      witnesses: [allow('alice', 'R1', 'a'), deny('bob', 'R1', 'a', ['carol'])],
    })
    assert.equal(
      unmatched.outranksOnScope('alice', 'bob', T, 'R1'),
      false,
      'alice not plane-matched',
    )
    const mixed = createScopedPersonaRankPort({
      witnesses: [
        allow('alice', 'R1', 'a'),
        deny('bob', 'R1', 'a', ['alice']),
        allow('bob', 'R1', 'a'),
      ],
    })
    assert.equal(mixed.outranksOnScope('alice', 'bob', T, 'R1'), false, 'bob was also allowed on a')
  })

  test('rank port imports nothing; extractor never reaches a declared role ladder', () => {
    const root = resolve(import.meta.dirname, '..')
    const config = loadResolverConfig(root)
    assert.deepEqual(
      extractResolvedImports('src/server/core/auth/scoped-persona-rank.ts', config),
      [],
    )
    const targets = extractResolvedImports(
      'src/server/verify/inline/live-resource-scoped-witnesses.ts',
      config,
    ).map(e => e.resolved)
    for (const banned of [
      'src/server/core/auth/persona-rank.ts',
      'src/server/kernel/oracles/intra-tenant-rbac-helpers.ts',
      'src/server/verify/inline/persona-role-order.ts',
    ])
      assert.equal(targets.includes(banned), false, banned)
  })
})

describe('extractResourceScopedWitnesses over a real HostFactLog', () => {
  let n = 0
  const record = (
    log: HostFactLog,
    persona: string,
    token: string,
    method: string,
    path: string,
    status: number,
    extraHeaders: Record<string, string> = {},
  ): void => {
    log.recordExchange({
      exchangeId: `x-${++n}`,
      actor: persona,
      actorRole: 'member',
      actorTenant: T,
      method,
      origin: ORIGIN,
      pathAndQuery: path,
      status,
      requestHeaders: { authorization: `Bearer ${token}`, ...extraHeaders },
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: status < 300 ? '{"id":"obj","ok":true}' : '{"error":"forbidden"}',
    })
  }
  const scopeOf = (ws: readonly ScopedAccessWitness[], id: string): string =>
    ws.find(w => w.scopeId.includes(id))!.scopeId

  test('member == member: admin-like on one project, read-only on the other', () => {
    const log = new HostFactLog()
    for (const [p, tok] of [
      ['alice', 'ta'],
      ['bob', 'tb'],
    ])
      for (const prj of ['prj_1001', 'prj_2002'])
        record(log, p!, tok!, 'GET', `/v1/projects/${prj}`, 200)
    record(log, 'alice', 'ta', 'POST', '/v1/projects/prj_2002/archive', 200)
    record(log, 'bob', 'tb', 'POST', '/v1/projects/prj_2002/archive', 403)
    record(log, 'bob', 'tb', 'POST', '/v1/projects/prj_1001/archive', 200)
    record(log, 'alice', 'ta', 'POST', '/v1/projects/prj_1001/archive', 403)
    record(log, 'alice', 'ta', 'GET', '/v1/projects/prj_1001', 200)
    record(log, 'bob', 'tb', 'GET', '/v1/projects/prj_2002', 200)
    record(log, 'bob', 'tb', 'GET', '/v1/me', 200)
    const ws = extractResourceScopedWitnesses(log)
    assert.equal(ws.filter(w => w.outcome === 'deny').length, 2)
    assert.equal(
      ws.some(w => w.opKey.includes('/v1/me')),
      false,
      'no concrete id = no resource scope',
    )
    const port = scopedPersonaRankFromFactLog(log)
    const r1 = scopeOf(ws, 'prj_1001'),
      r2 = scopeOf(ws, 'prj_2002')
    assert.notEqual(r1, r2)
    assert.equal(port.outranksOnScope('alice', 'bob', T, r2), true)
    assert.equal(port.outranksOnScope('bob', 'alice', T, r2), false)
    assert.equal(port.outranksOnScope('bob', 'alice', T, r1), true)
    assert.equal(port.outranksOnScope('alice', 'bob', T, r1), false)
  })

  test('denials without post-denial liveness or plane parity are never witnesses', () => {
    const log = new HostFactLog()
    record(log, 'alice', 'ta', 'POST', '/v1/projects/prj_3003/archive', 200)
    record(log, 'bob', 'tb', 'POST', '/v1/projects/prj_3003/archive', 403)
    record(log, 'bob', 'tb-rotated', 'GET', '/v1/projects/prj_3003', 200)
    record(log, 'carol', 'tc', 'POST', '/v1/projects/prj_3003/archive', 403, {
      'x-mode': 'preview',
    })
    record(log, 'carol', 'tc', 'GET', '/v1/projects/prj_3003', 200)
    record(log, 'dave', 'td', 'POST', '/v1/projects/prj_3003/archive', 403)
    const ws = extractResourceScopedWitnesses(log)
    assert.deepEqual(
      ws.filter(w => w.outcome === 'deny'),
      [],
      'bob: credential never shown live again; carol: one-sided header; dave: never alive',
    )
    const port = scopedPersonaRankFromFactLog(log)
    const r = scopeOf(ws, 'prj_3003')
    for (const other of ['bob', 'carol', 'dave'])
      assert.equal(port.outranksOnScope('alice', other, T, r), false, other)
  })
})
