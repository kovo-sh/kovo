/**
 * Rung-1 (<5s, `$0`, loopback-free) pins for two role-settlement selections: a read probe among equal-rank peers pivots to
 * cross-tenant read peer isolation, and `ownerPersona` pins the readbacks to the bound victim owner.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { AuthenticatedPersona } from '../src/server/core/ports/surface-types.ts'
import { peerWritePivotOf } from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import { type RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { selectOwnerReadbacks } from '../src/server/verify/coding-prove/support/settlement-probe.ts'

const ORIGIN = 'http://127.0.0.1:4312'
const ENTITY = '/api/projects/prj-owner-91'
const personas = [
  { id: 'owner', tenant: 'tenant-a', role: 'admin' },
  { id: 'member', tenant: 'tenant-a', role: 'member' },
]
const infoOf = (p: string) => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null }

const ex = (
  exchangeId: string,
  seq: number,
  actorPersona: string,
  method: string,
  path: string,
  status: number,
  body: unknown,
  extra: { roleTag?: string; reqBody?: unknown; html?: string } = {},
): RecordedProveExchange => {
  const anon = actorPersona === 'anonymous'
  const requestBody = extra.reqBody === undefined ? undefined : JSON.stringify(extra.reqBody)
  return {
    exchangeId,
    seq,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: requestBody,
    requestHeaders: { accept: 'application/json' },
    requestBody,
    requestJson: extra.reqBody,
    status,
    responseHeaders: { 'content-type': extra.html ? 'text/html' : 'application/json' },
    responseBody: extra.html ?? JSON.stringify(body),
    responseJson: extra.html ? undefined : body,
    actorPersona,
    actorTenant: anon ? null : 'tenant-a',
    actorRole: anon ? null : (infoOf(actorPersona).role ?? null),
    credentialFingerprint: anon ? null : `fp-${actorPersona}`,
    usedHandles: [],
    ...(extra.roleTag ? { roleTag: extra.roleTag } : {}),
  } as RecordedProveExchange
}

describe('C62-W3 settlement notes and selections', () => {
  it('read-probe premise gap among equal-rank peers pivots to cross-tenant read peer isolation', () => {
    const peers = [
      { id: 'ana', tenant: 'tenant-a', role: 'member' },
      { id: 'ben', tenant: 'tenant-a', role: 'member' },
    ]
    const of = (p: string) => peers.find(x => x.id === p) ?? { id: p, tenant: null, role: null }
    const read = { method: 'GET', actorPersona: 'ana', isReadOperation: true }
    const pivot = peerWritePivotOf(read, ['ben'], 'tenant-a', of)
    assert.deepEqual(
      [pivot?.route, pivot?.mode, pivot?.peers],
      ['cross_tenant_read', 'read', ['ben']],
    )
    const write = { method: 'PUT', actorPersona: 'ana', isReadOperation: false }
    assert.equal(peerWritePivotOf(write, ['ben'], 'tenant-a', of)?.mode, 'write')
  })

  it('ownerPersona pins the readbacks to the bound victim owner, never a same-tenant peer read', () => {
    const xs = [
      ex('o-read', 1, 'owner', 'GET', ENTITY, 200, { id: 'prj-owner-91' }),
      ex('peer-read', 2, 'member', 'GET', ENTITY, 200, { id: 'prj-owner-91' }),
      ex('probe', 3, 'member', 'PUT', ENTITY, 200, { ok: true }, { roleTag: 'probe' }),
    ]
    const pick = selectOwnerReadbacks(
      xs,
      xs[2]!,
      'tenant-a',
      { mode: 'write', canary: null },
      'owner' as AuthenticatedPersona,
    )
    assert.equal(pick.beforeRead?.exchangeId, 'o-read')
  })
})
