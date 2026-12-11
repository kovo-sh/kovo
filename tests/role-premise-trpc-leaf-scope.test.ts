/**
 * tRPC bare-leaf premise router scoping: a policy premise whose procedure path names no router (`GET /api/trpc/get`,
 * minted when the router mount prefix is unresolved) binds a probe only under its resolved guard router, never by
 * leaf suffix onto another router's procedure. Qualified premises keep their nested-mount suffix binding.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { buildHostRolePremisesFromPolicy } from '../src/server/verify/inline/role-premise-projection.ts'
import { operationKeyMatchesProbe } from '../src/server/verify/inline/role-premise-coverage.ts'
import { matchHostRolePremise } from '../src/server/verify/inline/role-premise-matcher.ts'

const probe = (proc: string) =>
  decodeProtocolRequest({ origin: 'http://app.test', method: 'GET', path: `/api/trpc/${proc}` })

const premisesFor = (operationHint: string, resource: string) =>
  buildHostRolePremisesFromPolicy([
    {
      kind: 'whitebox_guard_premise',
      resource,
      operationHint,
      requiredRoles: ['admin'],
      file: 'src/server/routers/root.ts',
      line: 12,
      evidenceSummary: "ctx.user.role !== 'admin'",
    },
  ])

describe('tRPC bare-leaf premise binds only under its resolved router', () => {
  it('an unscoped leaf premise never re-keys onto another router procedure', () => {
    const premises = premisesFor('GET /api/trpc/get', 'envelope')
    assert.equal(premises.length, 1)
    assert.equal(
      matchHostRolePremise(premises, probe('document.get'), { verifiedOnly: true }),
      null,
    )
    assert.equal(matchHostRolePremise(premises, probe('admin.document.get')), null)
    assert.equal(operationKeyMatchesProbe('GET /api/trpc/get', probe('document.get')), false)
  })

  it('clean twin: the leaf binds under its own resolved router and by exact identity', () => {
    const premises = premisesFor('GET /api/trpc/get', 'envelope')
    const hit = matchHostRolePremise(premises, probe('envelope.get'), { verifiedOnly: true })
    assert.equal(hit?.operationKey, probe('envelope.get').operationKey)
    assert.equal(matchHostRolePremise(premises, probe('get'))?.operationKey, 'GET /api/trpc/get')
    assert.equal(
      operationKeyMatchesProbe('GET /api/trpc/get', probe('envelope.get'), 'envelope'),
      true,
    )
    assert.equal(operationKeyMatchesProbe('GET /api/trpc/get', probe('get')), true)
  })

  it('qualified premises keep nested-mount suffix binding', () => {
    const premises = premisesFor('GET /api/trpc/document.get', 'documentRouter')
    const hit = matchHostRolePremise(premises, probe('org.document.get'))
    assert.equal(hit?.operationKey, probe('org.document.get').operationKey)
    assert.equal(matchHostRolePremise(premises, probe('envelope.get')), null)
  })
})
