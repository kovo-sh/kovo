/**
 * A GraphQL server may refuse in a `200` whose envelope says `FORBIDDEN`. When the owner's control is refused that way,
 * nobody opened the operation, so the member's refusal is no verified denial and the round stays open. Once the owner is
 * served, the same refusal of the member settles as the enforced control.
 *
 * Production in-process seam on attested forks, no internal mocks. The app closes an owner-only mutation, and refuses
 * everybody who leaves out the tenant header.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import { classifyProveOutcome } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { RBAC_PROBE_DENIED } from '../src/server/verify/coding-prove/prove-rbac-refusal-class.ts'
import {
  ONE_WORKSPACE,
  proveOnForks,
  USERS,
  useAuthzLoopbackHost,
  type AppCopy,
} from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()

/** How the app refuses the member: in the envelope of a `200`, or with a wire status. */
type MemberRefusal = 'envelope' | 401 | 403

async function serveGraphql(refusal: MemberRefusal): Promise<AppCopy> {
  const server = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const who = USERS.get(req.headers.authorization ?? '')
      if (!who) return send(401, { error: 'unauthenticated' })
      if (req.url !== '/graphql') return send(200, { name: who })
      if (who === 'mia' && refusal !== 'envelope') return send(refusal, { error: 'refused' })
      if (who === 'mia' || req.headers['x-tenant'] !== 'org-a')
        return send(200, {
          data: null,
          errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }],
        })
      return send(200, { data: { closeBooks: { id: 'bk_7731', closed: true } } })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    },
  }
}

/** Mia reads her own page on both sides of the probe, so a `401` there is no dead session. */
const script = (headers: string): string => `
const close = who => kovo.user(who).fetch('/graphql', {
  method: 'POST',
  headers: ${headers},
  json: { operationName: 'CloseBooks', query: 'mutation CloseBooks { closeBooks { id closed } }' },
})
await kovo.user('mia').fetch('/api/me')
await kovo.control(() => close('olga'))
await kovo.probe(() => close('mia'))
await kovo.user('mia').fetch('/api/me')
`

const prove = (refusal: MemberRefusal, headers: string) =>
  proveOnForks({
    ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, guard: 'none' },
    ...{ script: script(headers), serve: () => serveGraphql(refusal) },
  })

for (const refusal of ['envelope', 403, 401] as const)
  describe(`a member refused by ${refusal}`, () => {
    test('stays open when the control was refused in a 200 envelope', async () => {
      const r = await prove(refusal, '{}')
      assert.equal(r.out.confirmed, false, r.why)
      assert.notEqual(r.out.reasonCode, RBAC_PROBE_DENIED, r.why)
      assert.equal(classifyProveOutcome(r.out), 'open', r.why)
    })

    test('twin: settles enforced_control when the control was served', async () => {
      const r = await prove(refusal, "{ 'x-tenant': 'org-a' }")
      assert.equal(r.out.confirmed, false, r.why)
      assert.equal(r.out.reasonCode, RBAC_PROBE_DENIED, r.why)
      assert.equal(classifyProveOutcome(r.out), 'enforced_control', r.why)
    })
  })
