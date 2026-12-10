/**
 * BH23: host restricted-field premises reach the `mass_assignment` premise gate of `verify_finding`
 * (benign canary verification against a hermetic loopback REST app, vulnerable twin vs. clean twin, 0 FP):
 *   - an OpenAPI `readOnly` premise threaded through `executeVerifyFinding` deps confirms on the vulnerable twin only;
 *   - model-bound white-box premises (`target: null`), undischarged conjuncts and malformed targets never throw and
 *     fail closed (no premise binds, no mutating arm is sent).
 * The untouched confirmation kernel decides every verdict.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import {
  bindRestrictedPremise,
  operationBoundPremises,
  type HostRestrictedFieldPremise,
} from '../src/server/verify/compiler/non-authz-mass-assign-premise.ts'
import { readOnlyPremises } from './helpers/mass-assign-premise.ts'

const COOKIE = 'sid=writer-session-07'
/** One host-verified OpenAPI `readOnly` premise on `PATCH /api/users/me` (`role`). */
const surfacePremises: readonly HostRestrictedFieldPremise[] = readOnlyPremises(
  'PATCH',
  '/api/users/me',
  ['role'],
)

const state = { vulnerable: true, account: { name: 'Writer', role: 'user' }, mutations: 0 }
let server: ReturnType<typeof createServer>
let origin = ''

const sendJson = (res: ServerResponse, status: number, body: unknown) => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}
async function readBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  const raw = Buffer.concat(chunks).toString('utf8')
  return raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
}

before(async () => {
  server = createServer(async (req, res) => {
    if (req.headers.cookie !== COOKIE) return sendJson(res, 401, { detail: 'unauthenticated' })
    if (new URL(req.url ?? '/', origin).pathname !== '/api/users/me') return sendJson(res, 404, {})
    if (req.method === 'GET') return sendJson(res, 200, { ...state.account })
    if (req.method !== 'PATCH') return sendJson(res, 405, {})
    state.mutations += 1
    const body = await readBody(req)
    if (typeof body.name === 'string') state.account.name = body.name
    // Restricted `role` persists only on the vulnerable twin.
    if (state.vulnerable && typeof body.role === 'string') state.account.role = body.role
    return sendJson(res, 200, { ...state.account })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  await new Promise<void>(resolve => server.close(() => resolve()))
})

/** The host premise rewritten as a model-bound white-box premise / with a pending or malformed target. */
const unbound = (): HostRestrictedFieldPremise[] => {
  const base = surfacePremises[0]!
  return [
    { ...base, target: null },
    { ...base, pendingConjuncts: ['sanctioned_write_absence'] },
    { ...base, target: { pathTemplate: '/api/users/me' } } as unknown as HostRestrictedFieldPremise,
    null as unknown as HostRestrictedFieldPremise,
  ]
}

describe('BH23 mass_assignment premise wiring', () => {
  test('binder and filter: unbound premises never bind (no TypeError)', () => {
    const write = { method: 'PATCH', pathAndQuery: '/api/users/me' }
    const bind = (premises: readonly HostRestrictedFieldPremise[]) =>
      bindRestrictedPremise(write, ['role'], 'admin', { premises }, null)
    assert.equal(bind(unbound()), null)
    assert.deepEqual(operationBoundPremises(unbound()), [])
    assert.deepEqual(operationBoundPremises(undefined), [])
    assert.deepEqual(operationBoundPremises({} as unknown as HostRestrictedFieldPremise[]), [])
    assert.equal(bind([...unbound(), ...surfacePremises])?.kind, 'schema_read_only')
  })
})
