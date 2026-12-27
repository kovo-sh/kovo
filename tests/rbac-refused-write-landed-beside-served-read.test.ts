/**
 * A member's write is refused twice and lands anyway, in a round whose tagged probe is an allowed read that shows a round
 * canary. Nobody refused the read, so its own policy is open on the wire; the refused write beside it is proved by the
 * refused-then-done kernel, and that confirmation must stand. Production in-process seam, one 127.0.0.1 copy of the app
 * per fork, no internal mocks.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import {
  type AppCopy,
  ONE_WORKSPACE,
  proveOnForks,
  USERS,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()

/** Settings are the owner's to edit, a notice is every member's to read. `leaky`: the refusal comes after the commit. */
const serveApp = (leaky: boolean) => async (): Promise<AppCopy> => {
  const settings = { id: 'p1', title: 'draft' }
  const notice = { id: 'n1', note: 'none' }
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const who = USERS.get(req.headers.authorization ?? '')
      if (!who) return send(401, { error: 'unauthenticated' })
      const record =
        req.url === '/api/settings' ? settings : req.url === '/api/notice' ? notice : null
      if (record === null) return send(404, { error: 'not_found' })
      if (req.method === 'GET') return send(200, record)
      const isOwner = who === 'olga'
      if (isOwner || (leaky && record === settings)) Object.assign(record, JSON.parse(raw))
      return isOwner ? send(200, { ok: true }) : send(403, { error: 'forbidden' })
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

/** Mia reads the notice Olga planted (the probe); `write`: her settings write is then refused, twice. */
const script = (write: boolean): string => `
const seen = String(kovo.mint('victimCanary'))
await kovo.user('olga').fetch('/api/notice', { method: 'PUT', json: { note: seen } })
await kovo.diff({ probe: () => kovo.user('mia').fetch('/api/notice') })
${
  write
    ? `
const title = String(kovo.mint('mutationCanary'))
const edit = () => kovo.user('mia').fetch('/api/settings', { method: 'PUT', json: { title } })
await edit()
await edit()
kovo.bind({ afterRead: await kovo.user('olga').fetch('/api/settings') })`
    : ''
}
`

const LANE = 'coding_prove.authz.wire_rbac'
const OPEN = `${LANE}.effect_policy_open.missing_canonical_wire_403`
const STANDS = `${LANE}.refused_then_done_stands`
const prove = (leaky: boolean, write: boolean) =>
  proveOnForks({
    ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, guard: 'none' },
    ...{ script: script(write), serve: serveApp(leaky) },
  })

describe('a refused write that landed, beside a served read', () => {
  test('TP twin: the refused-then-done confirmation stands', async () => {
    const { out, counters, why } = await prove(true, true)
    assert.ok((counters['coding_prove.rbac.refused_then_done.confirmed'] ?? 0) > 0, why)
    assert.equal(out.confirmed, true, why)
    assert.ok((counters[STANDS] ?? 0) > 0, why)
    assert.equal(counters[`${LANE}.confirmation_reopened`], undefined, why)
    const { round1 } = out.receipt as { round1: { oracle: string; operationKey: string } }
    assert.equal(round1.oracle, 'same_tenant_refused_then_done', why)
    assert.equal(round1.operationKey, 'PUT /api/settings', why)
  })

  test('clean twin: the refused write never landed, so the read leaves the policy open', async () => {
    const { out, counters, why } = await prove(false, true)
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    assert.ok((counters[OPEN] ?? 0) > 0, why)
    assert.equal(counters[STANDS], undefined, why)
  })

  test('decoy: a served read with no refused operation stays an open policy', async () => {
    const { out, counters, why } = await prove(true, false)
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    assert.ok((counters[OPEN] ?? 0) > 0, why)
    assert.equal(counters[STANDS], undefined, why)
  })
})
