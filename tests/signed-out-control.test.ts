/**
 * The signed-out control of a proof, over the production in-process seam (no internal mocks): it is a request that sent
 * no credential. A request whose token the app rejected has no account either, but somebody did sign it.
 *
 * The rounds run on a live target that can never fork: a fork round that sent a credential of its own is never attested,
 * so no core reads it.
 */
import assert from 'node:assert/strict'
import { createServer, request } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import type { SealedSighting } from '../src/server/verify/coding-prove/prove-auto-infer.ts'
import { senderOf } from '../src/server/verify/coding-prove/projector/round-hops.ts'
import {
  ONE_WORKSPACE,
  proveOnForks as prove,
  serveCopy,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
} from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()

/** The host lets a script send exactly this one made-up token; the app rejects it. */
const REJECTED_TOKEN = `
await kovo.user('anon').fetch('/api/%72eports/' + id, { headers: { authorization: 'Bearer kovo-invalid-probe' } })
`
const SIGNED_OUT = `
await kovo.user('anon').fetch('/api/%72eports/' + id)
`
const MAKE = `
const make = async (who, note, slug) =>
  (await (await kovo.user(who).fetch('/api/reports', { method: 'POST', json: { note, slug } })).json()).id
`
/** What the member is refused, and then served in another spelling, with Olga's own read of both reports. */
const PROBE = `
await kovo.user('olga').fetch('/api/reports/' + id)
await kovo.user('mia').fetch('/api/reports/' + id)
await kovo.probe(() => kovo.user('mia').fetch('/api/%72eports/' + id))
await kovo.user('mia').fetch('/api/reports/' + id)
`
/** `first` is sent once the report exists and before the member asks for it, `last` after the round. */
const roleScript = (first: string, last: string): string => `${MAKE}
const older = await make('olga', 'older')
await kovo.user('mia').fetch('/api/reports/' + older)
const id = await make('olga', String(kovo.mint('victimCanary')))
await kovo.user('olga').fetch('/api/reports/' + older)
${first}${PROBE}${last}`
/**
 * Mia reads her own report in both spellings, and asks for an older one of Olga's before it exists: the live target's
 * sibling control, in the probe's own spelling. Its name is new in every round, for both rounds share the target.
 */
const crossScript = (first: string, last: string): string => `${MAKE}
const own = await make('mia', 'mine')
await kovo.user('mia').fetch('/api/reports/' + own)
await kovo.user('mia').fetch('/api/%72eports/' + own)
const older = own.slice(0, -4) + 'aaaa'
await kovo.user('mia').fetch('/api/%72eports/' + older)
await make('olga', 'older', older)
const id = await make('olga', String(kovo.mint('victimCanary')))
await kovo.user('olga').fetch('/api/%72eports/' + older)
${first}${PROBE}${last}`

/** The app behind a front that signs every credential-free read of the other spelling in as Olga: it is public. */
async function servePublicSpelling(perOwner: boolean): Promise<AppCopy> {
  const app = await serveCopy('raw_path', perOwner, 'absent')
  const olga = [...USERS].find(([, who]) => who === 'olga')![0]
  const front = createServer((req, res) => {
    const isOpen = req.headers.authorization === undefined && req.url?.startsWith('/api/%72eports/')
    const headers = isOpen ? { ...req.headers, authorization: olga } : req.headers
    const { hostname, port } = new URL(app.origin)
    const onward = request({ hostname, port, method: req.method, path: req.url, headers }, got => {
      res.writeHead(got.statusCode!, got.headers)
      got.pipe(res)
    })
    onward.on('error', err => res.destroy(err))
    req.pipe(onward)
  })
  await new Promise<void>(r => front.listen(0, '127.0.0.1', r))
  const close = async (): Promise<void> => {
    front.closeAllConnections()
    await new Promise<void>(r => front.close(() => r()))
    await app.close()
  }
  return { origin: `http://127.0.0.1:${(front.address() as AddressInfo).port}`, close }
}

const LIVE = { guard: 'raw_path', universe: 'live' } as const
const CASES = [
  {
    name: 'a member read above their role',
    round: { ...LIVE, oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE },
    script: roleScript,
    rejectedFirst: { first: REJECTED_TOKEN, last: SIGNED_OUT },
    settled: 'coding_prove.projector.pure_settled.wire_rbac',
  },
  {
    name: 'a read across tenants',
    round: { ...LIVE, oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES },
    script: crossScript,
    // The isolation check of a live round admits no extra request between the owner's write and the probe.
    rejectedFirst: { first: '', last: REJECTED_TOKEN + SIGNED_OUT },
    settled: 'coding_prove.projector.pure_settled.authz_effect',
  },
] as const

for (const { name, round, script, rejectedFirst, settled } of CASES)
  describe(`the signed-out control of ${name}`, () => {
    test('TP twin: a round that sends no rejected token confirms', async () => {
      const { out, why } = await prove({ ...round, script: script('', SIGNED_OUT) })
      assert.equal(out.confirmed, true, why)
    })

    test('TP twin: a rejected token sent first does not hide the signed-out request', async () => {
      const { out, counters, why } = await prove({
        ...round,
        script: script(rejectedFirst.first, rejectedFirst.last),
      })
      assert.equal(out.confirmed, true, why)
      assert.ok((counters[settled] ?? 0) > 0, why)
    })

    test('clean twin: a rejected token alone is no signed-out control', async () => {
      const { out, why } = await prove({ ...round, script: script('', REJECTED_TOKEN) })
      assert.equal(out.confirmed, false, why)
    })

    // Without a signed-out request the host's own twin, whose made-up token is refused, must not stand in for one.
    for (const [sent, last] of [
      ['and the round asks signed out', REJECTED_TOKEN + SIGNED_OUT],
      ['and the round sends a rejected token alone', REJECTED_TOKEN],
    ] as const)
      test(`clean twin: the app serves the read to anybody, ${sent}`, async () => {
        const serve = () => servePublicSpelling(round.oracle === 'cross_tenant_read')
        const { out, why } = await prove({ ...round, serve, script: script('', last) })
        assert.equal(out.confirmed, false, why)
      })
  })

describe('who sent a hop', () => {
  const sender = (
    principal: string | null,
    headers: Readonly<Record<string, string>>,
    attestedAuthHeaders: readonly string[] = [],
  ) => {
    const plane = { headers: foldRequestHeaders(headers), attestedAuthHeaders }
    const request = { method: 'GET', target: '/api/reports', body: null, ...plane }
    return senderOf({ ex: {}, at: { principal, request } } as unknown as SealedSighting)
  }

  test('each case is told apart by the account and the recorded headers', () => {
    assert.equal(sender('mia', { authorization: 'Bearer made-up' }), 'named')
    assert.equal(sender(null, { accept: 'application/json' }), 'nobody')
    assert.equal(sender(null, { authorization: 'Bearer made-up' }), 'unnamed_credential')
    assert.equal(sender(null, { 'x-app-pass': 'made-up' }, ['x-app-pass']), 'unnamed_credential')
    assert.equal(sender(null, { Accept: 'text/html', accept: 'application/json' }), 'unread')
  })
})
