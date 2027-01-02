/**
 * The role-denial ledger reads the request headers the broker put on the wire, not the ones the caller asked for (<5s, `$0`,
 * 127.0.0.1 only). The broker adds the anti-forgery header from an account's own cookies, so a 403 for a missing token must
 * not read as a role denial, while a 403 for an account that did send its token still must.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { createV9BrokerTransport } from '../src/server/engine/live-egress.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant, type RealPersona } from './helpers/real-grant.ts'
import { answering } from './helpers/result-arms.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const CSRF = { owner: 'ownerCsrfToken4711aa', member: 'memberCsrfToken0815bb' } as const
type Handle = keyof typeof CSRF

interface Setup {
  /** The accounts whose jar holds an anti-forgery cookie. */
  readonly csrfHolders: readonly Handle[]
  /** Whether the app serves the write to the owner only, whatever token the member sends. */
  readonly isOwnerOnly: boolean
  readonly routingHeaders?: Readonly<Record<Handle, Readonly<Record<string, string>>>>
}

/** Owner then member send the same write through the live transport; what the app received and what the ledger paired. */
async function writeAsBoth(t: TestContext, setup: Setup) {
  const arrived: { who: string; csrf: string | undefined; status: number }[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume()
    const who = /sid=(owner|member)Session/.exec(req.headers.cookie ?? '')?.[1] ?? 'nobody'
    const csrf = req.headers['x-csrftoken']?.toString()
    const hasToken = csrf !== undefined && csrf === CSRF[who as Handle]
    const status = hasToken && (who === 'owner' || !setup.isOwnerOnly) ? 200 : 403
    arrived.push({ who, csrf, status })
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(status === 200 ? '{"id":7,"title":"renamed"}' : '{"error":"forbidden"}')
  })
  const persona = (handle: Handle): RealPersona => {
    const at = { domain: '127.0.0.1', path: '/' }
    const cookies = [{ name: 'sid', value: `${handle}Session42`, ...at }]
    if (setup.csrfHolders.includes(handle))
      cookies.push({ name: 'csrftoken', value: CSRF[handle], ...at })
    const routingHeaders = setup.routingHeaders?.[handle]
    return {
      handle,
      tenantRef: 'org-a',
      authKind: 'login',
      signedIn: { cookies },
      ...(routingHeaders ? { routingHeaders } : {}),
    }
  }
  const egress = realEgressContext(
    realGrant(t, { origins: [origin], personas: [persona('owner'), persona('member')] }),
  )
  const send = answering(createV9BrokerTransport(egress))
  for (const principalId of ['owner', 'member'])
    await send({
      ...{ round: { kind: 'no_round', reason: 'test' }, hopCustody: 'isolated_prove' },
      ...{ origin, method: 'POST', path: '/api/reports/7', principalId },
      ...{ headers: { 'content-type': 'application/json' }, body: '{"title":"renamed"}' },
    })
  return { arrived, ledger: egress.liveRoleDenial.ledger }
}

test('a 403 for a missing anti-forgery token is no role denial', async t => {
  const { arrived, ledger } = await writeAsBoth(t, { csrfHolders: ['owner'], isOwnerOnly: false })
  assert.deepEqual(arrived, [
    { who: 'owner', csrf: CSRF.owner, status: 200 },
    { who: 'member', csrf: undefined, status: 403 },
  ])
  assert.deepEqual(ledger.pairs(), [])
  assert.deepEqual(ledger.witnesses(), [])
})

test('a 403 for an account that sent its own valid token is still a role denial', async t => {
  const { arrived, ledger } = await writeAsBoth(t, {
    csrfHolders: ['owner', 'member'],
    isOwnerOnly: true,
  })
  assert.deepEqual(arrived, [
    { who: 'owner', csrf: CSRF.owner, status: 200 },
    { who: 'member', csrf: CSRF.member, status: 403 },
  ])
  assert.deepEqual(
    ledger.pairs().map(p => [p.kind, p.ownerCredKey, p.memberCredKey]),
    [['operation_denial', 'owner', 'member']],
  )
  assert.equal(ledger.witnesses().length, 1)
})

test('headers the operator set per account are on the wire too, and do not hide a role denial', async t => {
  const { ledger } = await writeAsBoth(t, {
    csrfHolders: ['owner', 'member'],
    isOwnerOnly: true,
    routingHeaders: { owner: { 'x-workspace-view': 'a' }, member: { 'x-workspace-view': 'b' } },
  })
  assert.equal(ledger.pairs().length, 1)
})
