/**
 * A followed redirect to another host leaves the anti-forgery header behind, so the last request's headers do not show
 * that the write carried one (<5s, `$0`, 127.0.0.1 only). The role-denial ledger must still know it: a 403 for a missing
 * token is no role denial, while a 403 for an account that did send its token still is.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { createV9BrokerTransport } from '../src/server/engine/live-egress.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant } from './helpers/real-grant.ts'
import { answering } from './helpers/result-arms.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const CSRF = { owner: 'ownerCsrfToken4711aa', member: 'memberCsrfToken0815bb' } as const
type Handle = keyof typeof CSRF

/** Owner then member send a write that redirects to the app's second host when it is accepted. */
async function redirectedWriteAsBoth(
  t: TestContext,
  setup: { readonly csrfHolders: readonly Handle[]; readonly isOwnerOnly: boolean },
) {
  const landed: (string | undefined)[] = []
  const second = await listenDisposable(t, (req, res) => {
    landed.push(req.headers['x-csrftoken']?.toString())
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{"id":7,"title":"published"}')
  })
  const arrived: { who: string; csrf: string | undefined; status: number }[] = []
  const first = await listenDisposable(t, (req, res) => {
    req.resume()
    const who = /sid=(owner|member)Session/.exec(req.headers.cookie ?? '')?.[1] ?? 'nobody'
    const csrf = req.headers['x-csrftoken']?.toString()
    const hasToken = csrf !== undefined && csrf === CSRF[who as Handle]
    const status = hasToken && (who === 'owner' || !setup.isOwnerOnly) ? 303 : 403
    arrived.push({ who, csrf, status })
    if (status === 303) res.writeHead(status, { location: `${second.origin}/reports/7` }).end()
    else res.writeHead(status, { 'content-type': 'application/json' }).end('{"error":"forbidden"}')
  })
  const persona = (handle: Handle) => {
    const at = { domain: '127.0.0.1', path: '/' }
    const cookies = [{ name: 'sid', value: `${handle}Session42`, ...at }]
    if (setup.csrfHolders.includes(handle))
      cookies.push({ name: 'csrftoken', value: CSRF[handle], ...at })
    return { handle, tenantRef: 'org-a', authKind: 'login', signedIn: { cookies } } as const
  }
  const egress = realEgressContext(
    realGrant(t, {
      origins: [first.origin, second.origin],
      personas: [persona('owner'), persona('member')],
    }),
  )
  const send = answering(createV9BrokerTransport(egress))
  for (const principalId of ['owner', 'member'])
    await send({
      ...{ round: { kind: 'no_round', reason: 'test' }, hopCustody: 'isolated_prove' },
      ...{ origin: first.origin, method: 'POST', path: '/api/reports/7/publish', principalId },
      headers: {},
    })
  return { arrived, landed, ledger: egress.liveRoleDenial.ledger }
}

test('a 403 for a missing token is no role denial when the accepted write was redirected', async t => {
  const setup = { csrfHolders: ['owner'], isOwnerOnly: false } as const
  const { arrived, landed, ledger } = await redirectedWriteAsBoth(t, setup)
  assert.deepEqual(arrived, [
    { who: 'owner', csrf: CSRF.owner, status: 303 },
    { who: 'member', csrf: undefined, status: 403 },
  ])
  assert.deepEqual(landed, [undefined], 'the second host never gets the token')
  assert.deepEqual(ledger.pairs(), [])
  assert.deepEqual(ledger.witnesses(), [])
})

test('a 403 for an account that sent its token is still a role denial after the redirect', async t => {
  const setup = { csrfHolders: ['owner', 'member'], isOwnerOnly: true } as const
  const { arrived, ledger } = await redirectedWriteAsBoth(t, setup)
  assert.deepEqual(arrived, [
    { who: 'owner', csrf: CSRF.owner, status: 303 },
    { who: 'member', csrf: CSRF.member, status: 403 },
  ])
  assert.deepEqual(
    ledger.pairs().map(p => [p.kind, p.ownerCredKey, p.memberCredKey]),
    [['operation_denial', 'owner', 'member']],
  )
})
