/**
 * What a run's own gate does with the requests of its seam (`real-seam-send.ts`), for a test file whose cases only send what
 * is allowed. A copy of the egress context had no scope, no stored run and no ledger of refusals, so a break in what reads
 * them stopped every case; over the real parts it would pass unseen. Checked here:
 *   - a redirect passes through an origin with the sign-in role, and stops before one nobody approved;
 *   - once the operator makes the run read-only, a write is refused before it is sent;
 *   - the run keeps that one account was refused after another was served.
 */
import assert from 'node:assert/strict'
import type { TestContext } from 'node:test'
import { listenDisposable } from './disposable.ts'
import { realGrant } from './real-grant.ts'
import { realSeamSend } from './real-seam-send.ts'

export async function checkRunGate(t: TestContext): Promise<void> {
  const arrived: string[] = []
  const elsewhere = (name: string) =>
    listenDisposable(t, (_req, res) => {
      arrived.push(name)
      res.end('{}')
    })
  const [signIn, stranger] = await Promise.all([elsewhere('sign-in'), elsewhere('stranger')])
  const target = await listenDisposable(t, (req, res) => {
    arrived.push(`${req.method} ${req.url}`)
    const to = { '/to-sign-in': signIn.origin, '/to-stranger': stranger.origin }[req.url ?? '']
    const isAdmin = req.headers.authorization === 'Bearer gateTokenOfAdmin42'
    const status = req.url === '/invoices/7' && !isAdmin ? 403 : 200
    res.writeHead(to === undefined ? status : 302, {
      'content-type': 'application/json',
      ...(to === undefined ? {} : { location: `${to}/next` }),
    })
    res.end(status === 403 ? '{"error":"forbidden"}' : '{"total":1200}')
  })
  const { origin } = target
  const run = realGrant(t, {
    origins: [origin],
    authOrigins: [signIn.origin],
    personas: [
      { handle: 'admin', tenantRef: 'org-a', authKind: 'bearer', secret: 'gateTokenOfAdmin42' },
      { handle: 'viewer', tenantRef: 'org-a', authKind: 'bearer', secret: 'gateTokenOfViewer42' },
    ],
  })
  const { send, egress } = realSeamSend(run)
  const ask = (persona: string, path: string, method = 'GET') =>
    send(persona, { method, url: `${origin}${path}`, round: { kind: 'no_round', reason: 'test' } })

  assert.equal((await ask('anonymous', '/to-sign-in')).status, 200)
  assert.equal((await ask('anonymous', '/to-stranger')).status, 302)
  assert.deepEqual(arrived.splice(0), ['GET /to-sign-in', 'sign-in', 'GET /to-stranger'])
  const refused = run.stored.events('broker.denied').map(({ detail }) => detail.reason)
  assert.deepEqual(refused, [`Origin ${stranger.origin} is outside the approved scope.`])

  assert.equal((await ask('admin', '/invoices/7')).status, 200)
  assert.equal((await ask('viewer', '/invoices/7')).status, 403)
  const { ledger } = egress.liveRoleDenial
  const [denial] = ledger.witnesses()
  assert.ok(denial)
  const [served, denied] = [denial.ownerExchange, denial.memberExchange].map(one =>
    ledger.dispatchOrderOf(one),
  )
  assert.ok(served && denied && denied.sentAfter >= served.seq)

  arrived.splice(0)
  assert.equal((await ask('anonymous', '/notes', 'POST')).status, 200)
  run.stored.store.updateRun(run.run.id, { environmentMode: 'prod_readonly' })
  await assert.rejects(ask('anonymous', '/notes', 'POST'), /readonly_environment/)
  assert.deepEqual(arrived, ['POST /notes'])
}
