/**
 * Origin-wide shared-persona cookie-kill quarantine through the real broker (in-process `RequestBroker` + real custody
 * + a table-driven app transport, no network): a confirmed death blamed on a route whose response cleared persona A's
 * session cookie (`GET /abmelden`, `GET /logout`: no path vocabulary either way) quarantines that `(method, template)`
 * for EVERY shared persona of the run — persona B's `executeHttp` is refused before the wire — and emits
 * `broker.session_route_quarantined`. Isolated sessions and explicit opt-ins stay exempt, and `disposeRun` releases
 * the quarantine.
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import { brokerSessionHandle } from '../src/server/broker-session-isolation.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import {
  type LabWireRequest,
  type LabWireReply,
  labPersona,
  labTemplate,
  personaBrokerLab,
  tick,
} from './helpers/persona-broker-lab.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

const CLEARED = { 'set-cookie': 'sid=; Max-Age=0; Path=/' }

/** The app: every live `sid` authenticates; `killPath` ends the carried session and clears its cookie. */
function sessionApp(t: TestContext, killPath: string) {
  const live = new Set(['a1', 'b1', 'iso1'])
  const route = (req: LabWireRequest): LabWireReply => {
    const sid = /(?:^|;\s*)sid=([^;]*)/.exec(req.cookie)?.[1] ?? ''
    if (!live.has(sid)) return { status: 401 }
    if (req.pathname !== killPath) return { status: 200 }
    live.delete(sid)
    return { status: 200, headers: CLEARED }
  }
  return personaBrokerLab(t, {
    personas: [labPersona('alice', 'cookie', 'sid=a1'), labPersona('bob', 'cookie', 'sid=b1')],
    route,
    mintIsolatedSession: async () => mintedLogin({ headers: { Cookie: 'sid=iso1' } }),
  })
}

/** Persona A answers `2xx` on `/api/me`, then `path` clears its cookie, then its next request confirms death. */
async function killPersonaA(t: TestContext, path: string) {
  const lab = sessionApp(t, path)
  assert.equal((await lab.send('alice', 'GET', '/api/me')).status, 200)
  await tick()
  assert.equal((await lab.send('alice', 'GET', path)).status, 200)
  await tick()
  assert.equal((await lab.send('alice', 'GET', '/api/feed')).status, 401)
  return lab
}

/** `executeHttp` of `persona` on `path` is refused before the wire with the shared-route quarantine. */
async function refusedPreWire(
  lab: ReturnType<typeof sessionApp>,
  persona: string,
  path: string,
): Promise<string> {
  const mark = lab.mark()
  let message = ''
  await assert.rejects(lab.send(persona, 'GET', path), (e: unknown) => {
    assert.ok(e instanceof BrokerDenied)
    message = e.message
    return true
  })
  assert.deepEqual(lab.wire.slice(mark), [], `${persona} ${path} never reached the app`)
  return message
}

/** `executeHttp` reached the app with this request, carrying the session `cookie`. */
async function reachedWire(
  lab: ReturnType<typeof sessionApp>,
  persona: string,
  path: string,
  cookie: string,
  extras: Parameters<ReturnType<typeof sessionApp>['send']>[3] = {},
) {
  const mark = lab.mark()
  await lab.send(persona, 'GET', path, extras)
  assert.ok(
    lab.wire.slice(mark).some(r => r.pathAndQuery === path && r.cookie === cookie),
    `${persona} ${path} reached the app with ${cookie}`,
  )
}

test('a logout that killed persona A is quarantined for persona B and reported, whatever it spells', async t => {
  const lab = await killPersonaA(t, '/abmelden')
  const quarantined = lab.events('broker.session_self_brick_quarantined')
  assert.equal(quarantined.length, 1)
  assert.equal(quarantined[0]?.detail.cause, 'session_cookie_cleared')
  // Persona B never touched the route, yet its `executeHttp` is denied before the wire.
  assert.match(
    await refusedPreWire(lab, 'bob', '/abmelden'),
    /^Quarantined: GET [^]*abmelden[^]*every shared persona/,
  )
  assert.match(
    await refusedPreWire(lab, 'alice', '/abmelden'),
    /^Quarantined/,
    'the killed persona too',
  )

  const routes = lab.events('broker.session_route_quarantined')
  assert.equal(routes.length, 1)
  assert.deepEqual(
    { ...routes[0]?.detail },
    {
      ...{ persona: 'alice', blamedPersona: 'alice', method: 'GET' },
      ...{ template: labTemplate('/abmelden'), effect: 'cleared', pathname: '/abmelden' },
    },
  )

  // Other routes, isolated sessions and explicit opt-ins stay admitted.
  await reachedWire(lab, 'bob', '/api/me', 'sid=b1')
  const isolated = { session: brokerSessionHandle('r1:1') }
  await reachedWire(lab, 'bob', '/abmelden', 'sid=iso1', isolated)
  await reachedWire(lab, 'bob', '/abmelden', 'sid=b1', { allowSessionDestructive: true })

  // Run-scoped: disposing the run releases the quarantine.
  lab.broker.disposeRun(lab.runId)
  await reachedWire(lab, 'alice', '/abmelden', 'sid=a1')
})

test('an English logout gets the same wire-attested quarantine and report (one path, no vocabulary)', async t => {
  const lab = await killPersonaA(t, '/logout')
  assert.match(await refusedPreWire(lab, 'bob', '/logout'), /^Quarantined/)
  assert.equal(lab.count('broker.session_route_quarantined'), 1)
})
