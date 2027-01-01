/**
 * The first request to open an object is also the first answer to show its id when its link came from an HTML page. A
 * second persona replaying that same URL must still land beside the first one: one `cross_persona_2xx` row, not two
 * single-persona ones. Real loopback app, broker, egress, fact log, seam send, hop tap and surface ledger.
 */
import assert from 'node:assert/strict'
import type { TestContext } from 'node:test'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realGrant } from './helpers/real-grant.ts'
import { realSeamSend } from './helpers/real-seam-send.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SESSIONS = { ada: 'sid=synthetic-session-ada', bob: 'sid=synthetic-session-bob' } as const
type Persona = keyof typeof SESSIONS

/** Document 7 is ada's private one. `isOwnerChecked`: whether the read compares its owner with the session. */
async function startApp(t: TestContext, isOwnerChecked: boolean): Promise<string> {
  const { origin } = await listenDisposable(t, (req, res) => {
    const { pathname, searchParams } = new URL(req.url ?? '/', 'http://app-a.test')
    const json = (status: number, body: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    const user = Object.entries(SESSIONS).find(([, c]) => req.headers.cookie?.includes(c))?.[0]
    if (user === undefined) return json(401, { error: 'sign in' })
    if (pathname === '/docs') {
      res.writeHead(200, { 'content-type': 'text/html' })
      return res.end(user === 'ada' ? '<a href="/api/doc?doc=7">Plan</a>' : '<p>No documents</p>')
    }
    if (pathname === '/api/docs') return json(200, user === 'ada' ? [{ id: 7 }] : [])
    if (pathname !== '/api/doc' || searchParams.get('doc') !== '7') return json(404, {})
    if (isOwnerChecked && user !== 'ada') return json(403, { error: 'not yours' })
    return json(200, { id: 7, owner: 'ada', body: 'private plan' })
  })
  return origin
}

async function startRun(t: TestContext, isOwnerChecked: boolean) {
  const origin = await startApp(t, isOwnerChecked)
  const adapter = new RunSurfaceAdapter({
    ...{ target: origin, ledger: new RunSurfaceLedger(), counter: () => {}, onAnomaly: () => {} },
    personas: [
      { id: 'anonymous', authenticated: false },
      { id: 'ada', authenticated: true },
      { id: 'bob', authenticated: true },
    ],
  })
  const run = realGrant(t, {
    ...{ origins: [origin], maxRpsPerOrigin: 300 },
    personas: (Object.keys(SESSIONS) as Persona[]).map(handle => ({
      ...{ handle, roleLabel: 'member', authKind: 'cookie', secret: SESSIONS[handle] },
    })),
  })
  const { send } = realSeamSend(run, hop => adapter.recordHop(hop))
  const get = async (persona: Persona, path: string): Promise<number> => {
    const round = { kind: 'no_round', reason: 'test' } as const
    return (await send(persona, { method: 'GET', url: `${origin}${path}`, round })).status
  }
  /** Who the host lists as served beside another persona on the document read, one entry per row. */
  const crossPersonaReads = (): (readonly string[])[] =>
    adapter
      .coverage()
      .open_operations.filter(
        r => r.pathTemplate === '/api/doc' && r.personaCoverage === 'cross_persona_2xx',
      )
      .map(r => r.servedOwners.map(s => s.prober))
  return { get, crossPersonaReads }
}

describe("a second persona replaying the URL that first showed an object's id", () => {
  it('is listed beside the first one when the app serves both', async t => {
    const { get, crossPersonaReads } = await startRun(t, false)
    assert.equal(await get('ada', '/docs'), 200)
    assert.equal(await get('ada', '/api/doc?doc=7'), 200)
    assert.equal(await get('bob', '/api/doc?doc=7'), 200)
    assert.deepEqual(crossPersonaReads(), [['ada', 'bob']])
  })

  it('is listed beside the first one when a JSON answer had shown the id before both', async t => {
    const { get, crossPersonaReads } = await startRun(t, false)
    assert.equal(await get('ada', '/api/docs'), 200)
    assert.equal(await get('ada', '/api/doc?doc=7'), 200)
    assert.equal(await get('bob', '/api/doc?doc=7'), 200)
    assert.deepEqual(crossPersonaReads(), [['ada', 'bob']])
  })

  it('is never listed as served when the app refuses it', async t => {
    const { get, crossPersonaReads } = await startRun(t, true)
    assert.equal(await get('ada', '/docs'), 200)
    assert.equal(await get('ada', '/api/doc?doc=7'), 200)
    assert.equal(await get('bob', '/api/doc?doc=7'), 403)
    assert.deepEqual(crossPersonaReads(), [])
  })
})
