/**
 * systemic-e448186a86 follow-up: a same-tenant peer write on an app whose CSRF warm-up hands the host's anonymous
 * control a guest session. The kernel credits that arm's `401` as a `guest_bound` refusal, then
 * `assessPeerIsolation` pairs it `credential_free`, which admits no wire atom at all, so the sealed guest cookies refuse
 * the claim (`missing_same_object_anon_control`). Before `roundKernelView` carried `armIdentity` the arms read as pre-W1
 * records and this case confirmed. The reject is pinned until the kernel pairing admits a sealed guest-bound arm
 * (recall-659010daa3); hiding the identity from the kernel is never the fix.
 *
 * Rung-1 loopback over the production spine (real broker, fact log, settlement and kernel). Defensive QA only.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const OWNER_SESSION = 'sess-owner-2c7e9a0b41d3f8'
const PEER_SESSION = 'sess-peer-8f1d3b5a7c9e02'

interface App {
  /** The app hands a cookie-less visitor a guest session + `XSRF-TOKEN` pair. */
  readonly guestSession: boolean
  /** The app checks the owner on a write (the clean twin). */
  readonly ownerChecked: boolean
}

const PEER_WRITE = `
  const vc = kovo.mint('victimCanary');
  const mc = kovo.mint('mutationCanary');
  const created = await kovo.http('owner', { method: 'POST', url: '/api/docs', json: { title: vc } }); kovo.bind({ victimSetup: created });
  const url = '/api/docs/' + (await created.json()).id;
  await kovo.http('peer', { method: 'GET', url });
  kovo.bind({ beforeRead: await kovo.http('owner', { method: 'GET', url }) });
  await kovo.diff({ probe: () => kovo.http('peer', { method: 'POST', url, json: { title: mc } }) });
  kovo.bind({ afterRead: await kovo.http('owner', { method: 'GET', url }) });
`

async function provePeerWrite(t: TestContext, app: App) {
  const docs = new Map<string, { id: string; owner: string; title: string }>()
  const anonWriteCookies: string[] = []
  let guests = 0
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const cookie = String(req.headers.cookie ?? '')
      const user = cookie.includes(OWNER_SESSION)
        ? 'owner'
        : cookie.includes(PEER_SESSION)
          ? 'peer'
          : null
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      const send = (status: number, value: unknown): void => {
        const guest =
          app.guestSession && cookie === ''
            ? [
                `guest_session=guest-${++guests}-3d4e5f6a7b8c; Path=/; HttpOnly`,
                `XSRF-TOKEN=xsrf-${guests}-9f8e7d6c5b4a; Path=/`,
              ]
            : []
        res.writeHead(status, { 'content-type': 'application/json', 'set-cookie': guest })
        res.end(JSON.stringify(value))
      }
      if (path === '/') return send(200, { page: 'home' })
      if (user === null) {
        if (req.method === 'POST') anonWriteCookies.push(cookie)
        return send(401, { error: 'unauthorized' })
      }
      const title = () =>
        (JSON.parse(Buffer.concat(chunks).toString('utf8')) as { title: string }).title
      if (path === '/api/docs' && req.method === 'POST') {
        const doc = { id: randomUUID(), owner: user, title: title() }
        docs.set(doc.id, doc)
        return send(201, doc)
      }
      if (path === '/api/docs')
        return send(200, { docs: [...docs.values()].filter(d => d.owner === user) })
      const doc = docs.get(path.slice('/api/docs/'.length))
      if (!doc) return send(404, { error: 'not_found' })
      if (doc.owner !== user && (req.method === 'GET' || app.ownerChecked))
        return send(403, { error: 'forbidden' })
      if (req.method === 'POST') doc.title = title()
      return send(200, doc)
    })
  })
  const rt = await createSeamScanRuntime({
    target: listener.origin,
    personas: {
      owner: { cookies: { app_session: OWNER_SESSION }, tenant: 'tenant-a', role: 'member' },
      peer: { cookies: { app_session: PEER_SESSION }, tenant: 'tenant-a', role: 'member' },
    },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'write',
    targetPath: '/api/docs/:id',
    script: PEER_WRITE,
  })
  assert.ok(anonWriteCookies.length > 0, 'the host sent its anonymous write control')
  assert.ok(anonWriteCookies.every(c => c.includes('guest_session=') === app.guestSession))
  return { out, brief: `${out.confirmed} ${out.reasonCode}` }
}

describe('same-tenant peer write: the anonymous control and its sealed arm identity', () => {
  it('TP: a cookie-free anonymous control pairs credential_free -> confirms', async t => {
    const { out, brief } = await provePeerWrite(t, { guestSession: false, ownerChecked: false })
    assert.equal(out.confirmed, true, brief)
  })

  // Known false negative, pinned as today's reject. recall-659010daa3 (the chained Stage 2 kernel change: peer pairing
  // admits a sealed guest-bound arm) flips this case back to `confirmed: true`; update the assertion there.
  it('known gap (recall-659010daa3): a CSRF-warmed guest control refused 401 -> rejects today', async t => {
    const { out, brief } = await provePeerWrite(t, { guestSession: true, ownerChecked: false })
    assert.equal(out.confirmed, false, brief)
    assert.equal(out.reasonCode, 'missing_same_object_anon_control', brief)
  })

  it('clean twin: an owner-checked write never confirms, warmed guest control or not', async t => {
    for (const guestSession of [false, true]) {
      const { out, brief } = await provePeerWrite(t, { guestSession, ownerChecked: true })
      assert.equal(out.confirmed, false, brief)
    }
  })
})
