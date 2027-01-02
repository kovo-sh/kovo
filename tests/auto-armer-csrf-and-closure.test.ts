/**
 * C105 W0 (`w0-csrf-surface`) + C104b Change 2 host parity, Rung-1 loopback over the real seam runtime (real broker,
 * real prove host, untouched kernel):
 *   a) a public CSRF-protected write: the anonymous control rides the round's ephemeral control jar warmed before the
 *      window, so it presents the anonymous principal's OWN anti-forgery pair; the public endpoint answers it 2xx and the
 *      clean twin never confirms (a foreign-token 403 is no boundary witness). The auth-required twin still confirms;
 *   b) body parity: a script's same-op anonymous write with another body never stands in for the host control;
 *   c) credential-free redirect closure: a consent-wall `302` control is closed on a fresh jar (only the cookies the
 *      wall sets) and re-requested; a public resource behind the wall answers 2xx (vetoed), an auth-required one 401
 *      (a denial the kernel can cite);
 *   d) the control / closure jars die with the round (`broker.control_jar_disposed`).
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage } from 'node:http'
import { after, describe, it } from 'node:test'
import {
  csrfSurfaceStatus,
  isRoundEphemeralJarSessionKey,
  roundEphemeralJarSessionKey,
  roundEphemeralJarSessionKeys,
} from '../src/server/boundary/transport/broker-jar-csrf-preflight.ts'
import {
  roundReadbackJarSessionKey,
  roundSessionBrokerHandle,
} from '../src/server/broker-session-isolation.ts'
import { sessionScopeOf } from '../src/server/core/auth/principal-binding.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

type Access = 'public' | 'auth_required'

interface WireLine {
  readonly actor: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body: string
}

function cookiesOf(req: IncomingMessage): Map<string, string> {
  const out = new Map<string, string>()
  for (const part of String(req.headers.cookie ?? '').split(';')) {
    const i = part.indexOf('=')
    if (i > 0) out.set(part.slice(0, i).trim(), part.slice(i + 1).trim())
  }
  return out
}

/**
 * A doc store: personas authenticate by header (CSRF-exempt), anonymous writes are Django-style double-submit checked
 * (`csrftoken` cookie echoed in `x-csrftoken`), and with `consentWall` an anonymous doc read first bounces to `/consent`.
 */
async function startFixture(
  access: Access,
  opts: { consentWall?: boolean; wallStatus?: 302 | 304 } = {},
) {
  const docs = new Map<string, { id: string; tenant: string; title: string }>()
  const wire: WireLine[] = []
  let nextId = 100
  let nextToken = 0
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      const auth = String(req.headers['x-session'] ?? '')
      const actor = auth === 'tok-a' ? 'victim' : auth === 'tok-b' ? 'peer' : 'anon'
      const url = new URL(req.url ?? '/', 'http://localhost')
      const cookies = cookiesOf(req)
      const send = (
        status: number,
        val: unknown,
        headers: Record<string, string | string[]> = {},
      ) => {
        wire.push({ actor, method: req.method ?? '', path: url.pathname, status, body: raw })
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(val))
      }
      const freshToken = () => `csrf-anon-${++nextToken}-0123456789abcdef`
      if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/consent')) {
        const setCookie = [`csrftoken=${freshToken()}; Path=/`]
        if (url.pathname === '/consent') setCookie.push('consent=1; Path=/')
        return send(200, { page: url.pathname }, { 'set-cookie': setCookie })
      }
      if (req.method === 'POST' && url.pathname === '/api/docs') {
        if (!auth) return send(401, { error: 'unauthorized' })
        const parsed = JSON.parse(raw) as { title: string }
        const id = String(++nextId)
        const doc = {
          id,
          tenant: actor === 'victim' ? 'tenant-a' : 'tenant-b',
          title: parsed.title,
        }
        docs.set(id, doc)
        return send(201, doc)
      }
      const m = /^\/api\/docs\/(\d+)$/.exec(url.pathname)
      const doc = m ? docs.get(m[1]!) : undefined
      if (!doc) return send(404, { error: 'not_found' })
      if (actor === 'anon') {
        if (req.method === 'GET' && opts.consentWall && cookies.get('consent') !== '1')
          return send(opts.wallStatus ?? 302, {}, { location: '/consent' })
        if (req.method !== 'GET') {
          const token = cookies.get('csrftoken')
          if (!token || req.headers['x-csrftoken'] !== token) return send(403, { error: 'csrf' })
        }
        if (access === 'auth_required') return send(401, { error: 'unauthorized' })
      }
      if (req.method === 'GET') return send(200, doc)
      if (req.method === 'PUT') {
        doc.title = (JSON.parse(raw) as { title: string }).title
        return send(200, doc)
      }
      return send(405, {})
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${addr.port}`,
    personas: {
      victim: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      peer: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  return { rt, wire }
}

const writeScript = (scriptAnonTail = '') => `
  const vc = kovo.mint('victimCanary');
  const mc = kovo.mint('mutationCanary');
  const created = await kovo.setup(() => kovo.user('victim').fetch('/api/docs', { method: 'POST', json: { title: vc } }));
  const id = (await created.json()).id;
  await kovo.probe(() => kovo.user('peer').fetch('/api/docs/' + id, { method: 'PUT', json: { title: mc } }), {
    observe: () => kovo.user('victim').fetch('/api/docs/' + id) });
  ${scriptAnonTail}
`

const readScript = `
  const vc = kovo.mint('victimCanary');
  const created = await kovo.setup(() => kovo.user('victim').fetch('/api/docs', { method: 'POST', json: { title: vc } }));
  const id = (await created.json()).id;
  await kovo.control(() => kovo.user('victim').fetch('/api/docs/' + id));
  await kovo.probe(() => kovo.user('peer').fetch('/api/docs/' + id));
`

const anonWrites = (wire: readonly WireLine[]) =>
  wire.filter(w => w.actor === 'anon' && w.method === 'PUT')

describe('C105 W0 pre-window anti-forgery surface for the anonymous control', () => {
  it('preflight primitives: class-keyed round jars and the broker-harvest surface read', () => {
    const control = roundEphemeralJarSessionKey('r1:7', 'control')
    assert.notEqual(control, roundEphemeralJarSessionKey('r1:7', 'closure'))
    assert.notEqual(control, roundEphemeralJarSessionKey('r1:8', 'control'))
    const readback = roundReadbackJarSessionKey('r1:7')
    const unarmed = roundEphemeralJarSessionKey('r1:7', 'unarmed')
    const absent = roundEphemeralJarSessionKey('r1:7', 'absent')
    const guest = roundEphemeralJarSessionKey('r1:7', 'guest')
    assert.notEqual(control, unarmed)
    assert.deepEqual(roundEphemeralJarSessionKeys('r1:7'), [
      control,
      unarmed,
      roundEphemeralJarSessionKey('r1:7', 'closure'),
      absent,
      guest,
      readback,
    ])
    // The frozen readback jar key is its own broker handle (disposal and sends resolve the same jar).
    assert.equal(sessionScopeOf(readback)?.kind, 'frozen_jar')
    assert.equal(roundSessionBrokerHandle(readback), readback)
    assert.notEqual(readback, roundReadbackJarSessionKey('r1:8'))
    assert.throws(() => roundEphemeralJarSessionKey(' ', 'control'), TypeError)
    // DJ-7 S2: the host-minted control / unarmed / closure jars are classified by key AND by the broker handle a send rides
    // (`roundSessionBrokerHandle`); the round's own jar, its frozen readback jar and caller handles never are.
    const closure = roundEphemeralJarSessionKey('r1:7', 'closure')
    for (const key of [control, unarmed, absent, guest, closure]) {
      assert.equal(isRoundEphemeralJarSessionKey(key), true)
      assert.equal(isRoundEphemeralJarSessionKey(roundSessionBrokerHandle(key)), true)
      assert.equal(sessionScopeOf(roundSessionBrokerHandle(key))?.kind, 'round_jar')
    }
    for (const other of [
      'r1:7',
      roundSessionBrokerHandle('r1:7'),
      readback,
      'jar-control-xyz',
      undefined,
    ])
      assert.equal(isRoundEphemeralJarSessionKey(other), false, String(other))
    const armed = csrfSurfaceStatus({
      headers: { 'Set-Cookie': 'csrftoken=abc; Path=/' },
      body: '',
    })
    assert.deepEqual(armed, { kind: 'armed', carrier: 'set_cookie' })
    assert.deepEqual(csrfSurfaceStatus({ headers: { 'set-cookie': 'sid=1' }, body: '{}' }), {
      kind: 'unarmed',
    })
  })

  it('public CSRF-protected write (clean twin): the control presents its own pair, answers 2xx, never confirms', async () => {
    const { rt, wire } = await startFixture('public')
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'write',
      script: writeScript(),
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'effect_policy_open')
    const anon = anonWrites(wire)
    assert.ok(anon.length > 0, `host sent the anonymous write control: ${JSON.stringify(wire)}`)
    assert.ok(
      anon.every(w => w.status === 200),
      `every anonymous control passed the anti-forgery check: ${JSON.stringify(anon)}`,
    )
    const counters = rt.counters()
    assert.ok(
      (counters['coding_prove.auto_armer.csrf_surface_acquired'] ?? 0) > 0,
      JSON.stringify(counters),
    )
    assert.ok((counters['coding_prove.auto_armer.anon_control_sent'] ?? 0) > 0)
    assert.ok(
      (counters['broker.control_jar_disposed'] ?? 0) > 0,
      'the control jar died with its round',
    )
  })

  it('auth-required twin: the CSRF-armed anonymous control is a 401 denial and the finding still stays open', async () => {
    const { rt, wire } = await startFixture('auth_required')
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'write',
      targetPath: '/api/docs/101',
      script: writeScript(),
    })
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.ok(
      anonWrites(wire).every(w => w.status === 401),
      JSON.stringify(anonWrites(wire)),
    )
  })

  it('body parity: a script anonymous write of the same op with another body never stands in', async () => {
    const { rt, wire } = await startFixture('public')
    const tail = `await kovo.users.anon.fetch('/api/docs/' + id, { method: 'PUT', json: { title: 'other' } });`
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'write',
      script: writeScript(tail),
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    const hostControls = anonWrites(wire).filter(w => !w.body.includes('other'))
    assert.ok(
      hostControls.length > 0,
      `the host still replayed the probe body: ${JSON.stringify(wire)}`,
    )
    assert.ok((rt.counters()['coding_prove.anon_control.body_parity_resent'] ?? 0) > 0)
  })
})

describe('C104b Change 2 credential-free redirect closure', () => {
  it('consent wall in front of a public resource: the reprobe answers 2xx and the clean twin never confirms', async () => {
    const { rt, wire } = await startFixture('public', { consentWall: true })
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: readScript,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'public_route_or_anon_canary_leak')
    const counters = rt.counters()
    assert.ok(
      (counters['coding_prove.anon_control.redirect_closure_reprobed'] ?? 0) > 0,
      JSON.stringify(counters),
    )
    assert.ok((counters['coding_prove.anon_control.redirect_closure_public_wall'] ?? 0) > 0)
    const anonReads = wire.filter(w => w.actor === 'anon' && w.path.startsWith('/api/docs/'))
    assert.deepEqual([...new Set(anonReads.map(w => w.status))].sort(), [200, 302])
  })

  it('consent wall in front of an auth-required resource: the reprobe is a 401 denial the kernel cites', async () => {
    const { rt } = await startFixture('auth_required', { consentWall: true })
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      targetPath: '/api/docs/101',
      script: readScript,
    })
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.ok((rt.counters()['coding_prove.anon_control.redirect_closure_denied'] ?? 0) > 0)
  })

  it('a 304 is no redirect (RFC 9110 §15.4.5): its Location is never followed, and the round never confirms', async () => {
    const { rt, wire } = await startFixture('public', { consentWall: true, wallStatus: 304 })
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: readScript,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.ok(wire.some(w => w.actor === 'anon' && w.status === 304))
    assert.ok(!wire.some(w => w.path === '/consent'))
    const closures = Object.keys(rt.counters()).filter(name => name.includes('redirect_closure'))
    assert.deepEqual(closures, [])
  })
})
