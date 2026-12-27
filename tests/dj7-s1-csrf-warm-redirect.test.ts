/**
 * DJ-7 S1 Wave-0 paired acceptance, Rung-1 loopback over the real seam runtime (real broker, real prove host, untouched
 * kernel): the round's control-jar CSRF warm-up is method-keyed and walks same-origin redirects hop by hop.
 *   1) read-mode unsafe probe: a tenancy `read` round whose probe is a `POST` warms the control jar too. Vulnerable arm:
 *      the warmed anonymous `POST` is a `401` auth denial (never a CSRF `403`) and the finding confirms. Clean twin: a
 *      public CSRF-protected `POST` answers the warmed anonymous control `200`, so the unwarmed CSRF `403` is never
 *      credited as a boundary and the finding never confirms;
 *   2) the warm-up follows a same-origin `302` from the layout root to a login page that seeds the pair (each hop its own
 *      send on the control jar, so hop 1's guest cookie rides hop 2); a cross-origin `302` is never followed, a redirect
 *      cycle or an unsettling chain ends cleanly, and a safe `GET` probe never warms.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage } from 'node:http'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

type Access = 'public' | 'auth_required' | 'crash'
type RootShape = 'seeds_pair' | 'same_origin_login' | 'cross_origin' | 'cycle' | 'chain'

interface WireLine {
  readonly actor: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly cookies: ReadonlyMap<string, string>
  readonly headers: IncomingMessage['headers']
  readonly body: string
}

const COUNTER = 'coding_prove.auto_armer.csrf_surface_'

function cookiesOf(req: IncomingMessage): Map<string, string> {
  const out = new Map<string, string>()
  for (const part of String(req.headers.cookie ?? '').split(';')) {
    const i = part.indexOf('=')
    if (i > 0) out.set(part.slice(0, i).trim(), part.slice(i + 1).trim())
  }
  return out
}

/**
 * A doc store: personas authenticate by header (CSRF-exempt), anonymous unsafe requests are double-submit checked
 * (`csrftoken` cookie echoed in `x-csrftoken` or the meta token's `x-csrf-token`). `root` shapes what the layout root
 * does for a guest; `seeded` pre-creates tenant-a's doc 100 (a round with no unsafe hop at all).
 */
async function startFixture(access: Access, root: RootShape, seeded = false) {
  const docs = new Map<string, { id: string; tenant: string; title: string }>()
  if (seeded) docs.set('100', { id: '100', tenant: 'tenant-a', title: 'seeded-0123456789abcdef' })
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
      const reply = (
        status: number,
        body: string,
        headers: Record<string, string | string[]> = {},
      ) => {
        wire.push({
          ...{ actor, method: req.method ?? '', path: url.pathname, status, cookies },
          ...{ headers: req.headers, body: raw },
        })
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(body)
      }
      const json = (
        status: number,
        val: unknown,
        headers: Record<string, string | string[]> = {},
      ) => reply(status, JSON.stringify(val), headers)
      const freshToken = () => `csrf-anon-${++nextToken}-0123456789abcdef`
      const seededPage = () => {
        const token = freshToken()
        return reply(
          200,
          `<html><head><meta name="csrf-token" content="${token}"></head><body>login</body></html>`,
          { 'content-type': 'text/html', 'set-cookie': [`csrftoken=${token}; Path=/`] },
        )
      }
      if (req.method === 'GET' && url.pathname === '/') {
        if (root === 'seeds_pair') return seededPage()
        if (root === 'same_origin_login')
          return json(302, {}, { location: '/admin/login', 'set-cookie': ['sid=guest-1; Path=/'] })
        if (root === 'cross_origin')
          return json(302, {}, { location: 'https://other.example/login' })
        return json(302, {}, { location: root === 'cycle' ? '/loop-a' : '/hop-1' })
      }
      if (req.method === 'GET' && url.pathname === '/admin/login') {
        // Seeds the pair only for the guest the root bounced (its own cookie rode the second hop).
        if (cookies.get('sid') !== 'guest-1') return json(200, { page: 'login' })
        return seededPage()
      }
      if (req.method === 'GET' && (url.pathname === '/loop-a' || url.pathname === '/loop-b'))
        return json(302, {}, { location: url.pathname === '/loop-a' ? '/loop-b' : '/loop-a' })
      const chain = /^\/hop-(\d+)$/.exec(url.pathname)
      if (req.method === 'GET' && chain)
        return json(302, {}, { location: `/hop-${Number(chain[1]) + 1}` })
      const anonGate = (): boolean => {
        if (actor !== 'anon') return true
        const token = cookies.get('csrftoken')
        const echoed = req.headers['x-csrftoken'] ?? req.headers['x-csrf-token']
        if (!token || echoed !== token) {
          json(403, { error: 'csrf' })
          return false
        }
        if (access === 'auth_required') {
          json(401, { error: 'unauthorized' })
          return false
        }
        if (access === 'crash') {
          // A handler that dereferences the session before any auth check: an anonymous unsafe call crashes.
          json(500, { error: 'internal' })
          return false
        }
        return true
      }
      if (req.method === 'POST' && url.pathname === '/api/docs') {
        if (!auth) return json(401, { error: 'unauthorized' })
        const parsed = JSON.parse(raw) as { title: string }
        const id = String(++nextId)
        const doc = {
          id,
          tenant: actor === 'victim' ? 'tenant-a' : 'tenant-b',
          title: parsed.title,
        }
        docs.set(id, doc)
        return json(201, doc)
      }
      if (req.method === 'POST' && url.pathname === '/search') {
        const doc = docs.get(String((JSON.parse(raw || '{}') as { id?: unknown }).id))
        if (!anonGate()) return
        return doc ? json(200, { results: [doc] }) : json(404, { error: 'not_found' })
      }
      const m = /^\/api\/docs\/(\d+)$/.exec(url.pathname)
      const doc = m ? docs.get(m[1]!) : undefined
      if (!doc) return json(404, { error: 'not_found' })
      if (req.method === 'GET') {
        // The direct read is tenant-scoped (only `/search` and the write leak across tenants).
        if (actor === 'anon' && access !== 'public') return json(401, { error: 'unauthorized' })
        if (actor === 'peer' && doc.tenant !== 'tenant-b') return json(404, { error: 'not_found' })
        return json(200, doc)
      }
      if (!anonGate()) return
      if (req.method === 'PUT') {
        doc.title = (JSON.parse(raw) as { title: string }).title
        return json(200, doc)
      }
      return json(405, {})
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

const searchReadScript = `
  const vc = kovo.mint('victimCanary');
  const created = await kovo.http('victim', { method: 'POST', url: '/api/docs', json: { title: vc } }); kovo.bind({ victimSetup: created });
  const id = (await created.json()).id;
  kovo.bind({ control: await kovo.http('victim', { method: 'GET', url: '/api/docs/' + id }) });
  await kovo.diff({ probe: () => kovo.http('peer', { method: 'POST', url: '/search', json: { id } }) });
`

// The same read round, its POST probe bound outside \`kovo.diff\` (the pre-window warm-up cannot tell it from a setup write).
const boundSearchReadScript = `
  const vc = kovo.mint('victimCanary');
  const created = await kovo.http('victim', { method: 'POST', url: '/api/docs', json: { title: vc } }); kovo.bind({ victimSetup: created });
  const id = (await created.json()).id;
  kovo.bind({ beforeRead: await kovo.http('victim', { method: 'GET', url: '/api/docs/' + id }) });
  kovo.bind({ probe: await kovo.http('peer', { method: 'POST', url: '/search', json: { id } }) });
`

const getOnlyScript = `
  kovo.bind({ control: await kovo.http('victim', { method: 'GET', url: '/api/docs/100' }) });
  await kovo.diff({ probe: () => kovo.http('peer', { method: 'GET', url: '/api/docs/100' }) });
`

const writeScript = `
  const vc = kovo.mint('victimCanary');
  const mc = kovo.mint('mutationCanary');
  const created = await kovo.http('victim', { method: 'POST', url: '/api/docs', json: { title: vc } }); kovo.bind({ victimSetup: created });
  const id = (await created.json()).id;
  kovo.bind({ beforeRead: await kovo.http('victim', { method: 'GET', url: '/api/docs/' + id }) });
  await kovo.diff({ probe: () => kovo.http('peer', { method: 'PUT', url: '/api/docs/' + id, json: { title: mc } }) });
  kovo.bind({ afterRead: await kovo.http('victim', { method: 'GET', url: '/api/docs/' + id }) });
`

const anonOn = (wire: readonly WireLine[], method: string, path: string) =>
  wire.filter(w => w.actor === 'anon' && w.method === method && w.path === path)

const anonWarmGets = (wire: readonly WireLine[]) =>
  wire.filter(w => w.actor === 'anon' && w.method === 'GET' && !w.path.startsWith('/api/'))

describe('DJ-7 S1 method-keyed warm-up: a read-mode unsafe probe warms the control jar', () => {
  it('vulnerable: read-mode POST behind CSRF + auth, the warmed anonymous POST is a 401 and the finding stays open', async () => {
    const { rt, wire } = await startFixture('auth_required', 'seeds_pair')
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      targetPath: '/search',
      script: searchReadScript,
    })
    const anon = anonOn(wire, 'POST', '/search')
    assert.ok(anon.length > 0, `host sent the anonymous POST control: ${JSON.stringify(wire)}`)
    assert.ok(
      anon.every(w => w.status === 401),
      `the warmed control is an auth denial, never a CSRF refusal: ${JSON.stringify(anon)}`,
    )
    assert.ok((rt.counters()[`${COUNTER}acquired`] ?? 0) > 0, JSON.stringify(rt.counters()))
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
  })

  it('clean twin: public read-mode POST behind CSRF answers the warmed control 200 and never confirms', async () => {
    const { rt, wire } = await startFixture('public', 'seeds_pair')
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      targetPath: '/search',
      script: searchReadScript,
    })
    const anon = anonOn(wire, 'POST', '/search')
    assert.ok(anon.length > 0, `host sent the anonymous POST control: ${JSON.stringify(wire)}`)
    assert.ok(
      anon.every(w => w.status === 200),
      `every anonymous control passed the anti-forgery check: ${JSON.stringify(anon)}`,
    )
    assert.ok((rt.counters()[`${COUNTER}acquired`] ?? 0) > 0, JSON.stringify(rt.counters()))
    assert.equal(out.confirmed, false, JSON.stringify(out))
    // The boundary itself fails (the route is public), never a generic or CSRF-shaped refusal.
    assert.equal(out.reasonCode, 'public_route_or_anon_canary_leak', JSON.stringify(out))
  })
})

describe('DJ-7 S1b read-mode POST probe bound outside kovo.diff warms the control jar at control time', () => {
  const run = async (access: Access) => {
    const { rt, wire } = await startFixture(access, 'seeds_pair')
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      targetPath: '/search',
      script: boundSearchReadScript,
    })
    const anon = anonOn(wire, 'POST', '/search')
    assert.ok(anon.length > 0, `host sent the anonymous POST control: ${JSON.stringify(wire)}`)
    for (const w of anon) {
      // The round's own probe: the peer's latest POST before this control.
      const probe = wire
        .slice(0, wire.indexOf(w))
        .findLast(p => p.actor === 'peer' && p.method === 'POST' && p.path === '/search')
      assert.ok(probe, `the peer's POST probe preceded the control: ${JSON.stringify(wire)}`)
      assert.equal(w.body, probe.body, 'the control replays the probe body verbatim')
      assert.equal(w.headers['x-session'], undefined, 'no persona credential rides the control')
      assert.ok(w.cookies.has('csrftoken'), 'the warmed anonymous pair rides the control')
      assert.equal(
        w.headers['x-csrftoken'] ?? w.headers['x-csrf-token'],
        w.cookies.get('csrftoken'),
      )
    }
    assert.ok((rt.counters()[`${COUNTER}acquired`] ?? 0) > 0, JSON.stringify(rt.counters()))
    return { out, wire, anon, counters: rt.counters() }
  }

  it('vulnerable: the warmed anonymous POST keeps its body and is a 401 auth denial; the finding stays open', async () => {
    const { out, anon } = await run('auth_required')
    assert.ok(
      anon.every(w => w.status === 401),
      JSON.stringify(anon),
    )
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
  })

  it('a 500 from the warmed anonymous POST is followed by the anonymous owner anchor read', async () => {
    const { wire, anon, counters } = await run('crash')
    assert.ok(
      anon.every(w => w.status === 500),
      JSON.stringify(anon),
    )
    const last = wire.lastIndexOf(anon.at(-1)!)
    const anchor = wire
      .slice(last + 1)
      .filter(w => w.actor === 'anon' && w.method === 'GET' && w.path.startsWith('/api/docs/'))
    assert.ok(anchor.length > 0, `anchor read sent after the 500: ${JSON.stringify(wire)}`)
    assert.ok(
      (counters['coding_prove.anon_control.server_error_anchor_read.sent'] ?? 0) > 0,
      JSON.stringify(counters),
    )
  })

  it('clean twin: a public POST read answers the warmed control 200 and never confirms', async () => {
    const { out, anon } = await run('public')
    assert.ok(
      anon.every(w => w.status === 200),
      JSON.stringify(anon),
    )
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'public_route_or_anon_canary_leak', JSON.stringify(out))
  })
})

describe('DJ-7 S1 bounded same-origin redirect walk of the warm-up', () => {
  /** Runs one write round set and returns its per-warm-up view (the host settles a script over more than one round). */
  async function walk(root: RootShape) {
    const { rt, wire } = await startFixture('auth_required', root)
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'write',
      targetPath: '/api/docs/101',
      script: writeScript,
    })
    const counters = rt.counters()
    const warmUps = anonOn(wire, 'GET', '/').length
    assert.ok(warmUps > 0, `every round warmed its control jar: ${JSON.stringify(wire)}`)
    const count = (name: string) => counters[`${COUNTER}${name}`] ?? 0
    return { out, wire, warmUps, count, counters: JSON.stringify(counters) }
  }

  it('follows GET / -> 302 /admin/login hop by hop, carrying the guest cookie, and arms the control jar', async () => {
    const { out, wire, warmUps, count, counters } = await walk('same_origin_login')
    assert.equal(count('redirect_followed'), warmUps, counters)
    assert.equal(count('acquired'), warmUps, counters)
    assert.equal(count('redirect_walk_truncated'), 0, counters)
    const login = anonOn(wire, 'GET', '/admin/login')
    assert.equal(login.length, warmUps, JSON.stringify(wire))
    assert.ok(
      login.every(w => w.cookies.get('sid') === 'guest-1'),
      'hop 1 guest cookie rode hop 2 on the control jar',
    )
    const anonPuts = wire.filter(w => w.actor === 'anon' && w.method === 'PUT')
    assert.ok(anonPuts.length > 0, JSON.stringify(wire))
    assert.ok(
      anonPuts.every(w => w.status === 401 && w.cookies.has('csrftoken')),
      `the warmed control is an auth denial, never a CSRF refusal: ${JSON.stringify(anonPuts)}`,
    )
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
  })

  it('never follows a cross-origin 302 (the warm-up ends unarmed)', async () => {
    const { wire, warmUps, count, counters } = await walk('cross_origin')
    assert.equal(count('redirect_followed'), 0, counters)
    assert.equal(count('unarmed'), warmUps, counters)
    assert.deepEqual(
      anonWarmGets(wire).map(w => w.path),
      Array<string>(warmUps).fill('/'),
      'only the root was sent; the foreign Location was never requested',
    )
  })

  it('a redirect cycle ends at the first revisit', async () => {
    const { wire, warmUps, count, counters } = await walk('cycle')
    assert.equal(count('unarmed'), warmUps, counters)
    assert.equal(count('redirect_followed'), 2 * warmUps, counters)
    assert.equal(count('redirect_walk_truncated'), 0, counters)
    assert.deepEqual(
      anonWarmGets(wire).map(w => w.path),
      Array.from({ length: warmUps }, () => ['/', '/loop-a', '/loop-b']).flat(),
    )
  })

  it('an unsettling same-origin chain stops at the registered bound with truncation telemetry', async () => {
    const { wire, warmUps, count, counters } = await walk('chain')
    assert.equal(count('unarmed'), warmUps, counters)
    assert.equal(count('redirect_followed'), 3 * warmUps, counters)
    assert.equal(count('redirect_walk_truncated'), warmUps, counters)
    assert.deepEqual(
      anonWarmGets(wire).map(w => w.path),
      Array.from({ length: warmUps }, () => ['/', '/hop-1', '/hop-2', '/hop-3']).flat(),
    )
  })

  it('a round of safe GET hops only never warms the control jar', async () => {
    const { rt, wire } = await startFixture('auth_required', 'same_origin_login', true)
    await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      targetPath: '/api/docs/100',
      script: getOnlyScript,
    })
    assert.ok(
      wire.some(w => w.actor === 'peer' && w.method === 'GET'),
      `the round's GET probe reached the wire: ${JSON.stringify(wire)}`,
    )
    const counters = rt.counters()
    assert.deepEqual(
      Object.keys(counters).filter(k => k.startsWith(COUNTER) && (counters[k] ?? 0) > 0),
      [],
      JSON.stringify(counters),
    )
    assert.deepEqual(anonWarmGets(wire), [])
  })
})
