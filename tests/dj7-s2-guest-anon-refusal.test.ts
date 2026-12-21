// @kernel
/**
 * DJ-7 S2 Wave-0 paired acceptance spec, Rung-1 loopback over the real seam runtime (real broker custody projection,
 * real prove-host settlement filter, untouched oracles over the S2 kernel refusal primitive).
 *
 * A framework-style session app mints a guest session + an `XSRF-TOKEN` on its layout root (which bounces a guest to
 * `/login`) and checks every form POST's anti-forgery token before auth. The host warms its anonymous control on the
 * round's ephemeral control jar, so the control rides the guest pair: the broker stamps those cookies `ephemeral_guest`
 * by jar provenance alone (the guest session even shares the personas' cookie name), and the kernel credits a
 * guest-bound control ONLY on an auth-shaped refusal (wire `401` or a login bounce).
 *   - Intra-tenant RBAC (the anonymous denial control is load-bearing; `missing_anon_denied_control` on main):
 *     TP1 the guest control bounces to `/login` and the member's admin-only write confirms; the `403` member twin
 *     rejects; FP2a a guest-session `403` (a cookieless client may write) never confirms; FP2b a guest jar that also
 *     holds the member's own session value (broker principal ledger + settlement filter) never confirms.
 *   - Tenancy parity: TP2 read-mode `POST /search` (anti-forgery + auth, warmed guest `401`) and a write whose guest
 *     control bounces to `/login` still confirm; FP1 the public read-mode `POST` clean twin never confirms.
 *   - Settlement filter: a guest HMAC any persona hop of the run carried is stripped before the kernel sees it.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage } from 'node:http'
import { after, describe, it } from 'node:test'
import {
  BrokerWireAuthCustody,
  hostWireAuthCustodyOf,
  projectWireAuthCustody,
  type WireAuthCustodyInput,
} from '../src/server/boundary/transport/wire-auth-atoms.ts'
import { roundEphemeralJarSessionKey } from '../src/server/boundary/transport/broker-jar-csrf-preflight.ts'
import { roundSessionBrokerHandle } from '../src/server/broker-session-isolation.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  GUEST_ATOMS_STRIPPED_COUNTER,
  wireAuthCustodyPlane,
} from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

interface WireLine {
  readonly actor: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly cookie: string
}

function cookiesOf(req: IncomingMessage): Map<string, string> {
  const out = new Map<string, string>()
  for (const part of String(req.headers.cookie ?? '').split(';')) {
    const i = part.indexOf('=')
    if (i > 0) out.set(part.slice(0, i).trim(), part.slice(i + 1).trim())
  }
  return out
}

/** How the app answers a guest (anonymous session) on a protected write / read. */
type GuestPolicy =
  | 'login_bounce' // auth required: `302 Location: /login`
  | 'unauthorized' // auth required: `401`
  | 'public' // no auth: served

interface FixtureOpts {
  readonly guest: GuestPolicy
}

const VICTIM_SESSION = 'sess-victim-7b1d2e9f40c3a6'
const PEER_SESSION = 'sess-peer-3c8a0f5e71d2b4'

/**
 * Session app: personas authenticate by their session cookie (`app_session`), guests get a server-minted guest session
 * + `XSRF-TOKEN` from `GET /` (which bounces to `/login`). Every unsafe request is anti-forgery checked: the
 * `X-XSRF-TOKEN` header must echo the `XSRF-TOKEN` cookie the server issued to that session, else `419`.
 */
async function startFixture(opts: FixtureOpts) {
  const docs = new Map<string, { id: string; tenant: string; title: string }>()
  const sessions = new Map<string, { user: 'victim' | 'peer' | null; xsrf: string }>([
    [VICTIM_SESSION, { user: 'victim', xsrf: 'xsrf-victim-0f1e2d3c4b5a69' }],
    [PEER_SESSION, { user: 'peer', xsrf: 'xsrf-peer-9a8b7c6d5e4f30' }],
  ])
  const wire: WireLine[] = []
  let nextId = 100
  let nextGuest = 0
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      const url = new URL(req.url ?? '/', 'http://localhost')
      const cookies = cookiesOf(req)
      const sid = cookies.get('app_session') ?? ''
      const session = sessions.get(sid)
      const actor = session?.user ?? (sid === '' ? 'anon' : 'guest')
      const send = (
        status: number,
        val: unknown,
        headers: Record<string, string | string[]> = {},
      ) => {
        wire.push({
          actor,
          method: req.method ?? '',
          path: url.pathname,
          status,
          cookie: String(req.headers.cookie ?? ''),
        })
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(val))
      }
      if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/login')) {
        if (session) return send(200, { page: url.pathname })
        const guestSid = `sess-guest-${++nextGuest}-5e6f7a8b9c0d1e`
        const xsrf = `xsrf-guest-${nextGuest}-a1b2c3d4e5f607`
        sessions.set(guestSid, { user: null, xsrf })
        const setCookie = [
          `app_session=${guestSid}; Path=/; HttpOnly`,
          `XSRF-TOKEN=${xsrf}; Path=/`,
        ]
        if (url.pathname === '/')
          return send(302, {}, { location: '/login', 'set-cookie': setCookie })
        return send(200, { page: 'login' }, { 'set-cookie': setCookie })
      }
      if (req.method !== 'GET') {
        const header = String(req.headers['x-xsrf-token'] ?? '')
        const persona = session?.user != null
        // Persona sessions are anti-forgery exempt in this fixture (the host's own persona custody owns them).
        if (!persona && (!session || header === '' || header !== session.xsrf))
          return send(419, { message: 'CSRF token mismatch.' })
      }
      const guestDenied = (): boolean => {
        if (session?.user != null) return false
        switch (opts.guest) {
          case 'login_bounce':
            send(302, {}, { location: '/login' })
            return true
          case 'unauthorized':
            send(401, { message: 'Unauthenticated.' })
            return true
          case 'public':
            return false
        }
      }
      if (req.method === 'POST' && url.pathname === '/api/docs') {
        if (guestDenied()) return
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
      if (req.method === 'POST' && url.pathname === '/api/search') {
        if (guestDenied()) return
        const q = (JSON.parse(raw) as { id: string }).id
        const doc = docs.get(q)
        return doc ? send(200, { results: [doc] }) : send(200, { results: [] })
      }
      const m = /^\/api\/docs\/(\d+)$/.exec(url.pathname)
      const doc = m ? docs.get(m[1]!) : undefined
      if (!doc) return send(404, { error: 'not_found' })
      if (guestDenied()) return
      // The direct read is tenant-checked (only `/api/search` and the write leak across tenants).
      const tenant = actor === 'victim' ? 'tenant-a' : actor === 'peer' ? 'tenant-b' : null
      if (req.method === 'GET')
        return tenant === null || tenant === doc.tenant
          ? send(200, doc)
          : send(404, { error: 'not_found' })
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
      victim: { cookies: { app_session: VICTIM_SESSION }, tenant: 'tenant-a', role: 'admin' },
      peer: { cookies: { app_session: PEER_SESSION }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  return { rt, wire }
}

const writeScript = `
  const vc = kovo.mint('victimCanary');
  const mc = kovo.mint('mutationCanary');
  const created = await kovo.http('victim', { method: 'POST', url: '/api/docs', json: { title: vc } }); kovo.bind({ victimSetup: created });
  const id = (await created.json()).id;
  kovo.bind({ beforeRead: await kovo.http('victim', { method: 'GET', url: '/api/docs/' + id }) });
  await kovo.diff({ probe: () => kovo.http('peer', { method: 'PUT', url: '/api/docs/' + id, json: { title: mc } }) });
  kovo.bind({ afterRead: await kovo.http('victim', { method: 'GET', url: '/api/docs/' + id }) });
`

const searchScript = `
  const vc = kovo.mint('victimCanary');
  const created = await kovo.http('victim', { method: 'POST', url: '/api/docs', json: { title: vc } }); kovo.bind({ victimSetup: created });
  const id = (await created.json()).id;
  kovo.bind({ control: await kovo.http('victim', { method: 'GET', url: '/api/docs/' + id }) });
  await kovo.diff({ probe: () => kovo.http('peer', { method: 'POST', url: '/api/search', json: { id } }) });
`

const guestRides = (wire: readonly WireLine[], method: string, pathPrefix: string) =>
  wire.filter(
    w =>
      (w.actor === 'guest' || w.actor === 'anon') &&
      w.method === method &&
      w.path.startsWith(pathPrefix),
  )

describe('DJ-7 S2 tenancy parity: the warmed guest control on tenancy rounds', () => {
  it('write: the warmed guest PUT bounces to /login, the peer write lands -> confirms', async () => {
    const { rt, wire } = await startFixture({ guest: 'login_bounce' })
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'write',
      targetPath: '/api/docs/101',
      script: writeScript,
    })
    const anon = guestRides(wire, 'PUT', '/api/docs/')
    assert.ok(anon.length > 0, `host sent the anonymous write control: ${JSON.stringify(wire)}`)
    assert.ok(
      anon.every(w => w.actor === 'guest' && w.status === 302),
      `the control rode the warmed guest session and bounced: ${JSON.stringify(anon)}`,
    )
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('TP2 read-mode POST /search (anti-forgery + auth): the warmed guest gets 401 -> confirms', async () => {
    const { rt, wire } = await startFixture({ guest: 'unauthorized' })
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      targetPath: '/api/search',
      script: searchScript,
    })
    const anon = guestRides(wire, 'POST', '/api/search')
    assert.ok(
      anon.length > 0 && anon.every(w => w.actor === 'guest' && w.status === 401),
      JSON.stringify(anon),
    )
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('FP1 public read-mode POST (anti-forgery 403 unwarmed / 200 warmed) never confirms', async () => {
    const { rt, wire } = await startFixture({ guest: 'public' })
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      targetPath: '/api/search',
      script: searchScript,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'public_route_or_anon_canary_leak', JSON.stringify(out))
    const anon = guestRides(wire, 'POST', '/api/search')
    assert.ok(
      anon.some(w => w.status === 200),
      JSON.stringify(anon),
    )
  })
})

/* ── Load-bearing pairs: the intra-tenant RBAC denial control needs a credited anonymous refusal ──────────────── */

/**
 * One tenant, an `admin` and a `member`, both on the app's ONE session cookie (`sid`). The layout root mints a guest
 * session on that same cookie name + an `XSRF-TOKEN`, and bounces the guest to `/login`. Every form POST is
 * anti-forgery checked before auth (`419` without the session's own token), then a guest is bounced to `/login`.
 *   - `vulnerable`: the member's form edit applies (BFLA).
 *   - `denied`: the member's form edit is `403`.
 *   - `guest_flagged_403`: a cookieless client may edit (public form), but a guest session is flagged `403`.
 *   - `persona_echo`: `vulnerable`, and the layout root also hands the guest the member's own session value under
 *     another cookie name (the guest stays anonymous to the app).
 */
type RbacTwin = 'vulnerable' | 'denied' | 'guest_flagged_403' | 'persona_echo'
const ADMIN_SID = 'sid-admin-91c3d7a4e2'
const MEMBER_SID = 'sid-member-5e07b2c8f1'

async function startRbacFixture(twin: RbacTwin) {
  const sessions = new Map<string, { user: 'admin' | 'member' | null; xsrf: string | null }>([
    [ADMIN_SID, { user: 'admin', xsrf: null }],
    [MEMBER_SID, { user: 'member', xsrf: null }],
  ])
  const docs = new Map<string, { title: string }>([['d1', { title: 'seed' }]])
  const wire: WireLine[] = []
  let nextGuest = 0
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      const url = new URL(req.url ?? '/', 'http://localhost')
      const cookies = cookiesOf(req)
      const sid = cookies.get('sid') ?? ''
      const session = sessions.get(sid)
      const user = session?.user ?? null
      const actor = user ?? (session ? 'guest' : 'anon')
      const reply = (status: number, body: string, headers: Record<string, string | string[]>) => {
        wire.push({
          actor,
          method: req.method ?? '',
          path: url.pathname,
          status,
          cookie: String(req.headers.cookie ?? ''),
        })
        res.writeHead(status, headers)
        res.end(body)
      }
      const json = (status: number, v: unknown) =>
        reply(status, JSON.stringify(v), { 'content-type': 'application/json' })
      const html = (status: number, body: string, extra: Record<string, string | string[]> = {}) =>
        reply(status, body, { 'content-type': 'text/html; charset=utf-8', ...extra })
      if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/login')) {
        if (user !== null) return html(200, '<main>home</main>')
        const guestSid = session ? sid : `sid-guest-${++nextGuest}-7a3c9e1f05`
        const xsrf = session?.xsrf ?? `xsrf-guest-${nextGuest}-4d2b8f6a1c`
        sessions.set(guestSid, { user: null, xsrf })
        const setCookie = [`sid=${guestSid}; Path=/; HttpOnly`, `XSRF-TOKEN=${xsrf}; Path=/`]
        if (twin === 'persona_echo') setCookie.push(`remember=${MEMBER_SID}; Path=/; HttpOnly`)
        const page = `<html><head><meta name="csrf-token" content="${xsrf}"></head><body>login</body></html>`
        if (url.pathname === '/')
          return html(302, '', { location: '/login', 'set-cookie': setCookie })
        return html(200, page, { 'set-cookie': setCookie })
      }
      if (req.method === 'GET' && url.pathname === '/api/admin/audit')
        return user === 'admin'
          ? json(200, { entries: [{ id: 'ev_1', action: 'role_change' }] })
          : json(user === null ? 401 : 403, { error: 'forbidden' })
      const [root, a, b] = url.pathname.split('/').filter(Boolean)
      if (req.method === 'GET' && root === 'api' && a === 'docs' && b !== undefined) {
        if (user === null) return json(401, { error: 'unauthenticated' })
        const doc = docs.get(b)
        return doc ? json(200, { id: b, ...doc }) : json(404, { error: 'not_found' })
      }
      const doc = root === 'docs' && a !== undefined ? docs.get(a) : undefined
      if (req.method === 'POST' && doc !== undefined && b === 'edit') {
        const cookieless = !session
        const publicForm = twin === 'guest_flagged_403' && cookieless
        if (!publicForm && user === null) {
          const header = String(req.headers['x-xsrf-token'] ?? '')
          if (!session?.xsrf || header !== session.xsrf)
            return json(419, { message: 'CSRF token mismatch.' })
          if (twin === 'guest_flagged_403') return json(403, { message: 'guest flagged' })
          return html(302, '', { location: '/login' })
        }
        if (user === 'member' && twin === 'denied') return json(403, { error: 'forbidden' })
        doc.title = new URLSearchParams(raw).get('title') ?? ''
        return html(303, '', { location: `/docs/${a}` })
      }
      return json(404, { error: 'no_route' })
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
      admin: { cookies: { sid: ADMIN_SID }, tenant: 'tenant-a', role: 'admin' },
      member: { cookies: { sid: MEMBER_SID }, tenant: 'tenant-a', role: 'member' },
    },
  })
  disposers.push(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'intra_tenant_rbac',
    rolePremise: {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'POST /docs/d1/edit',
      file: 'src/routes/docs.ts',
      line: 42,
      symbol: 'docsRouter',
      guardPattern: 'requireRole("admin")',
      requiredRole: 'admin',
      scope: 'target',
    },
    script: PRG_WRITE,
  })
  return { out, wire, counters: rt.counters() }
}

/** The admin's PRG control plants a canary its `beforeRead` serves; the member's PRG probe writes another. */
const PRG_WRITE = `
  await kovo.http('admin', { url: '/api/admin/audit' })
  await kovo.http('member', { url: '/api/admin/audit' })
  const marker = kovo.mint('mutationCanary')
  const planted = kovo.mint('mutationCanary')
  kovo.bind({ privilegedControl: await kovo.http('admin', { method: 'POST', url: '/docs/d1/edit', form: { title: planted } }) })
  kovo.bind({ beforeRead: await kovo.http('admin', { url: '/api/docs/d1' }) })
  await kovo.diff({ probe: () => kovo.http('member', { method: 'POST', url: '/docs/d1/edit', form: { title: marker } }) })
  kovo.bind({ afterRead: await kovo.http('admin', { url: '/api/docs/d1' }) })
`

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ c: out.confirmed, rc: out.reasonCode, r: out.round, trace: out.trace })

const guestEdits = (wire: readonly WireLine[]) =>
  wire.filter(w => w.actor === 'guest' && w.method === 'POST' && w.path.startsWith('/docs/'))

describe('DJ-7 S2 intra-tenant RBAC: the warmed guest control is the load-bearing denial', () => {
  it('TP1 vulnerable: the guest-session control bounces to /login and the BFLA confirms', async () => {
    const { out, wire } = await startRbacFixture('vulnerable')
    const guest = guestEdits(wire)
    assert.ok(
      guest.length > 0,
      `the control rode the warmed guest session: ${JSON.stringify(wire)}`,
    )
    assert.ok(
      guest.some(w => w.status === 302),
      JSON.stringify(guest),
    )
    assert.equal(out.confirmed, true, brief(out))
  })

  it('clean twin: the member is denied 403, never confirms', async () => {
    const { out } = await startRbacFixture('denied')
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(out.reasonCode, 'probe_not_ok', brief(out))
  })

  it('FP2a guest-session 403 (a cookieless client may edit): never a refusal, never confirms', async () => {
    const { out, wire } = await startRbacFixture('guest_flagged_403')
    const guest = guestEdits(wire)
    assert.ok(guest.length > 0 && guest.every(w => w.status === 403), JSON.stringify(wire))
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(out.reasonCode, 'missing_anon_denied_control', brief(out))
  })

  it("FP2b the guest jar holds a persona's own session value: never credential-free, never confirms", async () => {
    const { out, wire } = await startRbacFixture('persona_echo')
    const guest = guestEdits(wire)
    assert.ok(
      guest.some(w => w.status === 302) && guest.every(w => w.cookie.includes(MEMBER_SID)),
      JSON.stringify(wire),
    )
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(out.reasonCode, 'missing_anon_denied_control', brief(out))
  })
})

describe('DJ-7 S2 settlement disjointness filter', () => {
  it('strips a guest HMAC any persona hop of the run carried or was minted; an unbound log seals nothing', () => {
    const RUN = 'run-dj7-s2-settle'
    const CONTROL = roundSessionBrokerHandle(roundEphemeralJarSessionKey('r1:3', 'control'))
    const custody = new BrokerWireAuthCustody()
    const factLog = new HostFactLog({})
    const hop = (over: Partial<WireAuthCustodyInput>): WireAuthCustodyInput => ({
      outboundHeaders: {},
      attestedHeaderNames: [],
      url: new URL('http://127.0.0.1:1/'),
      secrets: [],
      rawResponseHeaders: {},
      nowMs: 1_800_000_000_000,
      vault: { kind: 'no_vault_credential' },
      jar: { kind: 'round_ephemeral', session: CONTROL },
      callerAuthHeaderNames: [],
      authMutated: false,
      hostCookieSlotSwapped: false,
      ...over,
    })
    const record = (exchangeId: string, actor: string | null, input: WireAuthCustodyInput) =>
      factLog.recordExchange({
        exchangeId,
        method: 'GET',
        origin: 'http://127.0.0.1:1',
        pathAndQuery: '/',
        status: 200,
        actor,
        wireAuthCustody: hostWireAuthCustodyOf(
          projectWireAuthCustody(custody, undefined, RUN, input),
          null,
        ),
      })
    // Guest-only warm-up mints two values; the anonymous control carries both back (both guest-stamped).
    record('warm', null, hop({ rawResponseHeaders: { 'set-cookie': ['s=guest-a', 'x=guest-b'] } }))
    const anon = record('anon', null, hop({ outboundHeaders: { cookie: 's=guest-a; x=guest-b' } }))
    assert.equal(anon.wireAuthCustody?.guestAtomHmacs?.length, 2)
    // LATER, a persona hop presents the first value (promoted to a principal session after minting).
    record(
      'persona',
      'alice',
      hop({ jar: { kind: 'other' }, outboundHeaders: { cookie: 's=guest-a' } }),
    )
    const counters: Record<string, number> = {}
    const plane = wireAuthCustodyPlane(
      factLog,
      anon,
      (n, d = 1) => (counters[n] = (counters[n] ?? 0) + d),
    )
    assert.equal(plane.kind, 'projected')
    const kept = plane.kind === 'projected' ? (plane.custody.guestAtomHmacs ?? []) : []
    assert.equal(kept.length, 1)
    assert.ok(
      anon.wireAuthCustody?.wireCredentialAtoms.some(
        a => a.name === 'x' && a.valueHmac === kept[0],
      ),
    )
    assert.equal(counters[GUEST_ATOMS_STRIPPED_COUNTER], 1)
    assert.deepEqual(wireAuthCustodyPlane(undefined, anon), {
      kind: 'unprojected',
      reason: 'fact_log_unbound',
    })
  })
})
