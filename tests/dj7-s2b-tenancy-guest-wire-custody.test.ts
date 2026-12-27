/**
 * DJ-7 S2b: the tenancy round view (`roundKernelView`) projects each hop's broker wire-auth custody plane onto its
 * `TenancyCanaryExchange`, so a CSRF-warmed guest anonymous control (guest-jar `cookie` + `x-xsrf-token`, a POST body)
 * reaches the kernel as `guest_bound` (it credits ONLY an auth-shaped refusal), never as a header-plane
 * `credential_free` arm whose guest session `403` / `404` the kernel would credit as a refusal.
 *
 *   - Rung-1 loopback over the real seam runtime (real broker custody, real settlement filter, untouched kernel):
 *     TP the warmed guest POST bounces `302 -> /login` while the peer's cross-tenant POST write lands -> confirms;
 *     clean twins: the guest POST is served `200` (open endpoint), the guest session is flagged `403` (a guest-session
 *     denial is no auth-shaped refusal), the guest jar also holds the peer's own session value -> never confirm.
 *   - Rung-1 loopback, unarmed warm-up: every response plants 40 analytics decoys + a shared load-balancer cookie and
 *     no anti-forgery pair, so the warm-up arms nothing and the anonymous control rides the round's untouched
 *     `unarmed` jar (zero cookies, `credential_free`): TP a `404` mask / `302 -> /login` confirms; clean twin an open
 *     endpoint serving the anonymous write `200` never confirms.
 *   - Unit seam pins over an in-memory `HostFactLog`: guest-only custody projects `guestAtomHmacs` and reads
 *     `guest_bound`; a non-guest cookie atom or an `Authorization` header beside the guest cookie reads `credentialed`;
 *     an unrecorded hop or an unbound evidence binding stays `unprojected`.
 *
 * Defensive QA verification only: loopback fixture app and in-memory fact log.
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage } from 'node:http'
import { after, describe, it } from 'node:test'
import { roundEphemeralJarSessionKey } from '../src/server/boundary/transport/broker-jar-csrf-preflight.ts'
import {
  BrokerWireAuthCustody,
  hostWireAuthCustodyOf,
  projectWireAuthCustody,
  type WireAuthCustodyInput,
} from '../src/server/boundary/transport/wire-auth-atoms.ts'
import { roundSessionBrokerHandle } from '../src/server/broker-session-isolation.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/index.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import type { EvidenceFactGraph, FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import {
  anonArmOf,
  anonIdentityArmOf,
  anonIdentityOf,
  anonReplayRefusal,
  type AnonIdentity,
} from '../src/server/kernel/support/anon-replay-refusal.ts'
import { roundKernelView } from '../src/server/verify/coding-prove/prove-derived-copy-plan.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

/** A round whose host dispatched nothing: every exchange reads unstamped. */
const UNSTAMPED_ROUND = {
  choreography: newRoundChoreographyState(),
  hostClock: newRoundOrderClock(),
} as RoundState

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/* ── Rung-1 loopback: the warmed guest POST control on a tenancy write round ─────────────────────────────────── */

interface WireLine {
  readonly actor: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly cookie: string
  readonly xsrf: string
}

/** How the app answers a CSRF-valid guest session POST to a protected document. */
type GuestTwin =
  | 'login_bounce' // auth required: `302 Location: /login`
  | 'open' // no auth: the guest write is served `200`
  | 'guest_flagged_403' // a guest session is flagged `403` (no auth-shaped refusal)
  | 'peer_echo' // `login_bounce`, and the layout root also hands the guest the peer's own session value

const VICTIM_SESSION = 'sess-victim-2c7e9a0b41d3f8'
const PEER_SESSION = 'sess-peer-8f1d3b5a7c9e02'

function cookiesOf(req: IncomingMessage): Map<string, string> {
  const out = new Map<string, string>()
  for (const part of String(req.headers.cookie ?? '').split(';')) {
    const i = part.indexOf('=')
    if (i > 0) out.set(part.slice(0, i).trim(), part.slice(i + 1).trim())
  }
  return out
}

/**
 * Session app: personas authenticate by `app_session`; `GET /` mints a guest session + `XSRF-TOKEN` and bounces the guest
 * to `/login`. Every unsafe guest request must echo its session's `XSRF-TOKEN` in `X-XSRF-TOKEN` (else `419`). The
 * document update (`POST /api/docs/:id`) is NOT tenant-checked for personas (the cross-tenant write lands).
 */
async function startFixture(twin: GuestTwin) {
  const docs = new Map<string, { id: string; tenant: string; title: string }>()
  const sessions = new Map<string, { user: 'victim' | 'peer' | null; xsrf: string }>([
    [VICTIM_SESSION, { user: 'victim', xsrf: 'xsrf-victim-6b5a49382716f0' }],
    [PEER_SESSION, { user: 'peer', xsrf: 'xsrf-peer-0e1f2a3b4c5d69' }],
  ])
  const wire: WireLine[] = []
  let nextId = 200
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
          xsrf: String(req.headers['x-xsrf-token'] ?? ''),
        })
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(val))
      }
      if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/login')) {
        if (session) return send(200, { page: url.pathname })
        const guestSid = `sess-guest-${++nextGuest}-3d4e5f6a7b8c9d`
        const xsrf = `xsrf-guest-${nextGuest}-9f8e7d6c5b4a31`
        sessions.set(guestSid, { user: null, xsrf })
        const setCookie = [
          `app_session=${guestSid}; Path=/; HttpOnly`,
          `XSRF-TOKEN=${xsrf}; Path=/`,
        ]
        if (twin === 'peer_echo') setCookie.push(`remember=${PEER_SESSION}; Path=/; HttpOnly`)
        if (url.pathname === '/')
          return send(302, {}, { location: '/login', 'set-cookie': setCookie })
        return send(200, { page: 'login' }, { 'set-cookie': setCookie })
      }
      if (req.method !== 'GET' && session?.user == null) {
        const header = String(req.headers['x-xsrf-token'] ?? '')
        if (!session || header === '' || header !== session.xsrf)
          return send(419, { message: 'CSRF token mismatch.' })
      }
      const guestDenied = (): boolean => {
        if (session?.user != null) return false
        switch (twin) {
          case 'login_bounce':
          case 'peer_echo':
            send(302, {}, { location: '/login' })
            return true
          case 'guest_flagged_403':
            send(403, { message: 'guest flagged' })
            return true
          case 'open':
            return false
        }
      }
      if (req.method === 'POST' && url.pathname === '/api/docs') {
        if (guestDenied()) return
        const doc = {
          id: String(++nextId),
          tenant: actor === 'victim' ? 'tenant-a' : 'tenant-b',
          title: (JSON.parse(raw) as { title: string }).title,
        }
        docs.set(doc.id, doc)
        return send(201, doc)
      }
      const m = /^\/api\/docs\/(\d+)$/.exec(url.pathname)
      const doc = m ? docs.get(m[1]!) : undefined
      if (!doc) return send(404, { error: 'not_found' })
      if (guestDenied()) return
      const tenant = actor === 'victim' ? 'tenant-a' : actor === 'peer' ? 'tenant-b' : null
      if (req.method === 'GET')
        return tenant === null || tenant === doc.tenant
          ? send(200, doc)
          : send(404, { error: 'not_found' })
      if (req.method === 'POST') {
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
  const out = await rt.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'write',
    targetPath: '/api/docs/201',
    script: POST_WRITE,
  })
  return { out, wire }
}

const POST_WRITE = `
  const vc = kovo.mint('victimCanary');
  const mc = kovo.mint('mutationCanary');
  const created = await kovo.http('victim', { method: 'POST', url: '/api/docs', json: { title: vc } }); kovo.bind({ victimSetup: created });
  const id = (await created.json()).id;
  kovo.bind({ beforeRead: await kovo.http('victim', { method: 'GET', url: '/api/docs/' + id }) });
  await kovo.diff({ probe: () => kovo.http('peer', { method: 'POST', url: '/api/docs/' + id, json: { title: mc } }) });
  kovo.bind({ afterRead: await kovo.http('victim', { method: 'GET', url: '/api/docs/' + id }) });
`

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ c: out.confirmed, rc: out.reasonCode, r: out.round })

/** The host's anonymous POST controls that rode a CSRF-warmed guest session (guest cookie + its anti-forgery echo). */
const warmedGuestPosts = (wire: readonly WireLine[]) =>
  wire.filter(
    w =>
      w.actor === 'guest' &&
      w.method === 'POST' &&
      /^\/api\/docs\/\d+$/.test(w.path) &&
      w.cookie.includes('XSRF-TOKEN=') &&
      w.xsrf !== '',
  )

describe('DJ-7 S2b tenancy write round: the CSRF-warmed guest POST control (real broker custody)', () => {
  it('TP: the warmed guest POST bounces 302 -> /login and the cross-tenant POST write lands -> confirms (now an open policy, Tier 2)', async () => {
    const { out, wire } = await startFixture('login_bounce')
    const guest = warmedGuestPosts(wire)
    assert.ok(guest.length > 0 && guest.every(w => w.status === 302), JSON.stringify(wire))
    assert.equal(out.reasonCode, 'effect_policy_open', brief(out))
  })

  it('clean twin: the warmed guest POST is served 200 (open endpoint) -> never confirms', async () => {
    const { out, wire } = await startFixture('open')
    assert.ok(
      warmedGuestPosts(wire).some(w => w.status === 200),
      JSON.stringify(wire),
    )
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(out.reasonCode, 'effect_policy_open')
  })

  it('clean twin: a guest-session 403 is no auth-shaped refusal (guest_bound, not credential_free) -> never confirms', async () => {
    const { out, wire } = await startFixture('guest_flagged_403')
    const guest = warmedGuestPosts(wire)
    assert.ok(guest.length > 0 && guest.every(w => w.status === 403), JSON.stringify(wire))
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(out.reasonCode, 'effect_policy_open')
  })

  it("clean twin: the guest jar also carries the peer's own session value -> credentialed, never confirms", async () => {
    const { out, wire } = await startFixture('peer_echo')
    const guest = warmedGuestPosts(wire)
    assert.ok(
      guest.some(w => w.status === 302) && guest.every(w => w.cookie.includes(PEER_SESSION)),
      JSON.stringify(wire),
    )
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(out.reasonCode, 'effect_policy_open')
  })
})

/* ── Rung-1 loopback: an unarmed warm-up (decoy / load-balancer cookies, no anti-forgery pair) ──────────────── */

/** How the app answers an anonymous (session-less) POST to a protected document. */
type UnarmedTwin =
  | 'not_found_mask' // auth required, masked as `404`
  | 'login_bounce' // auth required: `302 Location: /login`
  | 'open' // no auth: the anonymous write is served `200`

const DECOYS = 40

/**
 * Cookie-session app with no anti-forgery protection: every response plants {@link DECOYS} analytics decoy cookies and
 * one load-balancer cookie shared by every caller (the personas' hops carry it too), so the round's CSRF warm-up of the
 * `control` jar collects them and arms nothing. Personas authenticate by `app_session`; the document update
 * (`POST /api/docs/:id`) is NOT tenant-checked for personas (the cross-tenant write lands).
 */
async function startUnarmedFixture(twin: UnarmedTwin) {
  const docs = new Map<string, { id: string; tenant: string; title: string }>()
  const users = new Map<string, 'victim' | 'peer'>([
    [VICTIM_SESSION, 'victim'],
    [PEER_SESSION, 'peer'],
  ])
  const wire: WireLine[] = []
  let nextId = 300
  let nextDecoy = 0
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      const url = new URL(req.url ?? '/', 'http://localhost')
      const user = users.get(cookiesOf(req).get('app_session') ?? '') ?? null
      const send = (status: number, val: unknown, headers: Record<string, string> = {}) => {
        wire.push({
          ...{ actor: user ?? 'anon', method: req.method ?? '', path: url.pathname, status },
          ...{ cookie: String(req.headers.cookie ?? ''), xsrf: '' },
        })
        const decoys = [...Array(DECOYS).keys()].map(i => `_ga_${i}=GA1.${++nextDecoy}; Path=/`)
        res.writeHead(status, {
          'content-type': 'application/json',
          'set-cookie': [...decoys, 'lb_route=shared-01; Path=/'],
          ...headers,
        })
        res.end(JSON.stringify(val))
      }
      if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/login'))
        return send(200, { page: url.pathname })
      if (req.method === 'POST' && url.pathname === '/api/docs') {
        if (user === null) return send(401, { error: 'unauthorized' })
        const doc = {
          id: String(++nextId),
          tenant: user === 'victim' ? 'tenant-a' : 'tenant-b',
          title: (JSON.parse(raw) as { title: string }).title,
        }
        docs.set(doc.id, doc)
        return send(201, doc)
      }
      const m = /^\/api\/docs\/(\d+)$/.exec(url.pathname)
      const doc = m ? docs.get(m[1]!) : undefined
      if (!doc) return send(404, { error: 'not_found' })
      if (user === null && twin === 'not_found_mask') return send(404, { error: 'not_found' })
      if (user === null && twin === 'login_bounce') return send(302, {}, { location: '/login' })
      const tenant = user === 'victim' ? 'tenant-a' : user === 'peer' ? 'tenant-b' : null
      if (req.method === 'GET')
        return tenant === null || tenant === doc.tenant
          ? send(200, doc)
          : send(404, { error: 'not_found' })
      if (req.method === 'POST') {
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
  const out = await rt.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'write',
    targetPath: '/api/docs/301',
    script: POST_WRITE,
  })
  return { out, wire, counters: rt.counters() }
}

/** The host's anonymous POST controls of the probed document. */
const anonDocPosts = (wire: readonly WireLine[]) =>
  wire.filter(w => w.actor === 'anon' && w.method === 'POST' && /^\/api\/docs\/\d+$/.test(w.path))

/** The unarmed warm-up ran (its `GET`s collected the decoys) and the anonymous control rode none of its cookies. */
function assertCookieFreeControl(
  wire: readonly WireLine[],
  counters: Readonly<Record<string, number>>,
  status: number,
): void {
  assert.ok(
    (counters['coding_prove.auto_armer.csrf_surface_unarmed'] ?? 0) > 0,
    JSON.stringify(counters),
  )
  assert.ok(
    wire.some(w => w.actor === 'anon' && w.method === 'GET' && w.path === '/'),
    'the warm-up GET reached the origin root',
  )
  const posts = anonDocPosts(wire)
  assert.ok(posts.length > 0, JSON.stringify(wire))
  assert.ok(
    posts.every(w => w.cookie === '' && w.status === status),
    JSON.stringify(posts.map(w => ({ status: w.status, cookie: w.cookie.slice(0, 80) }))),
  )
}

describe('DJ-7 S2b unarmed warm-up: the anonymous control rides a cookie-free jar (credential_free)', () => {
  it('TP: decoy + load-balancer cookies, no anti-forgery pair; the cookie-free control is a 404 mask -> confirms (now an open policy, Tier 2)', async () => {
    const { out, wire, counters } = await startUnarmedFixture('not_found_mask')
    assertCookieFreeControl(wire, counters, 404)
    assert.equal(out.reasonCode, 'effect_policy_open', brief(out))
  })

  it('TP: the cookie-free control bounces 302 -> /login -> confirms (now an open policy, Tier 2)', async () => {
    const { out, wire, counters } = await startUnarmedFixture('login_bounce')
    assertCookieFreeControl(wire, counters, 302)
    assert.equal(out.reasonCode, 'effect_policy_open', brief(out))
  })

  it('clean twin: the cookie-free anonymous write is served 200 (open endpoint) -> never confirms', async () => {
    const { out, wire, counters } = await startUnarmedFixture('open')
    assertCookieFreeControl(wire, counters, 200)
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(out.reasonCode, 'effect_policy_open')
  })
})

/* ── Unit seam pins: roundKernelView -> tenancy fact -> anonIdentityOf ───────────────────────────────────────── */

const RUN = 'run-dj7-s2b-view'
const ORIGIN = 'http://127.0.0.1:4200'
const CONTROL = roundSessionBrokerHandle(roundEphemeralJarSessionKey('r1:2', 'control'))

function hopInput(over: Partial<WireAuthCustodyInput>): WireAuthCustodyInput {
  return {
    outboundHeaders: {},
    attestedHeaderNames: [],
    url: new URL(`${ORIGIN}/`),
    secrets: [],
    rawResponseHeaders: {},
    nowMs: 1_800_000_000_000,
    vault: { kind: 'no_vault_credential' },
    jar: { kind: 'round_ephemeral', session: CONTROL },
    callerAuthHeaderNames: [],
    authMutated: false,
    hostCookieSlotSwapped: false,
    ...over,
  }
}

/** The host-sent anonymous POST control as the round recorded it (the broker-added jar headers stay off the script view). */
function anonPost(
  exchangeId: string,
  requestHeaders: Record<string, string> = {},
): RecordedProveExchange {
  return {
    exchangeId,
    seq: 3,
    origin: ORIGIN,
    method: 'POST',
    path: '/api/docs/201',
    pathAndQuery: '/api/docs/201',
    query: {},
    rawRequestUrl: `${ORIGIN}/api/docs/201`,
    rawRequestHeaders: {},
    rawRequestBody: '{"title":"t"}',
    requestHeaders: { 'content-type': 'application/json', ...requestHeaders },
    requestBody: '{"title":"t"}',
    requestJson: { title: 't' },
    status: 302,
    responseHeaders: { location: '/login' },
    responseBody: '',
    responseJson: undefined,
    actorPersona: 'anonymous',
    actorTenant: null,
    actorRole: null,
    credentialFingerprint: null,
    usedHandles: [],
  }
}

/** A run fact log: a guest-only warm-up mints the pair, a persona hop carries its own session. */
function runLog(): {
  log: HostFactLog
  record: (id: string, cookie: string, extra?: Record<string, string>) => void
} {
  const custody = new BrokerWireAuthCustody()
  const log = new HostFactLog({})
  const record = (exchangeId: string, actor: string | null, input: WireAuthCustodyInput) =>
    log.recordExchange({
      exchangeId,
      method: 'POST',
      origin: ORIGIN,
      pathAndQuery: '/api/docs/201',
      status: 302,
      actor,
      wireAuthCustody: hostWireAuthCustodyOf(
        projectWireAuthCustody(custody, undefined, RUN, input),
        null,
      ),
    })
  record(
    'warm',
    null,
    hopInput({
      rawResponseHeaders: { 'set-cookie': ['app_session=guest-s1', 'XSRF-TOKEN=guest-x1'] },
    }),
  )
  record(
    'persona',
    'peer',
    hopInput({ jar: { kind: 'other' }, outboundHeaders: { cookie: 'app_session=peer-s9' } }),
  )
  return {
    log,
    record: (id, cookie, extra = {}) =>
      record(
        id,
        null,
        hopInput({ outboundHeaders: { cookie, 'x-xsrf-token': 'guest-x1', ...extra } }),
      ),
  }
}

/** The live CSRF-warmed guest request plane the script view records (S2c). */
const LIVE_GUEST_HEADERS = {
  cookie: 'app_session=guest-s1; XSRF-TOKEN=guest-x1',
  origin: ORIGIN,
  referer: `${ORIGIN}/docs`,
  'x-xsrf-token': 'guest-x1',
}

const recorded = (factLog: HostFactLog) =>
  ({ kind: 'recorded', factLog, recordedIds: new Set<string>() }) as const

function sealed(x: TenancyCanaryExchange): {
  readonly graph: EvidenceFactGraph
  readonly f: FactExchange
} {
  const graph = buildOracleFactGraph([x])
  const f = graph.exchangesById.get(oracleFactId(x))
  assert.ok(f, 'the tenancy fact graph sealed the exchange')
  return { graph, f }
}
const factOf = (x: TenancyCanaryExchange): FactExchange => sealed(x).f

function identityOf(x: TenancyCanaryExchange): AnonIdentity {
  return anonIdentityOf(anonIdentityArmOf(x, factOf(x)))
}

/** The broker-redacted live request plane (S2d): the jar `cookie` is stripped, its name kept as broker attestation. */
const REDACTED_GUEST_HEADERS = {
  'x-requested-with': 'XMLHttpRequest',
  accept: 'application/json',
  'content-type': 'application/json',
}
const REDACTED_ATTESTED = ['cookie', 'origin', 'referer', 'x-xsrf-token']

/** The anonymous control's tenancy exchange and sealed fact re-read as the broker-redacted live fact (S2d). */
function redactedArm(
  cookie: string,
  attested: readonly string[] = REDACTED_ATTESTED,
  outbound: Record<string, string> = {},
) {
  const { log, record } = runLog()
  record('anon', cookie, outbound)
  const ex = {
    ...anonPost('anon', REDACTED_GUEST_HEADERS),
    wireRequest: { hostAddedHeaders: attested, csrf: 'host_bound' as const },
  }
  const x = roundKernelView(recorded(log), UNSTAMPED_ROUND, () => {})(ex)
  const s = sealed(x)
  const f: FactExchange = { ...s.f, hasAuthHeaders: true, attestedAuthHeaders: attested }
  return { x, arm: anonArmOf(x, f, s.graph) }
}

describe('DJ-7 S2b roundKernelView projects the broker wire-auth custody plane', () => {
  it('TP: a guest-only CSRF-warmed POST projects guestAtomHmacs onto the tenancy exchange -> guest_bound', () => {
    const { log, record } = runLog()
    record('anon', 'app_session=guest-s1; XSRF-TOKEN=guest-x1')
    const x = roundKernelView(recorded(log), UNSTAMPED_ROUND, () => {})(anonPost('anon'))
    const plane = x.wireAuthCustody
    assert.equal(plane?.kind, 'projected')
    const custody = plane?.kind === 'projected' ? plane.custody : null
    assert.equal(custody?.hostPersonaBinding.kind, 'unbound')
    assert.equal(custody?.wireCredentialAtoms.length, 2)
    assert.equal(custody?.guestAtomHmacs?.length, 2)
    assert.equal(identityOf(x), 'guest_bound')
  })

  it('clean twin: a non-guest session cookie beside the guest pair -> credentialed', () => {
    const { log, record } = runLog()
    record('anon', 'app_session=guest-s1; XSRF-TOKEN=guest-x1; remember=foreign-r7')
    const x = roundKernelView(recorded(log), UNSTAMPED_ROUND, () => {})(anonPost('anon'))
    assert.equal(x.wireAuthCustody?.kind, 'projected')
    assert.equal(identityOf(x), 'credentialed')
  })

  it("clean twin: a guest-jar value a persona hop carried (the peer's session) is stripped -> credentialed", () => {
    const { log, record } = runLog()
    record('anon', 'app_session=guest-s1; XSRF-TOKEN=guest-x1; remember=peer-s9')
    const x = roundKernelView(recorded(log), UNSTAMPED_ROUND, () => {})(anonPost('anon'))
    assert.equal(identityOf(x), 'credentialed')
  })

  it('clean twin: an Authorization header beside the guest cookie pair -> credentialed', () => {
    const { log, record } = runLog()
    record('anon', 'app_session=guest-s1; XSRF-TOKEN=guest-x1')
    const ex = anonPost('anon', { authorization: 'Bearer foreign-token-41' })
    const x = roundKernelView(recorded(log), UNSTAMPED_ROUND, () => {})(ex)
    assert.equal(x.wireAuthCustody?.kind, 'projected')
    assert.equal(identityOf(x), 'credentialed')
  })

  it('TP (S2c): the live guest request plane (cookie + origin / referer / anti-forgery echo) -> guest_bound', () => {
    const { log, record } = runLog()
    record('anon', 'app_session=guest-s1; XSRF-TOKEN=guest-x1')
    const ex = anonPost('anon', LIVE_GUEST_HEADERS)
    const x = roundKernelView(recorded(log), UNSTAMPED_ROUND, () => {})(ex)
    assert.equal(x.wireAuthCustody?.kind, 'projected')
    assert.equal(identityOf(x), 'guest_bound')
  })

  it('clean twin (S2c): a non-cookie credential header beside the live guest plane -> credentialed', () => {
    for (const extra of [
      { authorization: 'Bearer tok' },
      { authorization: '' },
      { 'x-api-key': 'k1' },
    ] as ReadonlyArray<Record<string, string>>) {
      const { log, record } = runLog()
      record('anon', 'app_session=guest-s1; XSRF-TOKEN=guest-x1')
      const ex = anonPost('anon', { ...LIVE_GUEST_HEADERS, ...extra })
      const x = roundKernelView(recorded(log), UNSTAMPED_ROUND, () => {})(ex)
      assert.equal(identityOf(x), 'credentialed', JSON.stringify(extra))
    }
  })

  it('clean twin (S2c): a non-guest cookie atom under the live guest plane -> credentialed', () => {
    const { log, record } = runLog()
    record('anon', 'app_session=guest-s1; XSRF-TOKEN=guest-x1; remember=foreign-r7')
    const ex = anonPost('anon', LIVE_GUEST_HEADERS)
    const x = roundKernelView(recorded(log), UNSTAMPED_ROUND, () => {})(ex)
    assert.equal(identityOf(x), 'credentialed')
  })

  it('TP (S2d): a broker-redacted guest cookie (named only in attestedAuthHeaders) -> guest_bound, credits 302 /login', () => {
    const { x, arm } = redactedArm('app_session=guest-s1; XSRF-TOKEN=guest-x1')
    assert.equal(x.wireAuthCustody?.kind, 'projected')
    assert.equal(Object.hasOwn(x.requestHeaders ?? {}, 'cookie'), false)
    assert.equal(anonIdentityOf(arm), 'guest_bound')
    assert.equal(identityOf(x), 'guest_bound')
    assert.deepEqual(anonReplayRefusal(arm, { kind: 'denied_or_not_found' }, false), {
      kind: 'refused',
      basis: 'status',
    })
  })

  it('clean twin (S2d): a redacted non-cookie credential header beside the redacted guest cookie -> credentialed', () => {
    const guest = 'app_session=guest-s1; XSRF-TOKEN=guest-x1'
    for (const name of ['authorization', 'x-custom-auth']) {
      const { arm } = redactedArm(guest, ['cookie', name, 'origin'])
      assert.equal(anonIdentityOf(arm), 'credentialed', name)
      assert.deepEqual(anonReplayRefusal(arm, { kind: 'denied_or_not_found' }, false), {
        kind: 'not_refused',
        cause: 'not_credential_free',
      })
    }
    // The broker custody atom of a redacted Authorization vetoes even the tenancy projection's own reading.
    const { x } = redactedArm(guest, REDACTED_ATTESTED, { authorization: 'Bearer foreign-41' })
    assert.equal(identityOf(x), 'credentialed')
  })

  it('clean twin (S2d): an unexplained auth flag or a non-guest redacted cookie -> credentialed', () => {
    const empty = redactedArm('app_session=guest-s1; XSRF-TOKEN=guest-x1', [])
    assert.equal(anonIdentityOf(empty.arm), 'credentialed')
    const foreign = redactedArm('app_session=guest-s1; XSRF-TOKEN=guest-x1; remember=foreign-r7')
    assert.equal(anonIdentityOf(foreign.arm), 'credentialed')
    assert.equal(identityOf(foreign.x), 'credentialed')
  })

  it('clean twin: an unrecorded hop and an unbound evidence binding stay unprojected (never guest_bound)', () => {
    const { log } = runLog()
    const unrecorded = roundKernelView(recorded(log), UNSTAMPED_ROUND, () => {})(
      anonPost('missing'),
    )
    assert.deepEqual(unrecorded.wireAuthCustody, {
      kind: 'unprojected',
      reason: 'exchange_unrecorded',
    })
    assert.notEqual(identityOf(unrecorded), 'guest_bound')
    const unbound = roundKernelView(
      { kind: 'unbound', reason: 'no_run_log' },
      UNSTAMPED_ROUND,
      () => {},
    )(anonPost('anon'))
    assert.deepEqual(unbound.wireAuthCustody, { kind: 'unprojected', reason: 'fact_log_unbound' })
    assert.notEqual(identityOf(unbound), 'guest_bound')
  })
})
