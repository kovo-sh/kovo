/**
 * SL2-07 F4: JSON login token discovery is a generic credential-shape walk (JWT-shaped / high-entropy
 * strings at any path) confirmed by replay against an anonymous request + same-shape decoy bearer on an
 * allowlisted probe target — never a hardcoded list of framework field names.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import {
  selectLoginToken,
  discoverLoginTokenCandidates,
} from '../src/server/boundary/auth/persona-token-discovery.ts'
import { isJwtShaped } from '../src/server/boundary/auth/session-liveness.ts'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'
import { signedInHome } from './helpers/cookie-login-probe.ts'
import { succeeded } from './helpers/sign-in-result.ts'

const APP = 'https://app.token-discovery.example'
const OPAQUE_A = 'q7Hk2mZp9XwL4vRt8NcY3bFs'
const OPAQUE_B = 'Z3n8Wq1Lx6Rv0Tk5Hm2Yp7Jc'

function makeJwt(payload: Record<string, unknown>, tag: string): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url')
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url')
  return `${header}.${body}.sig_${tag}_00112233445566778899`
}

function urlOf(input: Parameters<typeof fetch>[0]): string {
  return typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
}

function setup(t: { after: (fn: () => void) => void }, loginConfig: Record<string, unknown>) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-token-discovery-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Token discovery',
    seeds: [APP],
    environment: 'public',
  })
  const created = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'discovered',
    roleLabel: 'Member',
    originAllowlist: [APP],
    authKind: 'login',
    loginConfig: {
      adapter: 'json',
      email: 'member@token-discovery.example',
      loginUrl: `${APP}/rpc/login`,
      ...loginConfig,
    },
    secret: 'DiscoveryPassword!31',
    canaryMarkers: [],
  })
  return { storage, projectId, personaId: created.id }
}

test('discoverLoginTokenCandidates walks any path and skips non-credential and echoed values', () => {
  const jwt = makeJwt({ sub: 'u1', scope: 'read' }, 'deep')
  const idJwt = makeJwt({ sub: 'u1', nonce: 'n' }, 'id')
  const body = {
    result: { envelope: [{ grant: { credential: jwt } }] },
    profile: {
      email: 'member@token-discovery.example',
      created: '2026-12-08T10:00:00Z',
      name: 'Member Person',
    },
    echoed: 'DiscoveryPassword!31',
    oidc: { idt: idJwt },
    path: '/api/v1/users/profile/2026',
  }
  const { candidates, truncated } = discoverLoginTokenCandidates(body, ['DiscoveryPassword!31'])
  assert.equal(truncated, false)
  assert.deepEqual(
    candidates.map(c => [c.path, c.shape, c.kind]),
    [
      ['result.envelope.0.grant.credential', 'jwt', 'access'],
      ['oidc.idt', 'jwt', 'id'],
    ],
  )
})

test('discovery truncation fails closed instead of guessing', async () => {
  let deep: unknown = OPAQUE_A
  for (let i = 0; i < 40; i += 1) deep = { n: deep }
  const discovery = discoverLoginTokenCandidates(deep)
  assert.equal(discovery.truncated, true)
  const verdict = await selectLoginToken(discovery, { hasCookieSession: false, probe: null })
  assert.equal(verdict.token, null)
})

test('ambiguous candidates without a replay probe stay unconfirmed', async () => {
  const discovery = discoverLoginTokenCandidates({ x: OPAQUE_A, y: OPAQUE_B })
  const verdict = await selectLoginToken(discovery, { hasCookieSession: false, probe: null })
  assert.equal(verdict.verdict, 'ambiguous')
})

test('JSON login mints a bearer from a non-standard nested JWT path once the lone JWT passes replay', async t => {
  const exp = Math.floor(Date.now() / 1000) + 3600
  const jwt = makeJwt({ sub: 'u1', exp }, 'nested')
  const { storage, projectId, personaId } = setup(t, { verifyPath: '/rpc/me' })
  const requests: string[] = []
  const manager = new PersonaAuthManager({
    fetchImpl: async (input, init) => {
      const url = urlOf(input)
      requests.push(url)
      if (url.endsWith('/rpc/login'))
        return Response.json({ result: { grant: { credential: jwt } }, user: { id: 42 } })
      return new Headers(init?.headers).get('authorization') === `Bearer ${jwt}`
        ? Response.json({ me: 'member' })
        : new Response('denied', { status: 401 })
    },
  })
  t.after(() => manager.stopAll())
  const res = succeeded(await manager.authenticatePersona(storage, projectId, personaId))
  assert.equal(res.headerType, 'bearer')
  assert.equal(
    resolveRunPersonas(storage, projectId, [personaId]).get('discovered')!.session!.value,
    jwt,
  )
  assert.deepEqual(
    requests,
    [`${APP}/rpc/login`, ...Array<string>(4).fill(`${APP}/rpc/me`)],
    'a lone JWT is still replayed: anonymous, decoy, candidate, decoy',
  )
})

test('ambiguous opaque candidates are decided by replay against anonymous + decoy on the allowlisted probe', async t => {
  const { storage, projectId, personaId } = setup(t, { verifyPath: '/rpc/me' })
  const probes: Array<{ url: string; auth: string | null }> = []
  const manager = new PersonaAuthManager({
    fetchImpl: async (input, init) => {
      const url = urlOf(input)
      if (url.endsWith('/rpc/login'))
        return Response.json({ k1: OPAQUE_A, nested: { k2: OPAQUE_B } })
      const auth = new Headers(init?.headers).get('authorization')
      probes.push({ url, auth })
      return auth === `Bearer ${OPAQUE_B}`
        ? Response.json({ me: 'member' })
        : new Response('denied', { status: 401 })
    },
  })
  t.after(() => manager.stopAll())
  const res = succeeded(await manager.authenticatePersona(storage, projectId, personaId))
  assert.equal(res.headerType, 'bearer')
  assert.equal(
    resolveRunPersonas(storage, projectId, [personaId]).get('discovered')!.session!.value,
    OPAQUE_B,
  )
  assert.ok(
    probes.every(p => p.url === `${APP}/rpc/me`),
    'replay only targets the allowlisted probe',
  )
  assert.equal(probes[0]!.auth, null, 'first replay is anonymous')
  assert.ok(
    probes[1]!.auth && ![`Bearer ${OPAQUE_A}`, `Bearer ${OPAQUE_B}`].includes(probes[1]!.auth),
    'second is a decoy',
  )
})

test('an unstable replay baseline fails closed with an actionable error', async t => {
  const { storage, projectId, personaId } = setup(t, { verifyPath: '/rpc/me' })
  let n = 0
  const manager = new PersonaAuthManager({
    fetchImpl: async input => {
      if (urlOf(input).endsWith('/rpc/login')) return Response.json({ k1: OPAQUE_A, k2: OPAQUE_B })
      n += 1
      return new Response(`nonce-${n}`, { status: 200 })
    },
  })
  t.after(() => manager.stopAll())
  await assert.rejects(
    manager.authenticatePersona(storage, projectId, personaId).then(succeeded),
    /tokenJsonPath/,
  )
})

function cookieLogin(body: unknown): Response {
  const headers = new Headers({ 'content-type': 'application/json' })
  headers.append('set-cookie', 'sid=cookie_session_value_77ab; Path=/; HttpOnly')
  return new Response(JSON.stringify(body), { status: 200, headers })
}

test('a lone opaque token beside a cookie session that needs both is confirmed by the cookie-session sandwich', async t => {
  const { storage, projectId, personaId } = setup(t, { verifyPath: '/rpc/me' })
  const probes: Array<{ auth: string | null; cookie: string | null }> = []
  const manager = new PersonaAuthManager({
    fetchImpl: async (input, init) => {
      if (urlOf(input).endsWith('/rpc/login')) return cookieLogin({ data: { k: OPAQUE_A } })
      const headers = new Headers(init?.headers)
      const probe = { auth: headers.get('authorization'), cookie: headers.get('cookie') }
      probes.push(probe)
      return probe.auth === `Bearer ${OPAQUE_A}` && probe.cookie
        ? Response.json({ me: 'member' })
        : new Response('denied', { status: 401 })
    },
  })
  t.after(() => manager.stopAll())
  const res = succeeded(await manager.authenticatePersona(storage, projectId, personaId))
  assert.equal(res.headerType, 'bearer')
  const session = resolveRunPersonas(storage, projectId, [personaId]).get('discovered')!.session!
  assert.equal(session.value, OPAQUE_A)
  assert.ok(session.bundle?.cookies?.some(c => c.name === 'sid'))
  const sid = 'sid=cookie_session_value_77ab'
  assert.deepEqual(
    probes.map(p => p.cookie),
    [null, null, null, sid, sid, sid, sid],
    'cookie-less sandwich first, then the cookie-session sandwich',
  )
  assert.equal(probes[3]!.auth, null, 'cookie-session baseline carries no bearer')
  assert.equal(probes[5]!.auth, `Bearer ${OPAQUE_A}`)
  for (const decoy of [probes[1]!, probes[4]!, probes[6]!]) {
    assert.ok(
      decoy.auth && decoy.auth !== `Bearer ${OPAQUE_A}`,
      'decoys never replay the candidate',
    )
  }
})

test('a lone opaque token the target ignores falls back to the cookie session that the target knows', async t => {
  const { storage, projectId, personaId } = setup(t, { verifyPath: '/rpc/me' })
  const manager = new PersonaAuthManager({
    fetchImpl: async (input, init) => {
      if (urlOf(input).endsWith('/rpc/login')) return cookieLogin({ data: { k: OPAQUE_A } })
      const cookie = new Headers(init?.headers).get('cookie')
      return Response.json({ me: cookie ? 'member' : 'public' })
    },
  })
  t.after(() => manager.stopAll())
  const res = succeeded(await manager.authenticatePersona(storage, projectId, personaId))
  assert.equal(res.headerType, 'cookie')
  const session = resolveRunPersonas(storage, projectId, [personaId]).get('discovered')!.session!
  assert.ok(!session.bundle?.headers?.Authorization, 'unconfirmed candidate never becomes a bearer')
})

test('a lone opaque value that breaks the cookie session on replay never becomes a bearer; the cookie session stands', async t => {
  const { storage, projectId, personaId } = setup(t, { verifyPath: '/rpc/me' })
  const manager = new PersonaAuthManager({
    fetchImpl: async (input, init) => {
      if (urlOf(input).endsWith('/rpc/login')) return cookieLogin({ user: { ref: OPAQUE_B } })
      const auth = new Headers(init?.headers).get('authorization')
      return auth ? new Response('invalid bearer', { status: 401 }) : signedInHome(init)
    },
  })
  t.after(() => manager.stopAll())
  const res = succeeded(await manager.authenticatePersona(storage, projectId, personaId))
  assert.equal(res.headerType, 'cookie')
  const session = resolveRunPersonas(storage, projectId, [personaId]).get('discovered')!.session!
  assert.ok(!session.bundle?.headers?.Authorization, 'refuted candidate never becomes a bearer')
})

type ReplayCall = { bearer: string | null; withCookieSession: boolean }

test('replay decoys share each candidate shape: an any-JWT decoder cannot confirm a JWT candidate', async () => {
  const idJwt = makeJwt({ sub: 'u1', nonce: 'n1' }, 'idone')
  const otherJwt = makeJwt({ sub: 'u1', nonce: 'n2' }, 'idtwo')
  const discovery = discoverLoginTokenCandidates({ a: idJwt, b: otherJwt })
  assert.equal(discovery.candidates.length, 2)
  const calls: ReplayCall[] = []
  // Unverified decoder: any well-formed JWT bearer answers 200 with its decoded claims.
  const verdict = await selectLoginToken(discovery, {
    hasCookieSession: false,
    probe: async (bearer, withCookieSession) => {
      calls.push({ bearer, withCookieSession })
      if (bearer && isJwtShaped(bearer)) {
        const claims = Buffer.from(bearer.split('.')[1]!, 'base64url').toString()
        return { status: 200, body: claims }
      }
      return { status: 401, body: 'denied' }
    },
  })
  assert.equal(verdict.verdict, 'ambiguous')
  assert.equal(verdict.token, null)
  assert.equal(calls[0]!.bearer, null)
  assert.ok(
    calls[1]!.bearer && isJwtShaped(calls[1]!.bearer),
    'decoy for a JWT candidate is JWT-shaped',
  )
  assert.ok(![idJwt, otherJwt].includes(calls[1]!.bearer!))
  assert.ok(
    calls.every(c => c.bearer !== idJwt && c.bearer !== otherJwt),
    'candidates never replay once the decoy diverges from anonymous',
  )
})

test('a baseline drifting across the candidate replay window never confirms a candidate', async () => {
  const discovery = discoverLoginTokenCandidates({ x: OPAQUE_A, y: OPAQUE_B })
  let call = 0
  // Public probe whose body ticks every two requests (e.g. a server clock): anon + first decoy agree.
  const verdict = await selectLoginToken(discovery, {
    hasCookieSession: false,
    probe: async () => ({ status: 200, body: `tick-${Math.floor(call++ / 2)}` }),
  })
  assert.equal(verdict.verdict, 'ambiguous')
  assert.equal(verdict.token, null)
  assert.match(verdict.reason, /drifted/)
})

test('a confirmed candidate is sandwiched between same-shape decoys that both match anonymous', async () => {
  const discovery = discoverLoginTokenCandidates({ x: OPAQUE_A, y: OPAQUE_B })
  const calls: Array<string | null> = []
  const verdict = await selectLoginToken(discovery, {
    hasCookieSession: false,
    probe: async bearer => {
      calls.push(bearer)
      return bearer === OPAQUE_B ? { status: 200, body: 'me' } : { status: 401, body: 'denied' }
    },
  })
  assert.equal(verdict.verdict, 'confirmed')
  assert.equal(verdict.token?.value, OPAQUE_B)
  const iB = calls.indexOf(OPAQUE_B)
  assert.equal(calls[0], null)
  for (const decoy of [calls[iB - 1], calls[iB + 1]]) {
    assert.ok(decoy && ![OPAQUE_A, OPAQUE_B].includes(decoy))
    assert.equal(decoy.length, OPAQUE_B.length, 'opaque decoy keeps the candidate length')
  }
  assert.equal(calls.length, iB + 2, 'confirmation stops after the closing decoy')
})

test('a lone UUID-shaped login field is replayed like any candidate and fails closed when replay cannot confirm it', async () => {
  const traceId = randomUUID()
  const discovery = discoverLoginTokenCandidates({ ok: true, traceId })
  assert.deepEqual(
    discovery.candidates.map(c => c.value),
    [traceId],
    'the trace id is the only credential-shaped value',
  )
  const calls: Array<string | null> = []
  const verdict = await selectLoginToken(discovery, {
    hasCookieSession: false,
    probe: async bearer => {
      calls.push(bearer)
      return { status: 200, body: 'public landing page' }
    },
  })
  assert.equal(verdict.verdict, 'ambiguous')
  assert.equal(verdict.token, null)
  assert.equal(calls[0], null, 'anonymous baseline first')
  assert.ok(calls[1] && calls[1] !== traceId, 'decoy precedes the candidate')
  assert.equal(calls[2], traceId)
})

test('a denial body that rotates a request id keeps the valid bearer: the status alone tells them apart', async () => {
  const discovery = discoverLoginTokenCandidates({ x: OPAQUE_A, y: OPAQUE_B })
  let n = 0
  const verdict = await selectLoginToken(discovery, {
    hasCookieSession: false,
    probe: async bearer => {
      n += 1
      return bearer === OPAQUE_B
        ? { status: 200, body: `{"me":"member","requestId":"req-${n}"}` }
        : { status: 401, body: `{"error":"denied","requestId":"req-${n}"}` }
    },
  })
  assert.equal(verdict.verdict, 'confirmed')
  assert.equal(verdict.token?.value, OPAQUE_B)
})

test('a 200 page that rotates only its nonce confirms the bearer that changes the page, and no other', async () => {
  const page = (who: string) => ({
    status: 200,
    body: `<script nonce="${randomUUID()}">boot()</script><p>${who}</p><!-- ${randomUUID()} -->`,
  })
  const select = (valid: string | null) =>
    selectLoginToken(discoverLoginTokenCandidates({ x: OPAQUE_A, y: OPAQUE_B }), {
      hasCookieSession: false,
      probe: async bearer => page(bearer !== null && bearer === valid ? 'member' : 'guest'),
    })
  assert.equal((await select(OPAQUE_B)).token?.value, OPAQUE_B)
  assert.equal((await select(null)).verdict, 'ambiguous')
})

test('a status that drifts across the candidate replay window never confirms a candidate', async () => {
  let call = 0
  const verdict = await selectLoginToken(discoverLoginTokenCandidates({ x: OPAQUE_A }), {
    hasCookieSession: false,
    // The target recovers right as the candidate is replayed: baseline and first decoy 503, then 200 for anyone.
    probe: async () => ({ status: call++ < 2 ? 503 : 200, body: 'public' }),
  })
  assert.equal(verdict.verdict, 'ambiguous')
  assert.match(verdict.reason, /drifted/)
})
