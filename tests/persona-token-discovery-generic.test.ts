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
  confirmLoginToken,
  discoverLoginTokenCandidates,
} from '../src/server/boundary/auth/persona-token-discovery.ts'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'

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
  const verdict = await confirmLoginToken(discovery, { hasCookieSession: false, probe: null })
  assert.equal(verdict.token, null)
})

test('ambiguous candidates without a replay probe stay unconfirmed', async () => {
  const discovery = discoverLoginTokenCandidates({ x: OPAQUE_A, y: OPAQUE_B })
  const verdict = await confirmLoginToken(discovery, { hasCookieSession: false, probe: null })
  assert.equal(verdict.verdict, 'ambiguous')
})

test('JSON login mints a bearer from a non-standard nested JWT path without replay', async t => {
  const exp = Math.floor(Date.now() / 1000) + 3600
  const jwt = makeJwt({ sub: 'u1', exp }, 'nested')
  const { storage, projectId, personaId } = setup(t, {})
  const requests: string[] = []
  const manager = new PersonaAuthManager({
    fetchImpl: async input => {
      requests.push(urlOf(input))
      return Response.json({ result: { grant: { credential: jwt } }, user: { id: 42 } })
    },
  })
  t.after(() => manager.stopAll())
  const res = await manager.authenticatePersona(storage, projectId, personaId)
  assert.equal(res.headerType, 'bearer')
  assert.equal(
    resolveRunPersonas(storage, projectId, [personaId]).get('discovered')!.session!.value,
    jwt,
  )
  assert.deepEqual(requests, [`${APP}/rpc/login`], 'an unambiguous JWT needs no replay')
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
  const res = await manager.authenticatePersona(storage, projectId, personaId)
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
  await assert.rejects(manager.authenticatePersona(storage, projectId, personaId), /tokenJsonPath/)
})

function cookieLogin(body: unknown): Response {
  const headers = new Headers({ 'content-type': 'application/json' })
  headers.append('set-cookie', 'sid=cookie_session_value_77ab; Path=/; HttpOnly')
  return new Response(JSON.stringify(body), { status: 200, headers })
}

test('a lone opaque token beside a cookie session is kept as a dual bearer + scoped cookie bundle', async t => {
  const { storage, projectId, personaId } = setup(t, { verifyPath: '/rpc/me' })
  const probes: Array<{ auth: string | null; cookie: string | null }> = []
  const manager = new PersonaAuthManager({
    fetchImpl: async (input, init) => {
      if (urlOf(input).endsWith('/rpc/login')) return cookieLogin({ data: { k: OPAQUE_A } })
      const headers = new Headers(init?.headers)
      probes.push({ auth: headers.get('authorization'), cookie: headers.get('cookie') })
      return Response.json({ me: 'member' })
    },
  })
  t.after(() => manager.stopAll())
  const res = await manager.authenticatePersona(storage, projectId, personaId)
  assert.equal(res.headerType, 'bearer')
  const session = resolveRunPersonas(storage, projectId, [personaId]).get('discovered')!.session!
  assert.equal(session.value, OPAQUE_A)
  assert.ok(session.bundle?.cookies?.some(c => c.name === 'sid'))
  assert.deepEqual(probes, [
    { auth: null, cookie: 'sid=cookie_session_value_77ab' },
    { auth: `Bearer ${OPAQUE_A}`, cookie: 'sid=cookie_session_value_77ab' },
  ])
})

test('a lone opaque value that breaks the cookie session on replay is refuted; the cookie session stands', async t => {
  const { storage, projectId, personaId } = setup(t, { verifyPath: '/rpc/me' })
  const manager = new PersonaAuthManager({
    fetchImpl: async (input, init) => {
      if (urlOf(input).endsWith('/rpc/login')) return cookieLogin({ user: { ref: OPAQUE_B } })
      const auth = new Headers(init?.headers).get('authorization')
      return auth
        ? new Response('invalid bearer', { status: 401 })
        : Response.json({ me: 'member' })
    },
  })
  t.after(() => manager.stopAll())
  const res = await manager.authenticatePersona(storage, projectId, personaId)
  assert.equal(res.headerType, 'cookie')
  const session = resolveRunPersonas(storage, projectId, [personaId]).get('discovered')!.session!
  assert.ok(!session.bundle?.headers?.Authorization, 'refuted candidate never becomes a bearer')
})
