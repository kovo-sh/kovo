/**
 * JSON persona login must carry a `User-Agent` on every credential request: some JSON auth endpoints answer
 * 400 when it is absent. A loopback server enforces that, and an operator-configured `User-Agent` (any case)
 * must ride through unchanged and un-duplicated across the CSRF pre-fetch, login, replay probe and refresh.
 */
import { ok } from '../src/server/core/fx/result.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { request, createServer } from 'node:http'
import type { IncomingHttpHeaders, Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { LoginHeaderRefError } from '../src/server/boundary/custody/vault-login-headers.ts'
import { jsonLoginStrategy } from '../src/server/boundary/auth/persona-auth-json.ts'
import type {
  PersonaAuthStrategyDeps,
  ValidatedCredentialTarget,
} from '../src/server/boundary/auth/persona-auth-types.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { PersonaLoginConfig } from '../src/domain.ts'
import { globalKillSwitch } from '../src/server/kill-switch.ts'
import { succeeded } from './helpers/sign-in-result.ts'

interface SeenRequest {
  readonly path: string
  readonly rawHeaders: readonly string[]
  readonly headers: IncomingHttpHeaders
}

const seen: SeenRequest[] = []
let server: Server
let origin = ''

function jwt(payload: Record<string, unknown>): string {
  const enc = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
  return `${enc({ alg: 'none' })}.${enc(payload)}.sig`
}

const issued = new Set<string>()

before(async () => {
  server = createServer((req, res) => {
    seen.push({ path: req.url ?? '', rawHeaders: req.rawHeaders, headers: req.headers })
    req.resume()
    req.on('end', () => {
      if (!req.headers['user-agent']) {
        res.writeHead(400, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ error: 'User-Agent header required' }))
        return
      }
      if (req.url === '/api/csrf') {
        res.writeHead(200, { 'content-type': 'application/json', 'x-csrf-token': 'csrf-1' })
        res.end('{}')
        return
      }
      if (req.method === 'GET') {
        // Token replay probe: only an issued bearer reaches the authenticated view.
        const bearer = (req.headers.authorization ?? '').replace(/^Bearer /, '')
        const ok = issued.has(bearer)
        res.writeHead(ok ? 200 : 401, { 'content-type': 'application/json' })
        res.end(ok ? '{"id":"u"}' : '{}')
        return
      }
      const exp = Math.floor(Date.now() / 1000) + 3_600
      const token = jwt({ sub: 'u', exp })
      issued.add(token)
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ access_token: token, refresh_token: 'r-1' }))
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})

after(async () => {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
})

/** Raw `node:http` transport: unlike `fetch`, it adds no implicit `User-Agent`, so the strategy must send one. */
function loopbackFetch(url: string, init: RequestInit): Promise<Response> {
  const headers = { ...(init.headers as Record<string, string> | undefined) }
  const body = typeof init.body === 'string' ? init.body : undefined
  return new Promise((resolve, reject) => {
    const req = request(url, { method: init.method ?? 'GET', headers }, res => {
      const chunks: Buffer[] = []
      res.on('data', (chunk: Buffer) => chunks.push(chunk))
      res.on('end', () =>
        resolve(
          new Response(Buffer.concat(chunks), {
            status: res.statusCode ?? 500,
            headers: Object.entries(res.headers).flatMap(([name, value]) =>
              value === undefined ? [] : [[name, String(value)] as [string, string]],
            ),
          }),
        ),
      )
      res.on('error', reject)
    })
    req.on('error', reject)
    req.end(body)
  })
}

function loopbackDeps(): PersonaAuthStrategyDeps {
  return {
    killSwitch: globalKillSwitch,
    timeoutMs: 4_000,
    signInTimers: {
      schedule: () => {
        throw new Error('sign-in timers not used')
      },
    },
    resolveHost: async () => ['127.0.0.1'],
    launchBrowser: async () => {
      throw new Error('browser not used')
    },
    launchBrowserSession: undefined,
    beginWrites: () => () => undefined,
    mfaAbortMessage: email => `mfa:${email}`,
    assertCredentialTarget: async rawUrl =>
      ok({
        url: new URL(rawUrl),
        addresses: ['127.0.0.1'],
        exactAllowlisted: true,
      } as ValidatedCredentialTarget),
    credentialFetch: async (url, init) => ok(await loopbackFetch(url, init)),
    finishSession: (_sessionPath, session) => session,
    browserHostSafety: async () => ok({ safe: true, addresses: [] }),
    createFormLoopbackProxy: async () => {
      throw new Error('proxy not used')
    },
    resolveBrowserRefresherHostInputs: () => {
      throw new Error('refresher inputs not used')
    },
  }
}

function persona(): ResolvedPersona {
  return {
    id: 'p-ua',
    handle: 'ua',
    originAllowlist: [origin],
  } as unknown as ResolvedPersona
}

function userAgentValues(req: SeenRequest): string[] {
  const values: string[] = []
  for (let i = 0; i < req.rawHeaders.length; i += 2) {
    if (req.rawHeaders[i]!.toLowerCase() === 'user-agent') values.push(req.rawHeaders[i + 1]!)
  }
  return values
}

async function login(config: Record<string, unknown>) {
  return succeeded(
    await jsonLoginStrategy(
      loopbackDeps(),
      persona(),
      { adapter: 'json', ...config } as unknown as PersonaLoginConfig,
      'u@ua.example',
      'pw-ua',
      origin,
      'https_only',
      undefined,
      null,
      false,
    ),
  )
}

test('loopback server rejects a credential request that carries no User-Agent', async () => {
  seen.length = 0
  const res = await loopbackFetch(`${origin}/api/auth/login`, { method: 'POST', body: '{}' })
  assert.equal(res.status, 400)
  assert.deepEqual(userAgentValues(seen[0]!), [])
})

test('JSON login sends a default User-Agent on the CSRF pre-fetch, login and replay probe', async () => {
  seen.length = 0
  const result = await login({ csrfPrefetchUrl: `${origin}/api/csrf`, verifyPath: '/api/me' })
  assert.equal(result.adapterUsed, 'json')
  assert.equal(result.headerType, 'bearer')
  const paths = seen.map(req => req.path)
  assert.ok(paths.includes('/api/csrf'), `paths: ${paths.join(',')}`)
  assert.ok(paths.includes('/api/auth/login'), `paths: ${paths.join(',')}`)
  for (const req of seen) {
    const values = userAgentValues(req)
    assert.equal(values.length, 1, `${req.path} User-Agent count`)
    assert.ok(values[0]!.trim().length > 0, `${req.path} User-Agent is empty`)
  }
})

test('a configured User-Agent (any case) is preserved once on login and refresh', async () => {
  seen.length = 0
  const custom = 'Operator-QA/7.2'
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-ua-'))
  try {
    const result = succeeded(
      await jsonLoginStrategy(
        loopbackDeps(),
        { ...persona(), sessionPath: join(dir, 'session.json') } as unknown as ResolvedPersona,
        {
          adapter: 'json',
          refreshUrl: `${origin}/api/auth/refresh`,
          headers: { 'USER-AGENT': custom },
        } as unknown as PersonaLoginConfig,
        'u@ua.example',
        'pw-ua',
        origin,
        'https_only',
        undefined,
        null,
        true,
        'run-ua',
      ),
    )
    assert.equal(typeof result.refresh, 'function')
    succeeded(await result.refresh!())
    const refresh = seen.find(req => req.path === '/api/auth/refresh')
    assert.ok(refresh, 'refresh request reached the loopback server')
    for (const req of seen) assert.deepEqual(userAgentValues(req), [custom], req.path)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

function loginRequestSeen(): SeenRequest {
  const req = seen.find(entry => entry.path === '/api/auth/login')
  assert.ok(req, 'login request reached the loopback server')
  return req
}

test('configured login headers ride the JSON login request only, over the transport defaults', async () => {
  seen.length = 0
  await login({
    csrfPrefetchUrl: `${origin}/api/csrf`,
    verifyPath: '/api/me',
    headers: {
      'X-Client-Key': 'public-key-1',
      accept: 'application/vnd.lab+json',
      'x-CSRF-token': 'stale',
      'user-agent': '',
    },
  })
  const req = loginRequestSeen()
  assert.equal(req.headers['x-client-key'], 'public-key-1')
  assert.equal(req.headers.accept, 'application/vnd.lab+json')
  assert.equal(req.headers['content-type'], 'application/json')
  assert.equal(req.headers.origin, origin)
  assert.equal(req.headers['x-csrf-token'], 'csrf-1')
  const [userAgent, ...duplicates] = userAgentValues(req)
  assert.ok(userAgent, 'a blank configured User-Agent falls back to the default')
  assert.deepEqual(duplicates, [])
  for (const other of seen.filter(entry => entry !== req))
    assert.equal(other.headers['x-client-key'], undefined, other.path)
})

test('login Content-Type names the real body encoding', async () => {
  const form = 'application/x-www-form-urlencoded; charset=utf-8'
  for (const [configured, sent] of [
    [form, form],
    ['multipart/form-data', 'application/json'],
  ]) {
    seen.length = 0
    await login({ headers: { 'content-type': configured } })
    assert.equal(loginRequestSeen().headers['content-type'], sent)
  }
})

test('a capture slot in a login header fails closed before any request is sent', async () => {
  seen.length = 0
  await assert.rejects(
    login({
      csrfPrefetchUrl: `${origin}/api/csrf`,
      headers: { 'X-Workspace': '$ref(capture:workspace_id)' },
    }),
    (err: unknown) =>
      err instanceof LoginHeaderRefError &&
      err.code === 'capture_ref_in_login_request' &&
      err.header === 'X-Workspace',
  )
  assert.deepEqual(seen, [])
})
