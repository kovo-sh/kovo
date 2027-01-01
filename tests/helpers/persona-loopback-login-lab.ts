/**
 * Shared plaintext loopback login lab for `browser_session` login tests: a `http://127.0.0.1:<port>` form-login app,
 * a local-lab project + persona allowlisting exactly that origin, and an absolute-form request through the
 * form-login egress proxy (what Chromium sends for `http:` URLs).
 */
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import type { PersonaLoginConfig } from '../../src/domain.ts'
import { createProjectPersona } from '../../src/server/boundary/custody/vault.ts'
import { Store } from '../../src/server/store.ts'
import { storeLegacyLabScope } from './legacy-lab-scope.ts'

const LOGIN_PAGE = `<!doctype html><html><body>
<form method="post" action="/login">
  <input name="username" autocomplete="username">
  <input name="password" type="password">
  <button type="submit">Go</button>
</form></body></html>`

/** `onLoginPost` observes every form-login `POST /login` the real server receives (login counting). */
export async function loopbackLoginApp(
  t: TestContext,
  onLoginPost: () => void = () => {},
): Promise<string> {
  const server = createServer((req, res) => {
    if (req.method === 'POST' && req.url === '/login') {
      onLoginPost()
      let body = ''
      req.on('data', chunk => (body += chunk))
      req.on('end', () => {
        const fields = new URLSearchParams(body)
        if (
          fields.get('username') === 'alice@lab.test' &&
          fields.get('password') === 'loopback-pass-1'
        ) {
          res.writeHead(303, {
            location: '/home',
            'set-cookie': 'sid=loopback_session_0123456789abcdef; Path=/',
          })
        } else res.writeHead(303, { location: '/login' })
        res.end()
      })
      return
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
    res.end(req.url === '/home' ? '<!doctype html><p>signed in</p>' : LOGIN_PAGE)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.closeAllConnections())
  t.after(() => server.close())
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

export function loopbackLoginProject(t: TestContext, origin: string) {
  const priorLocalLab = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  t.after(() => {
    if (priorLocalLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = priorLocalLab
  })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-browser-login-loopback-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Loopback browser login',
    seeds: ['http://app:3000'],
    environment: 'local-lab',
  })
  storeLegacyLabScope(storage, projectId, origin)
  const loginConfig: PersonaLoginConfig = {
    adapter: 'browser_session',
    email: 'alice@lab.test',
    loginUrl: `${origin}/login`,
  }
  const persona = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'loopback_user',
    roleLabel: 'User A',
    originAllowlist: [origin],
    authKind: 'login',
    loginConfig,
    secret: 'loopback-pass-1',
    canaryMarkers: [],
  })
  return { storage, projectId, personaId: persona.id }
}

export type ProxyConfig = { server: string; username: string; password: string }

/** One absolute-form HTTP request (a `POST` when it has a `form`) through the form-login egress proxy, as Chromium sends it. */
export async function viaProxy(
  proxy: ProxyConfig,
  target: string,
  form?: URLSearchParams,
): Promise<{ status: number; headers: Record<string, string>; body: string }> {
  const proxyUrl = new URL(proxy.server)
  const auth = Buffer.from(`${proxy.username}:${proxy.password}`).toString('base64')
  return await new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: proxyUrl.hostname,
        port: Number(proxyUrl.port),
        method: form ? 'POST' : 'GET',
        path: target,
        headers: {
          host: new URL(target).host,
          'proxy-authorization': `Basic ${auth}`,
          ...(form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
        },
      },
      res => {
        let body = ''
        res.setEncoding('utf8')
        res.on('data', chunk => (body += chunk))
        res.on('end', () => {
          const headers: Record<string, string> = {}
          for (const [k, v] of Object.entries(res.headers))
            if (typeof v === 'string') headers[k] = v
          resolve({ status: res.statusCode ?? 0, headers, body })
        })
      },
    )
    req.on('error', reject)
    req.end(form?.toString())
  })
}
