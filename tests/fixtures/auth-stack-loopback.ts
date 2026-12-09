import { once } from 'node:events'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'

export type AuthStack =
  | { kind: 'nextauth'; encoding: 'json' | 'form' }
  | { kind: 'sanctum' }
  | { kind: 'django'; csrfSource: 'content-first' | 'name-first' | 'cookie' }
  | { kind: 'dual'; bearerSource: 'access_token' | 'token' | 'authorization' }

export const AUTH_STACK_EMAIL = 'member@auth-stack.example'
export const AUTH_STACK_PASSWORD = 'fixture-password+&'
const SESSION_ID = 'fixture_session_9bd5ec52'
const CSRF_TOKEN = 'fixture_token_f7b278ce'
const XSRF_TOKEN = 'fixture/token+value=='
const XSRF_COOKIE = encodeURIComponent(XSRF_TOKEN)
const ACCESS_TOKEN = 'fixture_access_token_c8773ca1'
const ROTATED_ACCESS_TOKEN = 'fixture_access_token_d71714ae'
const REFRESH_TOKEN = 'fixture_refresh_token_ec0f5364'

function sendJson(res: ServerResponse, status: number, body: Record<string, unknown>): void {
  res.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(body))
}

function cookieValue(req: IncomingMessage, name: string): string | undefined {
  return req.headers.cookie
    ?.split(';')
    .map(pair => pair.trim())
    .find(pair => pair.startsWith(`${name}=`))
    ?.slice(name.length + 1)
}

async function readFields(
  req: IncomingMessage,
  formEncoded: boolean,
): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = []
  for await (const chunk of req) chunks.push(chunk as Buffer)
  const body = Buffer.concat(chunks).toString('utf8')
  return formEncoded
    ? Object.fromEntries(new URLSearchParams(body))
    : (JSON.parse(body) as Record<string, unknown>)
}

export async function startAuthStack(stack: AuthStack) {
  const csrfPath =
    stack.kind === 'nextauth'
      ? '/api/auth/csrf'
      : stack.kind === 'sanctum'
        ? '/sanctum/csrf-cookie'
        : stack.kind === 'django'
          ? '/accounts/login/'
          : undefined
  const loginPath =
    stack.kind === 'nextauth' ? '/api/auth/callback/credentials' : '/accounts/login/'
  const formEncoded = stack.kind === 'nextauth' && stack.encoding === 'form'
  const contentType = formEncoded ? 'application/x-www-form-urlencoded' : 'application/json'
  const refreshPath =
    stack.kind === 'dual' && stack.bearerSource === 'access_token' ? '/refresh' : undefined
  let activeToken = ACCESS_TOKEN

  const handler = async (req: IncomingMessage, res: ServerResponse) => {
    const { method, url, headers } = req
    if (method === 'GET' && url === csrfPath) {
      if (stack.kind === 'nextauth') {
        res.setHeader('Set-Cookie', `next-auth.csrf-token=${CSRF_TOKEN}; Path=/; HttpOnly`)
        return sendJson(res, 200, { csrfToken: CSRF_TOKEN })
      }
      if (stack.kind === 'sanctum') {
        const cookies = [
          `XSRF-TOKEN=${XSRF_COOKIE}; Path=/`,
          'csrf_session=fixture_seed_session; Path=/; HttpOnly',
        ]
        return res.writeHead(204, { 'Set-Cookie': cookies }).end()
      }
      if (stack.kind === 'django') {
        // The HTML token models the masked token, which Django accepts alongside the unmasked cookie.
        const cookieToken =
          stack.csrfSource === 'cookie' ? CSRF_TOKEN : 'fixture_csrf_cookie_secret'
        const meta =
          stack.csrfSource === 'content-first'
            ? `<meta content="${CSRF_TOKEN}" name="csrf-token">`
            : stack.csrfSource === 'name-first'
              ? `<meta name='csrf-token' content='${CSRF_TOKEN}'>`
              : ''
        return res
          .writeHead(200, {
            'Content-Type': 'text/html',
            'Set-Cookie': `csrftoken=${cookieToken}; Path=/`,
          })
          .end(meta)
      }
    }

    if (method === 'POST' && url === loginPath) {
      if (headers['content-type']?.split(';', 1)[0] !== contentType) return res.writeHead(415).end()
      const fields = await readFields(req, formEncoded)
      if (
        stack.kind === 'nextauth' &&
        (fields.csrfToken !== CSRF_TOKEN ||
          fields.json !== (formEncoded ? 'true' : true) ||
          cookieValue(req, 'next-auth.csrf-token') !== CSRF_TOKEN)
      )
        return res.writeHead(302, { Location: '/api/auth/signin?csrf=true' }).end()
      if (
        stack.kind === 'sanctum' &&
        (headers['x-xsrf-token'] !== XSRF_TOKEN ||
          cookieValue(req, 'XSRF-TOKEN') !== XSRF_COOKIE ||
          cookieValue(req, 'csrf_session') !== 'fixture_seed_session')
      )
        return res.writeHead(419).end()
      if (
        stack.kind === 'django' &&
        (headers['x-csrftoken'] !== CSRF_TOKEN ||
          !cookieValue(req, 'csrftoken') ||
          URL.parse(headers.referer ?? '')?.origin !== origin)
      )
        return res.writeHead(403).end()
      if (fields.email !== AUTH_STACK_EMAIL || fields.password !== AUTH_STACK_PASSWORD)
        return res.writeHead(401).end()

      res.setHeader('Set-Cookie', `sessionid=${SESSION_ID}; Path=/; HttpOnly; SameSite=Lax`)
      if (stack.kind !== 'dual') return sendJson(res, 200, { ok: true })
      if (stack.bearerSource === 'authorization') {
        res.setHeader('Authorization', `Bearer ${activeToken}`)
        return sendJson(res, 200, { ok: true })
      }
      return sendJson(res, 200, {
        [stack.bearerSource]: activeToken,
        ...(refreshPath ? { refresh_token: REFRESH_TOKEN } : {}),
      })
    }

    if (method === 'GET' && url === '/me') {
      const cookieMatches = cookieValue(req, 'sessionid') === SESSION_ID
      const tokenMatches = headers.authorization === `Bearer ${activeToken}`
      return res
        .writeHead(cookieMatches && (stack.kind !== 'dual' || tokenMatches) ? 200 : 401)
        .end()
    }

    if (refreshPath && method === 'POST' && url === refreshPath) {
      const fields = await readFields(req, false)
      if (fields.refresh_token !== REFRESH_TOKEN) return res.writeHead(401).end()
      activeToken = ROTATED_ACCESS_TOKEN
      return sendJson(res, 200, { access_token: activeToken })
    }
    return res.writeHead(404).end()
  }

  const server = createServer((req, res) => {
    void handler(req, res).catch(() => res.writeHead(400).end())
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return {
    origin,
    loginUrl: origin + loginPath,
    csrfPrefetchUrl: csrfPath ? origin + csrfPath : undefined,
    refreshUrl: refreshPath ? origin + refreshPath : undefined,
    contentType,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close(error => (error ? reject(error) : resolve()))
        server.closeAllConnections()
      }),
  }
}
