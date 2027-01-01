// Minimal zero-dependency HTTP router: path params, query strings, bounded body reads and JSON replies.
import type { IncomingMessage, RequestListener, ServerResponse } from 'node:http'

export interface Ctx {
  res: ServerResponse
  params: Record<string, string>
  headers: Record<string, string | undefined>
  bodyText: string
}

type Handler = (ctx: Ctx) => void

const BODY_LIMIT = 64 * 1024

const splitPath = (path: string): string[] => path.split('/').filter(s => s.length > 0)

function matchSegments(pattern: string[], actual: string[]): Record<string, string> | null {
  if (pattern.length !== actual.length) return null
  const params: Record<string, string> = {}
  for (const [i, part] of pattern.entries()) {
    if (part.startsWith(':')) params[part.slice(1)] = decodeURIComponent(actual[i]!)
    else if (part !== actual[i]) return null
  }
  return params
}

export class Router {
  private readonly routes: { method: string; path: string[]; handler: Handler }[] = []

  get(path: string, handler: Handler): void {
    this.routes.push({ method: 'GET', path: splitPath(path), handler })
  }

  post(path: string, handler: Handler): void {
    this.routes.push({ method: 'POST', path: splitPath(path), handler })
  }

  patch(path: string, handler: Handler): void {
    this.routes.push({ method: 'PATCH', path: splitPath(path), handler })
  }

  match(method: string, path: string): { handler: Handler; params: Record<string, string> } | null {
    const segments = splitPath(path)
    for (const route of this.routes) {
      const params = route.method === method ? matchSegments(route.path, segments) : null
      if (params) return { handler: route.handler, params }
    }
    return null
  }
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  let size = 0
  for await (const chunk of req) {
    size += (chunk as Buffer).length
    if (size > BODY_LIMIT) throw new Error('body_limit_exceeded')
    chunks.push(chunk as Buffer)
  }
  return Buffer.concat(chunks).toString('utf8')
}

/** The node:http request handler that serves `router`. */
export function requestListener(router: Router): RequestListener {
  return (req, res) => {
    void (async () => {
      try {
        const { pathname } = new URL(req.url ?? '/', 'http://localhost')
        const match = router.match(req.method ?? 'GET', pathname)
        const bodyText = await readBody(req)
        if (match) {
          const headers = req.headers as Record<string, string | undefined>
          match.handler({ res, params: match.params, headers, bodyText })
        } else if (req.method === 'OPTIONS') {
          res.writeHead(204).end()
        } else {
          sendJson(res, 404, { error: 'not_found', path: pathname })
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err)
        if (res.headersSent) res.end()
        else sendJson(res, message === 'body_limit_exceeded' ? 413 : 500, { error: message })
      }
    })()
  }
}

export function sendJson(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  })
  res.end(JSON.stringify(value))
}

export function jsonBody(ctx: Ctx): Record<string, unknown> {
  if (!ctx.bodyText) return {}
  try {
    return (JSON.parse(ctx.bodyText) as Record<string, unknown> | null) ?? {}
  } catch {
    return {}
  }
}
