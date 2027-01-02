/** Request guards, response helpers, and listen/origin config for the local server (split from `scripts/serve.ts`). */
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { BrowserCaptureManager } from '../../src/server/boundary/auth/browser-session-auth.ts'
import type { GlobalKillSwitch } from '../../src/server/kill-switch.ts'
import { normalizeTenantId as normalizeKillSwitchTenantId } from '../../src/server/core/kill-switch/kill-switch-state.ts'
import type { Store } from '../../src/server/store.ts'
import { bootstrapParam, type ServerStarter } from './serve-local-session.ts'
import { runLinkTerms } from './serve-sign-in-links.ts'

const maxOpsBody = 64 * 1024
/** Exactly the page OpenRouter sends the browser back to: nothing else of the dashboard is served without a session. */
export const openRouterReturnPathRegex = /^\/openrouter\/return\/[0-9a-f-]{36}$/
export const receiptExportPathRegex = /^\/api\/runs\/([A-Za-z0-9_-]{1,128})\/receipts\/export$/
const validHostHeaderRegex = /^[a-z0-9.-]+(?::[0-9]{1,5})?$/i

/** Per-request state + server-scoped handles shared by the extracted route handlers. */
export interface ServeRouteContext {
  req: IncomingMessage
  res: ServerResponse
  path: URL
  method: string
  origin: string
  now: () => number
  killSwitch: GlobalKillSwitch
  storeHandle: Store | undefined
  captureManager: BrowserCaptureManager
}

function isHttpsForwardedRequest(req: IncomingMessage): boolean {
  const rawProto = req.headers['x-forwarded-proto']
  const firstProto = (Array.isArray(rawProto) ? rawProto[0] : (rawProto ?? ''))
    .split(',')[0]
    ?.trim()
    .toLowerCase()
  if (firstProto === 'https') return true
  const rawScheme = req.headers['x-forwarded-scheme']
  const firstScheme = (Array.isArray(rawScheme) ? rawScheme[0] : (rawScheme ?? ''))
    .split(',')[0]
    ?.trim()
    .toLowerCase()
  if (firstScheme === 'https') return true
  const rawForwarded = req.headers.forwarded
  const firstForwarded =
    (Array.isArray(rawForwarded) ? rawForwarded[0] : (rawForwarded ?? '')).split(',')[0] ?? ''
  return /(?:^|[;\s])proto\s*=\s*"?https"?(?:$|[;\s])/i.test(firstForwarded)
}

export function isTopLevelDocumentNavigation(req: IncomingMessage): boolean {
  const mode = (
    Array.isArray(req.headers['sec-fetch-mode'])
      ? req.headers['sec-fetch-mode'][0]
      : (req.headers['sec-fetch-mode'] ?? '')
  )
    .trim()
    .toLowerCase()
  const dest = (
    Array.isArray(req.headers['sec-fetch-dest'])
      ? req.headers['sec-fetch-dest'][0]
      : (req.headers['sec-fetch-dest'] ?? '')
  )
    .trim()
    .toLowerCase()
  return mode === 'navigate' && dest === 'document'
}

export function parseHttpsForwardedHost(
  req: IncomingMessage,
): { host: string; origin: string } | null {
  if (!isHttpsForwardedRequest(req)) return null
  const rawHost = (req.headers.host ?? '').trim().toLowerCase()
  if (!rawHost || !validHostHeaderRegex.test(rawHost)) return null
  const normalizedHost = rawHost.endsWith(':443') ? rawHost.slice(0, -4) : rawHost
  if (!normalizedHost) return null
  try {
    const parsed = new URL(`https://${normalizedHost}`)
    if (
      parsed.protocol !== 'https:' ||
      parsed.host !== normalizedHost ||
      isLoopbackOrigin(parsed.origin)
    )
      return null
    return { host: parsed.host, origin: parsed.origin }
  } catch {
    return null
  }
}

export function isLoopbackOrigin(originUrl: string): boolean {
  try {
    const host = new URL(originUrl).hostname.toLowerCase()
    return host === '127.0.0.1' || host === 'localhost' || host === '[::1]' || host === '::1'
  } catch {
    return false
  }
}

export function escapeHtml(value: string): string {
  return value.replace(
    /[&<>"']/g,
    ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch] ?? ch,
  )
}

export interface SignedOutPage {
  bootstrapActive: boolean
  startedBy: ServerStarter
  /** The run whose page was asked for (`runOfPath`): the link of the page's command opens it. */
  runId: string | null
  hostHint?: string
}

/** The run that a page of the dashboard is about. */
export function runOfPath(pathname: string): string | null {
  const run = /^\/runs\/([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})(?:\/|$)/i.exec(pathname)
  return run?.[1] ?? null
}

/** How the owner gets into a signed-out dashboard: the sentence above the token field, and the command below it. */
function signInHelp(options: SignedOutPage): { subtitle: string; before: string; command: string } {
  // `kovo login` mints a new link, whether or not the start token was used. A host that is not pinned yet (`hostHint`)
  // takes only the start token.
  if (options.startedBy === 'kovo-cli' && options.hostHint === undefined)
    return {
      subtitle:
        'To sign in, ask your coding agent for a Kovo sign-in link, or run the command below in a terminal and open the link it prints.',
      before: 'In a terminal, run:',
      command: options.runId === null ? 'kovo login' : `kovo login --run ${options.runId}`,
    }
  const before = 'Missed the terminal banner? Run:'
  return options.bootstrapActive
    ? {
        subtitle:
          'Paste the one-time setup token printed in your Kovo terminal to start a local owner session.',
        before,
        command: 'docker compose exec kovo cat /data/bootstrap',
      }
    : {
        subtitle:
          'The startup bootstrap token has already been consumed. Paste an active pairing token, or restart Kovo to generate a fresh one-time token.',
        before,
        command: 'docker compose restart kovo',
      }
}

function bootstrapNotice(options: SignedOutPage): string {
  const { subtitle, before, command } = signInHelp(options)
  const runNote =
    options.runId === null
      ? ''
      : `<p>The link to a scan ${runLinkTerms}. If yours no longer works, it was used or is too old.</p>`
  const hostNote = options.hostHint
    ? `<p class="hint">Signing in will pin <code>${escapeHtml(options.hostHint)}</code> as this Kovo instance's authorized HTTPS origin.</p>`
    : ''
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in to Kovo</title><link rel="icon" type="image/svg+xml" href="/favicon.svg"><style>
:root{color-scheme:light dark;font-family:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;--bg:#fbfbfa;--card:#fff;--line:#e4e4e7;--field-line:#d4d4d8;--fg:#18181b;--muted:#71717a;--sunk:#f4f4f5;--cta:#18181b;--cta-fg:#fff;--ring:rgba(47,95,223,.35);--ring-soft:rgba(47,95,223,.09);--shadow:0 8px 30px rgba(0,0,0,.06)}
@media(prefers-color-scheme:dark){:root{--bg:#141416;--card:#1c1c20;--line:#2e2e34;--field-line:#3a3a42;--fg:#f4f4f5;--muted:#a1a1aa;--sunk:#121215;--cta:#f4f4f5;--cta-fg:#141416;--ring:rgba(108,147,255,.45);--ring-soft:rgba(108,147,255,.14);--shadow:0 8px 30px rgba(0,0,0,.4)}}
*,*::before,*::after{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;grid-template-columns:minmax(0,460px);justify-content:center;align-content:center;padding:24px 16px;background:var(--bg);color:var(--fg)}
.card{min-width:0;width:100%;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:28px;box-shadow:var(--shadow)}
@media(max-width:420px){.card{padding:22px 18px}}
h1{margin:0 0 8px;font-size:20px;font-weight:600;color:var(--fg)}
p{margin:0 0 16px;font-size:14px;line-height:1.5;color:var(--muted)}
code{font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere}
form{display:flex;flex-direction:column;gap:12px;margin:16px 0}
input{width:100%;min-width:0;padding:10px 12px;font:16px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--fg);background:var(--card);border:1px solid var(--field-line);border-radius:8px}
input::placeholder{color:var(--muted);font-size:14px}
input:focus-visible{outline:none;border-color:transparent;box-shadow:0 0 0 1px var(--ring),0 0 0 3px var(--ring-soft)}
button{padding:10px 14px;font:inherit;font-size:14px;font-weight:600;border:0;border-radius:8px;background:var(--cta);color:var(--cta-fg);cursor:pointer}
button:focus-visible{outline:2px solid var(--ring);outline-offset:2px}
.hint{font-size:13px}
pre{margin:8px 0 0;padding:10px 12px;border-radius:8px;border:1px solid var(--line);background:var(--sunk);color:var(--fg);font:12px ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap;word-break:break-all}
</style></head><body><main class="card"><h1>Sign in to Kovo</h1>${runNote}<p>${subtitle}</p>${hostNote}<form method="GET" action="/"><input type="password" name="${bootstrapParam}" placeholder="Paste 64-character one-time token" autocomplete="off" spellcheck="false" autofocus required><button type="submit">Sign in</button></form><p class="hint">${before}</p><pre>${command}</pre></main></body></html>`
}

export function reject(res: ServerResponse, status: number, message: string) {
  res.writeHead(status, { 'content-type': 'text/plain; charset=utf-8' }).end(message)
}

export function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders: Record<string, string> = {},
) {
  res
    .writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      ...extraHeaders,
    })
    .end(JSON.stringify(body))
}

const TENANT_ID_RE = /^[A-Za-z0-9_.:-]{1,128}$/

export class BodyTooLargeError extends Error {
  constructor() {
    super('Request body is too large.')
    this.name = 'BodyTooLargeError'
  }
}

export function isBodyTooLargeError(err: unknown): boolean {
  if (err instanceof BodyTooLargeError) return true
  if (err && typeof err === 'object' && 'cause' in err) {
    return (err as { cause?: unknown }).cause instanceof BodyTooLargeError
  }
  return false
}

/**
 * Strict Fetch Metadata (`Sec-Fetch-Site`) control-plane guard:
 * - Mutating requests (`!readOnly`) only permit `same-origin` (or absent for non-browser callers,
 *   which are still bound by exact `Origin` equality). Loose `same-site` / `cross-site` / `none`
 *   are rejected to prevent sibling-subdomain CSRF.
 * - Read-only requests (`GET` / `HEAD`) permit `same-origin`, `none` (direct address-bar navigation),
 *   or absent header, and reject both `same-site` and `cross-site`.
 */
export function isAllowedSecFetchSite(
  rawHeader: string | string[] | undefined,
  readOnly: boolean,
): boolean {
  const first = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader
  if (first === undefined) return true
  const normalized = first.trim().toLowerCase()
  if (!normalized) return true
  if (!readOnly) return normalized === 'same-origin'
  return normalized === 'same-origin' || normalized === 'none'
}

/** Paths that answer with data or perform an operation, however the URL spells them; everything else is an HTML page. */
function isPagePath(pathname: string): boolean {
  let decoded: string
  try {
    decoded = decodeURIComponent(pathname)
  } catch {
    return false
  }
  const normalized = decoded.replace(/[\\/]+/g, '/').toLowerCase()
  return !['/api', '/_kovo', '/_serverfn'].some(
    prefix => normalized === prefix || normalized.startsWith(`${prefix}/`),
  )
}

/**
 * `isAllowedSecFetchSite`, plus one exception: a link on another site (Slack, email) may open a Kovo page. That is a
 * GET or HEAD that loads a whole browser tab; its response is never readable by the site that linked to it.
 */
export function isAllowedRequestSite(
  req: IncomingMessage,
  readOnly: boolean,
  pathname: string,
): boolean {
  if (isAllowedSecFetchSite(req.headers['sec-fetch-site'], readOnly)) return true
  return readOnly && isTopLevelDocumentNavigation(req) && isPagePath(pathname)
}

export function parseOptionalTenantId(
  raw: unknown,
): { ok: true; value: string | null } | { ok: false; error: string } {
  if (raw === undefined || raw === null) return { ok: true, value: null }
  if (typeof raw !== 'string') return { ok: false, error: 'tenantId must be a string.' }
  const trimmed = raw.trim()
  if (!trimmed) return { ok: true, value: null }
  if (!TENANT_ID_RE.test(trimmed)) {
    return { ok: false, error: 'Invalid tenantId format.' }
  }
  return { ok: true, value: trimmed }
}

/**
 * Kill-switch scope parser: same validation as `parseOptionalTenantId`, but the implicit `"default"` tenant maps to
 * the global scope (`null`) so HTTP trip/reset/status agree with `KillSwitch`. Kept separate so tenant-access checks
 * (e.g. receipt export) never lose their `"default"` assertion.
 */
export function parseKillSwitchTenantId(
  raw: unknown,
): { ok: true; value: string | null } | { ok: false; error: string } {
  const parsed = parseOptionalTenantId(raw)
  return parsed.ok ? { ok: true, value: normalizeKillSwitchTenantId(parsed.value) } : parsed
}

export function shouldReturnJsonAuthError(pathname: string): boolean {
  return (
    pathname.startsWith('/_kovo/auth/') ||
    pathname.startsWith('/_kovo/auth-capture') ||
    pathname.startsWith('/_kovo/qa/') ||
    pathname.startsWith('/api/') ||
    pathname.startsWith('/_serverFn/') ||
    receiptExportPathRegex.test(pathname)
  )
}

export async function readBoundedJsonBody(
  req: IncomingMessage,
  limitBytes = maxOpsBody,
): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = []
  let total = 0
  try {
    for await (const chunk of req) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
      total += buf.length
      if (total > limitBytes) {
        req.resume()
        throw new BodyTooLargeError()
      }
      chunks.push(buf)
    }
  } catch (err) {
    if (err instanceof BodyTooLargeError) throw err
    throw new Error('Failed to read request body.')
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim()
  if (!raw) return {}
  const parsed = JSON.parse(raw) as unknown
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Request body must be a JSON object.')
  }
  return parsed as Record<string, unknown>
}

export function rejectSession(res: ServerResponse, options: SignedOutPage) {
  res.writeHead(401, { 'content-type': 'text/html; charset=utf-8' }).end(bootstrapNotice(options))
}

export const mime: Record<string, string> = {
  js: 'text/javascript; charset=utf-8',
  css: 'text/css; charset=utf-8',
  woff2: 'font/woff2',
  svg: 'image/svg+xml',
  png: 'image/png',
}

export function allowedOrigins(
  port: number,
  publicOrigin?: string,
  hostPort?: number,
): Map<string, string> {
  const origins = new Map([
    [`127.0.0.1:${port}`, `http://127.0.0.1:${port}`],
    [`localhost:${port}`, `http://localhost:${port}`],
  ])
  if (
    hostPort !== undefined &&
    Number.isInteger(hostPort) &&
    hostPort >= 1 &&
    hostPort <= 65535 &&
    hostPort !== port
  ) {
    origins.set(`127.0.0.1:${hostPort}`, `http://127.0.0.1:${hostPort}`)
    origins.set(`localhost:${hostPort}`, `http://localhost:${hostPort}`)
  }
  // A deliberately configured local reverse proxy can present one additional origin.
  if (publicOrigin) {
    const proxy = new URL(publicOrigin)
    if (proxy.protocol !== 'https:' || proxy.origin !== publicOrigin) {
      throw new Error('KOVO_PUBLIC_ORIGIN must be a single HTTPS origin.')
    }
    origins.set(proxy.host.toLowerCase(), proxy.origin)
  }
  return origins
}

const allowedListenHosts = new Set(['127.0.0.1', '0.0.0.0', '::1', '::'])

export function resolveListenHost(rawHost: string | undefined): string {
  const host = rawHost?.trim() || '127.0.0.1'
  if (!allowedListenHosts.has(host)) {
    throw new Error('KOVO_LISTEN_HOST must be 127.0.0.1, 0.0.0.0, ::1, or ::.')
  }
  return host
}

export function parseOptionalPort(rawPort: string | undefined): number | undefined {
  const trimmed = rawPort?.trim()
  if (!trimmed) return undefined
  if (!/^\d{1,5}$/.test(trimmed)) {
    throw new Error('KOVO_PORT must be a TCP port between 1 and 65535.')
  }
  const parsed = Number(trimmed)
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
    throw new Error('KOVO_PORT must be a TCP port between 1 and 65535.')
  }
  return parsed
}
