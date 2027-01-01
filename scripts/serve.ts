import { createReadStream, statSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import { join, resolve } from 'node:path'
import { Readable, Transform } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { isOk } from '../src/server/core/fx/result.ts'
import type { AppRuntime } from '../src/server/app-runtime.ts'
import { BrowserCaptureManager } from '../src/server/boundary/auth/browser-session-auth.ts'
import { configureGlobalKillSwitch } from '../src/server/kill-switch.ts'
import type { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { isQaAnomaliesEnabled, recordQaAnomaly } from '../src/server/qa-anomalies.ts'
import { runInRequestScope } from '../src/server/app/action-context.ts'
import { accessDenial, requestOperation } from '../src/server/app/rbac.ts'
import { readRequestPath } from '../src/server/app/request-path.ts'
import { openTeamRequest, teamRequestActor, type TeamAuthOptions } from '../src/server/app/rpc/pro-license-team.ts'
import { store } from '../src/server/store.ts'
import type { Store } from '../src/server/store.ts'
import {
  bootstrapParam, formatBootstrapBanner, isBootstrapAuthorized, isSessionAuthorized,
  readOrCreateBootstrapSecret, readOrCreateSessionToken, readPinnedOrigin, rotateSessionToken, serverStarter, sessionCookie,
  writePinnedOrigin,
} from './lib/serve-local-session.ts'
import {
  allowedOrigins, BodyTooLargeError, isAllowedRequestSite, isAllowedSecFetchSite, isBodyTooLargeError, isLoopbackOrigin,
  isTopLevelDocumentNavigation, mime, openRouterReturnPathRegex, parseHttpsForwardedHost, parseOptionalPort,
  readBoundedJsonBody, receiptExportPathRegex, reject, rejectSession, resolveListenHost, runOfPath, sendJson,
  shouldReturnJsonAuthError, type ServeRouteContext,
} from './lib/serve-http-guards.ts'
import { handleKillSwitchRequest, handleQaAnomaliesRequest, handleReceiptExportRequest } from './lib/serve-ops-routes.ts'
import { handleAuthCaptureActionRequest, handleAuthCaptureStartRequest } from './lib/serve-auth-capture-routes.ts'
import { admitTeamRequest, teamAdmitsWithoutLocalSession } from './lib/serve-team-auth.ts'
import { hardenHostProcess } from './lib/serve-host-hardening.ts'
import { serverListens } from '../src/server/storage/store-before-migration.ts'
import { resolveRunEventsTenant } from './lib/serve-run-events-tenant.ts'
import { openWithoutToken, refuseSpentLink, sendBootstrapHandoff } from './lib/serve-bootstrap-hop.ts'
import { signInLinkLifetimeMs, signInLinkPurpose, SignInLinks, type SignInLinkPurpose } from './lib/serve-sign-in-links.ts'
import { parseDockerEngineEndpoint, sendServeHealth } from './lib/serve-docker-health.ts'
import {
  consumeServeBootstrap, formatServePaths, prepareServeState, resolveServeStatePaths, writeServeBootstrapUrl,
} from './lib/serve-paths.ts'

export {
  consumeBootstrapSecret, formatBootstrapBanner, isBootstrapAuthorized, isSessionAuthorized, readOrCreateBootstrapSecret,
  readOrCreateSessionToken, readPinnedOrigin, rotateSessionToken, sessionCookie, writePinnedOrigin,
} from './lib/serve-local-session.ts'
export { isAllowedSecFetchSite } from './lib/serve-http-guards.ts'
export { assertObjectPrototypeIntegrity, hardenHostProcess, type HostHardeningStatus } from './lib/serve-host-hardening.ts'

const maxBody = 8 * 1024 * 1024
const maxOpenDeviceLinks = 10
const pairingLinkPath = '/_kovo/auth/pairing-link'
const rotateSessionPath = '/_kovo/auth/rotate-session'
const authStatusPath = '/_kovo/auth/status'
const authCaptureStartPath = '/_kovo/auth-capture/start'
const authCaptureActionRegex = /^\/_kovo\/auth-capture\/([A-Za-z0-9_-]{6,128})\/(stream|input|complete|cancel)$/
const qaAnomaliesPath = '/_kovo/qa/anomalies'
const killSwitchPath = '/api/ops/kill-switch'
const bootstrapReminderThrottleMs = 30_000
const bootstrapRateWindowMs = 60_000
const maxFailedBootstrapAttempts = 20

export interface LocalApp {
  fetch(request: Request): Promise<Response> | Response
}

export interface LocalSessionOptions {
  app: LocalApp
  /** Owner-only data directory that holds `local-session` and the per-start `bootstrap` secret. */
  directory: string
  port: number
  /** Optional host-mapped external loopback port (e.g. `KOVO_PORT` in Docker Compose). */
  hostPort?: number
  /** Additional HTTPS origin presented by a deliberately configured local reverse proxy. */
  publicOrigin?: string
  /** Optional clock override for deterministic expiration tests. */
  now?: () => number
  /** Option 2 M2: optional shared AppRuntime composition root. */
  runtime?: AppRuntime
  /** v7 M4: kill-switch instance exposed at `/api/ops/kill-switch` (defaults to `AppRuntime.killSwitch`). */
  killSwitch?: GlobalKillSwitch
  /** v7 M4: optional Store handle for `/api/runs/:runId/receipts/export` and ops audit logging. */
  store?: Store
  /** Option 4: optional browser capture manager for `/_kovo/auth-capture/*` interactive login capture. */
  captureManager?: BrowserCaptureManager
  /** Optional request body byte limit override for proxied app requests (defaults to 8 MiB). */
  maxBodyBytes?: number
  /** Optional callback invoked (throttled) when an unauthenticated visit arrives before bootstrap is consumed. */
  onBootstrapRemind?: (origin: string) => void
  /** Kovo Pro sign-in: license signing keys, GitHub base URLs and clock (tests replace them). */
  teamAuth?: TeamAuthOptions
}

export interface KovoLocalServer {
  server: Server
  token: string
  bootstrapSecret: string
  bootstrapUrl(origin: string): string
  runtime?: AppRuntime
}

/**
 * Build the production local server. Session issuance requires either an existing owner session
 * cookie or a single-use bootstrap secret that is only available to the owner (terminal URL or a
 * mode-0600 file); in a Kovo Pro team workspace, a member's GitHub sign-in also opens one. The application handler is
 * never invoked for an unauthenticated document, except the page an OpenRouter sign-in returns to.
 */
export function createKovoLocalServer(options: LocalSessionOptions): KovoLocalServer {
  const { app, directory, port } = options
  const servePaths = resolveServeStatePaths(process.env, directory)
  const dockerEngine = parseDockerEngineEndpoint(process.env.DOCKER_HOST)
  const startedBy = serverStarter(process.env)
  const origins = allowedOrigins(port, options.publicOrigin, options.hostPort)
  const explicitPublicOrigin = Boolean(options.publicOrigin)
  if (!explicitPublicOrigin) {
    const persistedPinned = readPinnedOrigin(directory)
    if (persistedPinned) {
      const parsedPinned = new URL(persistedPinned)
      origins.set(parsedPinned.host.toLowerCase(), parsedPinned.origin)
    }
  }
  const now = options.now ?? Date.now
  const runtime = options.runtime
  const killSwitch = options.killSwitch ?? runtime?.killSwitch ?? getAppRuntime({ dataDir: directory }).killSwitch
  const storeHandle = options.store ?? runtime?.store
  const captureManager = options.captureManager ?? new BrowserCaptureManager()
  const bodyLimit = Math.max(256, Math.floor(options.maxBodyBytes ?? maxBody))
  let token = readOrCreateSessionToken(directory)
  const secret = readOrCreateBootstrapSecret(directory)
  let bootstrapConsumed = false
  let lastBootstrapReminderMs = -Infinity
  const failedBootstrapAttempts: number[] = []
  const signInLinks = new SignInLinks(directory, maxOpenDeviceLinks)
  const clientRoot = resolve('build/client')
  const publicRoot = resolve('public')

  function pruneFailedBootstrapAttempts(currentMs: number): void {
    const cutoff = currentMs - bootstrapRateWindowMs
    while (failedBootstrapAttempts.length > 0 && failedBootstrapAttempts[0]! <= cutoff) {
      failedBootstrapAttempts.shift()
    }
  }

  function isBootstrapRateLimited(currentMs: number): boolean {
    pruneFailedBootstrapAttempts(currentMs)
    return failedBootstrapAttempts.length >= maxFailedBootstrapAttempts
  }

  function recordFailedBootstrapAttempt(currentMs: number): void {
    pruneFailedBootstrapAttempts(currentMs)
    failedBootstrapAttempts.push(currentMs)
  }

  function maybeRemindBootstrap(targetOrigin: string): void {
    if (bootstrapConsumed || !options.onBootstrapRemind) return
    const currentMs = now()
    if (currentMs - lastBootstrapReminderMs < bootstrapReminderThrottleMs) return
    lastBootstrapReminderMs = currentMs
    options.onBootstrapRemind(targetOrigin)
  }

  function knowsRun(runId: string): boolean {
    if (storeHandle === undefined) return false
    try {
      storeHandle.getRunTenant(runId)
      return true
    } catch (error) {
      if (error instanceof Error && error.message === `Unknown run ${runId}`) return false
      throw error
    }
  }

  async function serve(req: IncomingMessage, res: ServerResponse) {
    const hostKey = (req.headers.host ?? '').trim().toLowerCase()
    let origin = origins.get(hostKey)
    if (!origin && hostKey.endsWith(':443')) {
      const candidate = origins.get(hostKey.slice(0, -4))
      if (candidate?.startsWith('https://')) origin = candidate
    }
    const method = req.method ?? 'GET'
    const readOnly = method === 'GET' || method === 'HEAD'
    res.setHeader('X-Content-Type-Options', 'nosniff')
    res.setHeader('Referrer-Policy', 'no-referrer')
    res.setHeader('X-Frame-Options', 'DENY')
    res.setHeader('Cache-Control', 'no-store')
    if (!origin) {
      // Zero-config TOFU HTTPS host pinning: only active while bootstrap is unconsumed, no explicit
      // KOVO_PUBLIC_ORIGIN is configured, and the request arrived over an HTTPS reverse proxy
      // (X-Forwarded-Proto: https / Forwarded: proto=https). Plain HTTP unknown hosts fail closed with 421.
      const httpsCandidate = !explicitPublicOrigin && !bootstrapConsumed && method === 'GET'
        ? parseHttpsForwardedHost(req)
        : null
      if (!httpsCandidate) return reject(res, 421, 'Unexpected host.')
      const candidateUrl = new URL(req.url ?? '/', httpsCandidate.origin)
      if (candidateUrl.origin !== httpsCandidate.origin) return reject(res, 421, 'Unexpected request URL.')
      const candidateBootstrap = candidateUrl.searchParams.get(bootstrapParam)
      if (candidateBootstrap !== null) {
        const currentMs = now()
        if (isBootstrapRateLimited(currentMs)) {
          return reject(res, 429, 'Too many bootstrap attempts. Try again in a minute.')
        }
        if (!isBootstrapAuthorized(candidateBootstrap, secret)) {
          recordFailedBootstrapAttempt(currentMs)
          return reject(res, 421, 'Unexpected host.')
        }
        writePinnedOrigin(directory, httpsCandidate.origin)
        origins.set(httpsCandidate.host, httpsCandidate.origin)
        origin = httpsCandidate.origin
        bootstrapConsumed = true
        consumeServeBootstrap(servePaths)
        return sendBootstrapHandoff(req, res, candidateUrl, origin, sessionCookie(token, origin))
      }
      if (
        candidateUrl.pathname === '/'
        && (isAllowedSecFetchSite(req.headers['sec-fetch-site'], true) || isTopLevelDocumentNavigation(req))
      ) {
        maybeRemindBootstrap(httpsCandidate.origin)
        return rejectSession(res, { bootstrapActive: true, startedBy, runId: null, hostHint: httpsCandidate.origin })
      }
      return reject(res, 421, 'Unexpected host.')
    }
    const requested = new URL(req.url ?? '/', origin)
    if (requested.origin !== origin) return reject(res, 421, 'Unexpected request URL.')
    const { path, decodable } = readRequestPath(requested)
    if (!readOnly) {
      if (req.headers.origin !== origin) return reject(res, 403, 'Unexpected origin.')
      if (!isAllowedSecFetchSite(req.headers['sec-fetch-site'], false)) {
        return reject(res, 403, 'Cross-origin request rejected.')
      }
    }
    if (readOnly && path.pathname === '/health') return sendServeHealth(res, dockerEngine)

    if (readOnly && (path.pathname === '/favicon.svg' || path.pathname === '/favicon-stealth.svg' || /^\/brand\/[A-Za-z0-9._-]+\.svg$/.test(path.pathname))) {
      const relPath = path.pathname.slice(1)
      let file = join(clientRoot, relPath)
      let size: number
      try {
        size = statSync(file).size
      } catch {
        file = join(publicRoot, relPath)
        try {
          size = statSync(file).size
        } catch {
          return reject(res, 404, 'Asset not found.')
        }
      }
      res.writeHead(200, {
        'Content-Type': mime.svg,
        'Content-Length': size,
        'Cache-Control': 'public, max-age=86400',
      })
      if (method === 'HEAD') return res.end()
      await pipeline(createReadStream(file), res)
      return
    }

    if (readOnly && /^\/assets\/[A-Za-z0-9._-]+\.(?:js|css|woff2|svg|png)$/.test(path.pathname)) {
      const file = join(clientRoot, 'assets', path.pathname.split('/').at(-1)!)
      let size: number
      try {
        size = statSync(file).size
      } catch {
        return reject(res, 404, 'Asset not found.')
      }
      const extension = file.split('.').at(-1)!
      res.writeHead(200, {
        'Content-Type': mime[extension], 'Content-Length': size, 'Cache-Control': 'public, max-age=31536000, immutable',
      })
      if (method === 'HEAD') return res.end()
      await pipeline(createReadStream(file), res)
      return
    }

    // Explicit, owner-only bootstrap handshake. Accepts either the per-start secret or an active
    // sign-in link's token; both are consumed on first successful handshake (strictly single-use).
    const bootstrapCandidate = path.searchParams.get(bootstrapParam)
    if (method === 'GET' && bootstrapCandidate !== null) {
      const currentMs = now()
      const signedIn = isSessionAuthorized(req.headers.cookie, token) && isAllowedSecFetchSite(req.headers['sec-fetch-site'], true)
      if (!signedIn && isBootstrapRateLimited(currentMs)) {
        return reject(res, 429, 'Too many bootstrap attempts. Try again in a minute.')
      }
      let authorized = false
      if (!bootstrapConsumed && isBootstrapAuthorized(bootstrapCandidate, secret)) {
        bootstrapConsumed = true
        consumeServeBootstrap(servePaths)
        authorized = true
      } else if (signInLinks.use(bootstrapCandidate, currentMs)) {
        authorized = true
      }
      if (!authorized) {
        // A link that is used or too old: a browser that is signed in needs no token.
        if (signedIn) return openWithoutToken(res, path)
        recordFailedBootstrapAttempt(currentMs)
        return refuseSpentLink(req, res, path, origin, { bootstrapActive: !bootstrapConsumed, startedBy })
      }
      // A token link opened from another site gets a same-origin hop page instead of a 303 (serve-bootstrap-hop.ts).
      return sendBootstrapHandoff(req, res, path, origin, sessionCookie(token, origin))
    }

    // OpenRouter sends the browser back from its own site, and maybe to `localhost` when the session is on `127.0.0.1`.
    // The one-time id in the path and its `state` admit the request, and the answer shows nothing of the dashboard.
    const signInReturn = method === 'GET' && openRouterReturnPathRegex.test(path.pathname)
    const teamInput = storeHandle ? { method, origin, decodable, store: storeHandle, options: options.teamAuth ?? {} } : null
    // Kovo Pro: a member's GitHub session replaces the local one, and a signed-out browser may reach the sign-in page.
    const isSignedIn = () => isSessionAuthorized(req.headers.cookie, token)
      || (teamInput !== null && teamAdmitsWithoutLocalSession({ ...teamInput, req, path }))
    const session = signInReturn || isSignedIn()
    if (!signInReturn && !isAllowedRequestSite(req, readOnly, path.pathname)) {
      return reject(res, 403, 'Open Kovo directly.')
    }
    if (!session) {
      if (shouldReturnJsonAuthError(path.pathname)) {
        if (method === 'HEAD') {
          res.writeHead(401, {
            'content-type': 'application/json; charset=utf-8',
            'cache-control': 'no-store',
            'x-kovo-auth': 'expired',
          }).end()
          return
        }
        return sendJson(res, 401, { error: 'Local session required.', code: 'SESSION_EXPIRED' }, {
          'x-kovo-auth': 'expired',
        })
      }
      if (method === 'HEAD') {
        res.writeHead(401, { 'content-type': 'text/html; charset=utf-8', 'x-kovo-auth': 'expired' }).end()
        return
      }
      if (method === 'GET' && path.pathname === '/') maybeRemindBootstrap(origin)
      return rejectSession(res, { bootstrapActive: !bootstrapConsumed, startedBy, runId: runOfPath(path.pathname) })
    }
    if (Number(req.headers['content-length'] ?? 0) > bodyLimit) return reject(res, 413, 'Request body is too large.')

    // Kovo Pro: identify the team member and check their role before any route runs. Open-source mode allows everything.
    // OpenRouter's return carries no team cookie either: the admin who started that sign-in was checked then. It still
    // needs the request's scope, without which no handler runs in a team workspace.
    const team = !teamInput ? null : signInReturn
      ? { kind: 'admitted' as const, request: openTeamRequest({ ...teamInput, pathname: path.pathname, cookieHeader: req.headers.cookie }) }
      : await admitTeamRequest({ ...teamInput, req, res, path })
    if (team?.kind === 'handled') return

    const routeCtx: ServeRouteContext = { req, res, path, method, origin, now, killSwitch, storeHandle, captureManager }

    // v7 M4 Production Ops: global < 2s kill-switch control endpoint.
    if (path.pathname === killSwitchPath) {
      return handleKillSwitchRequest(routeCtx)
    }

    // v7 M4 Production Ops: portable signed ProofReceipt bundle export.
    const receiptMatch = receiptExportPathRegex.exec(path.pathname)
    if (receiptMatch) {
      return handleReceiptExportRequest(routeCtx, receiptMatch[1]!)
    }

    // Authenticated local-server session management endpoints (never exposed without an active
    // local or team session; mutating endpoints also require exact matching Origin header).
    if (path.pathname === authStatusPath) {
      if (method !== 'GET' && method !== 'HEAD') return reject(res, 405, 'Method not allowed.')
      const payload = {
        authenticated: true,
        origin,
        loopbackOnly: isLoopbackOrigin(origin),
        publicOriginConfigured: Boolean(options.publicOrigin),
        activePairingLinks: signInLinks.count(now()),
        pairingTtlSeconds: signInLinkLifetimeMs.device / 1000,
      }
      if (method === 'HEAD') {
        res.writeHead(200, {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store',
          'x-kovo-auth': 'ok',
        }).end()
        return
      }
      return sendJson(res, 200, payload, { 'x-kovo-auth': 'ok' })
    }

    if (path.pathname === pairingLinkPath) {
      if (method !== 'POST') return reject(res, 405, 'Method not allowed.')
      if (req.headers.origin !== origin) return reject(res, 403, 'Unexpected origin.')
      let purpose: SignInLinkPurpose
      try {
        purpose = signInLinkPurpose(await readBoundedJsonBody(req))
      } catch (error) {
        if (isBodyTooLargeError(error)) return reject(res, 413, 'Request body is too large.')
        return sendJson(res, 400, { error: 'Say what the link is for: {"for":"device"} or {"for":"run","runId":"<run-id>"}.' })
      }
      // While the body came in, the devices can have been signed out or the member's role changed: such a request gets no link.
      if (!isSignedIn()) {
        return sendJson(res, 401, { error: 'Local session required.', code: 'SESSION_EXPIRED' }, { 'x-kovo-auth': 'expired' })
      }
      const denial = teamInput && accessDenial(
        teamRequestActor({ ...teamInput, cookieHeader: req.headers.cookie }), requestOperation(method, path.pathname).permission,
      )
      if (denial) return sendJson(res, 403, { error: denial, code: 'ROLE_FORBIDDEN' })
      if (purpose.for === 'run' && !knowsRun(purpose.runId)) return sendJson(res, 404, { error: 'Kovo has no such run.' })
      const link = signInLinks.open(purpose, now())
      return sendJson(res, 200, {
        url: `${origin}/?${bootstrapParam}=${link.token}`,
        expiresAt: new Date(link.expiresAtMs).toISOString(),
        ttlSeconds: signInLinkLifetimeMs[purpose.for] / 1000,
      })
    }

    if (path.pathname === rotateSessionPath) {
      if (method !== 'POST') return reject(res, 405, 'Method not allowed.')
      if (req.headers.origin !== origin) return reject(res, 403, 'Unexpected origin.')
      req.resume()
      signInLinks.endAll()
      token = rotateSessionToken(directory)
      team?.request.endOtherSessions()
      bootstrapConsumed = true
      consumeServeBootstrap(servePaths)
      res.setHeader('set-cookie', sessionCookie(token, origin))
      return sendJson(res, 200, { rotated: true })
    }

    if (path.pathname.startsWith('/_kovo/auth/')) {
      return reject(res, 404, 'Not found.')
    }

    // Option 4: Universal Interactive Browser Login Capture endpoints (gated by kovo_local session).
    if (path.pathname === authCaptureStartPath) {
      return handleAuthCaptureStartRequest(routeCtx)
    }

    const captureMatch = authCaptureActionRegex.exec(path.pathname)
    if (captureMatch) {
      return handleAuthCaptureActionRequest(routeCtx, captureMatch[1]!, captureMatch[2]!)
    }

    if (path.pathname.startsWith('/_kovo/auth-capture')) {
      return reject(res, 404, 'Not found.')
    }

    // Move 4: Opt-in QA Anomaly Recorder endpoint (strictly 404 unless KOVO_QA_ANOMALIES === '1',
    // authenticated with the same kovo_local session + Origin + Sec-Fetch-Site guards above).
    if (path.pathname === qaAnomaliesPath) {
      return handleQaAnomaliesRequest(routeCtx)
    }

    if (path.pathname.startsWith('/_kovo/qa/')) {
      return reject(res, 404, 'Not found.')
    }

    const headers = new Headers()
    for (const [name, value] of Object.entries(req.headers)) {
      if (value !== undefined && !name.startsWith('x-forwarded-') && name !== 'forwarded') {
        for (const item of Array.isArray(value) ? value : [value]) headers.append(name, item)
      }
    }

    const sseRunMatch = /^\/api\/runs\/([A-Za-z0-9_-]{1,128})\/events$/.exec(path.pathname)
    let sseTenantId: string | null = null
    if (sseRunMatch) {
      const tenant = resolveRunEventsTenant(runtime, storeHandle, sseRunMatch[1]!)
      if (tenant.kind === 'unknown_run') return reject(res, 404, 'Run not found.')
      if (tenant.kind === 'unreadable') {
        console.error(`[Kovo] Refused a live event stream: cannot read the tenant of its run (${tenant.reason}).`)
        return sendJson(res, 503, { error: 'Cannot read which tenant owns this run.', code: 'RUN_TENANT_UNREADABLE' })
      }
      sseTenantId = tenant.tenantId
      if (killSwitch.isActive(sseTenantId)) {
        return sendJson(res, 503, { error: 'Kill switch active.', code: 'KILL_SWITCH_TRIPPED' })
      }
    }

    const abort = new AbortController()
    const unsubscribeSseRevocation = path.pathname.endsWith('/events')
      ? killSwitch.onSseRevocation(state => {
          if (state.tenantId === null || (sseTenantId !== null && state.tenantId === sseTenantId)) {
            if (!abort.signal.aborted) abort.abort()
          }
        })
      : null
    res.once('close', () => {
      unsubscribeSseRevocation?.()
      abort.abort()
    })
    let received = 0
    let bodyTooLarge = false
    const limiter = new Transform({
      transform(chunk, _encoding, done) {
        received += chunk.length
        if (received > bodyLimit) {
          bodyTooLarge = true
          req.unpipe(limiter)
          req.resume()
          done(new BodyTooLargeError())
        } else {
          done(null, chunk)
        }
      },
    })
    // Prevent unhandled stream 'error' events if chunked uploads exceed bodyLimit or the socket resets.
    limiter.on('error', () => {
      req.unpipe(limiter)
    })
    const onReqError = (err: Error) => {
      req.unpipe(limiter)
      if (!limiter.destroyed) limiter.destroy(err)
    }
    if (!readOnly) {
      req.on('error', onReqError)
      req.pipe(limiter)
    }
    res.once('close', () => {
      req.off('error', onReqError)
      req.unpipe(limiter)
      if (!limiter.destroyed) limiter.destroy()
    })
    const body = readOnly ? undefined : Readable.toWeb(limiter) as ReadableStream<Uint8Array>
    const request = new Request(requested, {
      method, headers, body, signal: abort.signal, ...(body ? { duplex: 'half' } : {}),
    } as RequestInit)
    let response: Response
    try {
      response = await (team ? runInRequestScope(team.request.scope, () => app.fetch(request)) : app.fetch(request))
    } catch (err) {
      if (bodyTooLarge || isBodyTooLargeError(err)) {
        if (!res.headersSent) return reject(res, 413, 'Request body is too large.')
        return
      }
      throw err
    }
    if (bodyTooLarge) {
      if (!res.headersSent) return reject(res, 413, 'Request body is too large.')
      return
    }
    // "Saved", "deleted" or "stopped" is said only once a power cut cannot take it back.
    if (!readOnly && storeHandle) {
      try {
        await storeHandle.forceToDisk()
      } catch (err) {
        console.error(`[kovo] ${method} ${path.pathname} is done, but the disk did not take it:`, err)
        return reject(res, 500, 'The disk of the Kovo server did not confirm this change. Look at it again before you go on.')
      }
    }
    if (response.status >= 500 && isQaAnomaliesEnabled()) {
      recordQaAnomaly({
        kind: 'unexpected_ui_rpc_error',
        routeOrOrigin: path.pathname,
        summary: `Server responded HTTP ${response.status} for ${method} ${path.pathname}`,
        detail: {
          source: 'serve_app_fetch',
          method,
          statusCode: response.status,
        },
      })
    }
    for (const [name, value] of response.headers) {
      if (name !== 'set-cookie') res.setHeader(name, value)
    }
    const cookies = [...response.headers.getSetCookie(), ...(team?.request.cookies ?? [])]
    if (cookies.length) res.setHeader('set-cookie', cookies)
    res.writeHead(response.status)
    if (!response.body || method === 'HEAD') return res.end()
    await pipeline(Readable.fromWeb(response.body as import('node:stream/web').ReadableStream), res)
  }

  const server = createServer((req, res) => {
    void serve(req, res).catch((err: unknown) => {
      if (isQaAnomaliesEnabled()) {
        const rawUrl = req.url ?? '/'
        const pathnameOnly = rawUrl.split(/[?#]/, 1)[0] || '/'
        const errName = err instanceof Error ? err.name : 'Error'
        const errMsg = err instanceof Error ? err.message : 'Unhandled server error'
        recordQaAnomaly({
          kind: 'unexpected_ui_rpc_error',
          routeOrOrigin: pathnameOnly,
          summary: `Unhandled HTTP 500 on ${req.method ?? 'GET'} ${pathnameOnly}: ${errName}: ${errMsg}`,
          detail: {
            source: 'serve_unhandled_error',
            method: req.method ?? 'GET',
            statusCode: 500,
            errorName: errName,
          },
        })
      }
      if (res.destroyed) return
      if (!res.headersSent) reject(res, 500, 'Kovo could not complete the request.')
      else res.end()
    })
  })
  server.once('close', () => {
    void captureManager.disposeAll()
  })

  return {
    server,
    get token() {
      return token
    },
    bootstrapSecret: secret,
    bootstrapUrl: (origin: string) => `${origin}/?${bootstrapParam}=${secret}`,
    ...(runtime ? { runtime } : {}),
  }
}

const UNRECOVERABLE_ERROR_CODES = new Set([
  'ERR_OUT_OF_MEMORY',
  'ERR_WORKER_OUT_OF_MEMORY',
  'ENOMEM',
  'ERR_INTERNAL_ASSERTION',
])

const UNCAUGHT_STORM_WINDOW_MS = 10_000
const UNCAUGHT_STORM_LIMIT = 5

export function isUnrecoverableHostError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false
  const code = (err as { code?: unknown }).code
  if (typeof code === 'string' && UNRECOVERABLE_ERROR_CODES.has(code)) return true
  const name = (err as { name?: unknown }).name
  if (name === 'RangeError' && typeof (err as { message?: unknown }).message === 'string') {
    if (/allocation failed|out of memory/i.test((err as { message: string }).message)) return true
  }
  return false
}

export interface HostUncaughtGuardOptions {
  /** Invoked when a fatal/unrecoverable error or uncaught exception storm occurs. */
  onFatal?: (err: unknown, origin: NodeJS.UncaughtExceptionOrigin, reason: string) => void
  /** Structured log sink (defaults to `console.error`). */
  logError?: (line: string) => void
  /** Optional clock override for storm-window testing. */
  now?: () => number
  /** Maximum uncaught exceptions permitted within `stormWindowMs` before tripping fatal shutdown. */
  stormLimit?: number
  /** Sliding window for uncaught exception storm detection (ms). */
  stormWindowMs?: number
}

/**
 * R3-C-1 defense-in-depth process-level `uncaughtException` guard:
 * Logs structured JSON diagnostics rather than letting an isolated socket/parser exception crash
 * all concurrent runs and take the UI offline, while still failing fast cleanly on truly
 * unrecoverable runtime faults (OOM, internal assertion) or an uncaught-exception storm.
 */
export function installHostUncaughtExceptionGuard(options: HostUncaughtGuardOptions = {}): () => void {
  const logError = options.logError ?? (line => console.error(line))
  const now = options.now ?? Date.now
  const stormLimit = Math.max(1, options.stormLimit ?? UNCAUGHT_STORM_LIMIT)
  const stormWindowMs = Math.max(100, options.stormWindowMs ?? UNCAUGHT_STORM_WINDOW_MS)
  const recentTimestamps: number[] = []
  let fatalTriggered = false

  const listener = (err: Error, origin: NodeJS.UncaughtExceptionOrigin) => {
    const ts = now()
    recentTimestamps.push(ts)
    while (recentTimestamps.length > 0 && ts - recentTimestamps[0]! > stormWindowMs) {
      recentTimestamps.shift()
    }
    const unrecoverable = isUnrecoverableHostError(err)
    const storm = recentTimestamps.length >= stormLimit
    const fatal = unrecoverable || storm
    const reason = unrecoverable
      ? 'unrecoverable_runtime_error'
      : (storm ? `uncaught_exception_storm(${recentTimestamps.length}/${stormWindowMs}ms)` : 'isolated_uncaught_exception')

    try {
      logError(JSON.stringify({
        level: 'error',
        event: 'host.uncaught_exception',
        origin,
        fatal,
        reason,
        name: err instanceof Error ? err.name : typeof err,
        code: typeof (err as NodeJS.ErrnoException | undefined)?.code === 'string'
          ? (err as NodeJS.ErrnoException).code
          : null,
        message: (err instanceof Error ? err.message : String(err)).slice(0, 512),
        stack: err instanceof Error && err.stack ? err.stack.split('\n').slice(0, 8).join('\n') : undefined,
        timestamp: new Date(ts).toISOString(),
      }))
    } catch {
      // Never re-throw from the uncaughtException logger.
    }

    if (fatal && !fatalTriggered) {
      fatalTriggered = true
      try {
        options.onFatal?.(err, origin, reason)
      } catch {
        process.exitCode = 1
      }
    }
  }

  process.on('uncaughtException', listener)
  return () => {
    process.off('uncaughtException', listener)
  }
}

/** The vite SSR bundle `<buildDir>/server/server.js` (`npm run build`); `kovo serve` loads the repo's `build/`. */
async function importBuildServer(buildDir: string): Promise<Record<string, unknown>> {
  return await import(pathToFileURL(join(buildDir, 'server', 'server.js')).href) as Record<string, unknown>
}

async function main() {
  hardenHostProcess()
  const servePaths = resolveServeStatePaths(process.env)
  if (process.argv.includes('--print-paths')) return void console.log(formatServePaths(servePaths))
  if (servePaths.paths.legacyDataDirNotice) console.warn(`[kovo] ${servePaths.paths.legacyDataDirNotice}`)
  prepareServeState(servePaths)
  const directory = servePaths.dataDir
  const port = Number(process.env.PORT ?? 8000)
  const hostPort = parseOptionalPort(process.env.KOVO_PORT)
  const listenHost = resolveListenHost(process.env.KOVO_LISTEN_HOST)
  const killSwitchFilePath = servePaths.killSwitchFile
  const externalPort = hostPort ?? port
  const configuredPublicOrigin = process.env.KOVO_PUBLIC_ORIGIN || undefined
  const localOrigin = `http://127.0.0.1:${externalPort}`
  const runtime = getAppRuntime({
    dataDir: directory,
    killSwitchFilePath,
    autoRecoverStore: false,
    dashboardOrigin: () => configuredPublicOrigin || readPinnedOrigin(directory) || localOrigin,
  })
  const { default: app, initialize, engineStarted } = await importBuildServer(fileURLToPath(new URL('../build', import.meta.url))) as {
    default: LocalApp
    initialize: (options?: { dataDir?: string; killSwitchFilePath?: string }) => AppRuntime | void
    engineStarted: () => Promise<void>
  }

  initialize({ dataDir: directory, killSwitchFilePath })
  if (isOk(runtime.recoverStore())) await runtime.startupRecover() // `initialize` logs what either step says

  const sharedStore = store()
  const sharedKillSwitch = configureGlobalKillSwitch({
    filePath: killSwitchFilePath,
  })

  let bannerRef: (() => string) | undefined
  const local = createKovoLocalServer({
    app,
    directory,
    port,
    ...(hostPort !== undefined ? { hostPort } : {}),
    publicOrigin: configuredPublicOrigin,
    runtime,
    killSwitch: sharedKillSwitch,
    store: sharedStore,
    onBootstrapRemind: () => {
      if (bannerRef) console.log(bannerRef())
    },
  })

  bannerRef = () => formatBootstrapBanner({
    localUrl: local.bootstrapUrl(localOrigin),
    secret: local.bootstrapSecret,
    startedBy: serverStarter(process.env),
    publicOrigin: configuredPublicOrigin || readPinnedOrigin(directory),
  })

  let shuttingDown = false
  const shutdown = (exitCode = 0) => {
    if (shuttingDown) return
    shuttingDown = true
    process.exitCode = exitCode
    const forceTimer = setTimeout(() => process.exit(exitCode), 5_000)
    forceTimer.unref?.()
    local.server.closeAllConnections?.()
    local.server.close(() => {
      void runtime
        .dispose()
        .then(report => report.errors.forEach(error => console.error(`[kovo] Shutdown: ${error}`)))
        .finally(() => process.exit(exitCode))
    })
  }
  installHostUncaughtExceptionGuard({
    onFatal: () => shutdown(1),
  })
  process.once('SIGTERM', () => shutdown(0))
  process.once('SIGINT', () => shutdown(0))
  try { await engineStarted() } catch (err) {
    return void (console.error('[kovo] The server stops, as it could not scan:', err), shutdown(1))
  }

  // A bind failure (EADDRINUSE/EACCES) is an isolated uncaught exception to the host guard, so without this
  // listener the process stays alive, unbound. Exit non-zero instead; detached once the socket is bound.
  const onListenError = (err: NodeJS.ErrnoException) => {
    console.error(`[kovo] Failed to listen on ${listenHost}:${port}: ${err.code ?? err.message}`)
    shutdown(1)
  }
  local.server.once('error', onListenError)
  local.server.listen(port, listenHost, () => {
    local.server.off('error', onListenError)
    serverListens(sharedStore.client)
    writeServeBootstrapUrl(servePaths, local.bootstrapUrl(localOrigin))
    console.log(`Kovo listening on http://${listenHost}:${port}`)
    console.log(bannerRef!())
  })
}

if (import.meta.main) await main()
