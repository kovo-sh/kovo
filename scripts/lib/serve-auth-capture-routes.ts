/** Option 4: interactive browser login capture endpoints `/_kovo/auth-capture/*` (split from `scripts/serve.ts`). */
import { assetOriginForEnvironment, isLocalLabEnvEnabled } from '../../src/domain.ts'
import {
  updateBrowserSessionPersonaMeta,
  wwwSiblingOrigin,
} from '../../src/server/boundary/auth/browser-session-auth.ts'
import type {
  CaptureKeyInput,
  CaptureMouseInput,
} from '../../src/server/boundary/auth/browser-session-auth.ts'
import { isQaAnomaliesEnabled, recordQaAnomaly } from '../../src/server/qa-anomalies.ts'
import { store } from '../../src/server/store.ts'
import {
  readBoundedJsonBody,
  reject,
  sendJson,
  type ServeRouteContext,
} from './serve-http-guards.ts'

/** `POST /_kovo/auth-capture/start`. */
export async function handleAuthCaptureStartRequest(ctx: ServeRouteContext): Promise<void> {
  const { req, res, method, origin, storeHandle, captureManager } = ctx
  if (method !== 'POST') return reject(res, 405, 'Method not allowed.')
  if (req.headers.origin !== origin) return reject(res, 403, 'Unexpected origin.')
  let body: Record<string, unknown>
  try {
    body = await readBoundedJsonBody(req)
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Invalid JSON body.'
    return sendJson(res, msg.includes('too large') ? 413 : 400, { error: msg })
  }
  const projectId = typeof body.projectId === 'string' ? body.projectId.trim() : ''
  const targetOrigin = typeof body.targetOrigin === 'string' ? body.targetOrigin.trim() : ''
  if (!projectId || !targetOrigin) {
    return sendJson(res, 400, { error: 'projectId and targetOrigin are required.' })
  }
  let allowLocalLab = false
  let projectEnv: 'public' | 'local-lab' = 'public'
  const explicitAllowedOrigins: string[] = Array.isArray(body.allowedOrigins)
    ? body.allowedOrigins.filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
    : []
  const projectAutoOrigins: string[] = []
  if (storeHandle) {
    try {
      const detail = storeHandle.projectDetail(projectId)
      const proj = detail.project
      projectEnv = proj.environment
      allowLocalLab = proj.environment === 'local-lab' && isLocalLabEnvEnabled()
      projectAutoOrigins.push(
        ...(proj.defaultScope ?? []),
        ...(proj.seeds ?? []),
        ...(detail.assets ?? []).filter(a => !a.thirdParty).map(a => a.origin),
      )
    } catch (err) {
      return sendJson(res, 404, {
        error: err instanceof Error ? err.message : 'Project not found.',
      })
    }
  } else if (body.allowLocalLab === true && isLocalLabEnvEnabled()) {
    allowLocalLab = true
    projectEnv = 'local-lab'
  }
  const originPolicy = assetOriginForEnvironment(projectEnv)
  const parsedTarget = originPolicy.safeParse(targetOrigin)
  if (!parsedTarget.success) {
    return sendJson(res, 400, {
      error:
        parsedTarget.error.issues[0]?.message ??
        `targetOrigin is not allowed for this ${projectEnv} project.`,
    })
  }
  const mergedAllowed = new Set<string>([parsedTarget.data])
  const targetSibling = wwwSiblingOrigin(parsedTarget.data)
  if (targetSibling) {
    const parsedSib = originPolicy.safeParse(targetSibling)
    if (parsedSib.success) mergedAllowed.add(parsedSib.data)
  }
  for (const candidate of explicitAllowedOrigins.slice(0, 64)) {
    const parsedCandidate = originPolicy.safeParse(candidate)
    if (!parsedCandidate.success) {
      return sendJson(res, 400, {
        error:
          parsedCandidate.error.issues[0]?.message ??
          `allowedOrigins entry "${candidate}" is not allowed for this ${projectEnv} project.`,
      })
    }
    mergedAllowed.add(parsedCandidate.data)
    const sibling = wwwSiblingOrigin(parsedCandidate.data)
    if (sibling) {
      const parsedSib = originPolicy.safeParse(sibling)
      if (parsedSib.success) mergedAllowed.add(parsedSib.data)
    }
  }
  for (const candidate of projectAutoOrigins) {
    if (mergedAllowed.size >= 64) break
    const parsedCandidate = originPolicy.safeParse(candidate)
    if (!parsedCandidate.success) continue
    mergedAllowed.add(parsedCandidate.data)
    const sibling = wwwSiblingOrigin(parsedCandidate.data)
    if (sibling && mergedAllowed.size < 64) {
      const parsedSib = originPolicy.safeParse(sibling)
      if (parsedSib.success) mergedAllowed.add(parsedSib.data)
    }
  }
  const allowedOrigins = [...mergedAllowed].slice(0, 64)
  const ttlMs =
    typeof body.ttlMs === 'number' && Number.isFinite(body.ttlMs) ? body.ttlMs : undefined
  try {
    const capture = await captureManager.startCapture({
      projectId,
      targetOrigin: parsedTarget.data,
      allowLocalLab,
      allowedOrigins,
      ...(ttlMs ? { ttlMs } : {}),
    })
    const initialNavErr = capture.lastError()?.trim()
    if (initialNavErr && isQaAnomaliesEnabled()) {
      recordQaAnomaly({
        kind: /proxy.*denied|disallowed|not allowed|blocked/i.test(initialNavErr)
          ? 'interactive_proxy_denied'
          : 'swallowed_nav_error',
        routeOrOrigin: capture.currentUrl() || capture.targetOrigin,
        summary: `Interactive auth-capture nav_error: ${initialNavErr}`,
        detail: {
          source: 'auth_capture_start',
          captureId: capture.id,
          projectId: capture.projectId,
        },
      })
    }
    return sendJson(res, 200, {
      captureId: capture.id,
      projectId: capture.projectId,
      targetOrigin: capture.targetOrigin,
      currentUrl: capture.currentUrl(),
      lastError: capture.lastError(),
      expiresAt: capture.expiresAt,
      viewport: capture.viewport,
    })
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unable to start browser login capture.'
    return sendJson(res, 400, { error: message })
  }
}

/** `POST /_kovo/auth-capture/persona-config`. */
export async function handleAuthCapturePersonaConfigRequest(ctx: ServeRouteContext): Promise<void> {
  const { req, res, method, origin, storeHandle } = ctx
  if (method !== 'POST') return reject(res, 405, 'Method not allowed.')
  if (req.headers.origin !== origin) return reject(res, 403, 'Unexpected origin.')
  let body: Record<string, unknown>
  try {
    body = await readBoundedJsonBody(req)
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Invalid JSON body.'
    return sendJson(res, msg.includes('too large') ? 413 : 400, { error: msg })
  }
  const projectId = typeof body.projectId === 'string' ? body.projectId.trim() : ''
  const personaId = typeof body.personaId === 'string' ? body.personaId.trim() : ''
  if (!projectId || !personaId) {
    return sendJson(res, 400, { error: 'projectId and personaId are required.' })
  }
  const verifyOrigin =
    body.verifyOrigin === null
      ? null
      : typeof body.verifyOrigin === 'string'
        ? body.verifyOrigin.trim()
        : undefined
  const verifyPath =
    body.verifyPath === null
      ? null
      : typeof body.verifyPath === 'string'
        ? body.verifyPath.trim()
        : undefined
  const idpOrigins =
    body.idpOrigins === null
      ? null
      : Array.isArray(body.idpOrigins)
        ? body.idpOrigins.filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
        : undefined
  try {
    const db = storeHandle ?? store()
    updateBrowserSessionPersonaMeta(db, {
      projectId,
      personaId,
      ...(verifyOrigin !== undefined ? { verifyOrigin } : {}),
      ...(verifyPath !== undefined ? { verifyPath } : {}),
      ...(idpOrigins !== undefined ? { idpOrigins } : {}),
    })
    return sendJson(res, 200, { ok: true })
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unable to update browser session metadata.'
    return sendJson(res, /not found/i.test(msg) ? 404 : 400, { error: msg })
  }
}

/** `/_kovo/auth-capture/:captureId/(stream|input|complete|cancel)`. */
export async function handleAuthCaptureActionRequest(
  ctx: ServeRouteContext,
  captureId: string,
  action: string,
): Promise<void> {
  const { req, res, path, method, origin, captureManager } = ctx
  if (action === 'stream') {
    if (method !== 'GET') return reject(res, 405, 'Method not allowed.')
    const capture = captureManager.get(captureId)
    if (!capture) {
      return sendJson(res, 404, { error: 'Capture session not found or expired.' })
    }
    const pollMode =
      path.searchParams.get('mode') === 'poll' ||
      (req.headers.accept?.includes('application/json') &&
        !req.headers.accept?.includes('text/event-stream'))
    if (pollMode) {
      return sendJson(res, 200, {
        captureId: capture.id,
        state: capture.state,
        url: capture.currentUrl(),
        lastError: capture.lastError(),
        expiresAt: capture.expiresAt,
        viewport: capture.viewport,
        frame: capture.latestFrame(),
      })
    }
    res.writeHead(200, {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-store, must-revalidate',
      connection: 'keep-alive',
      'x-accel-buffering': 'no',
    })
    const sendEvent = (eventName: string, payload: unknown) => {
      if (res.destroyed || res.writableEnded) return
      res.write(`event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`)
    }
    sendEvent('init', {
      captureId: capture.id,
      url: capture.currentUrl(),
      lastError: capture.lastError(),
      expiresAt: capture.expiresAt,
      viewport: capture.viewport,
    })
    const unsubscribe = capture.subscribe(ev => {
      if (ev.type === 'frame') sendEvent('frame', ev.frame)
      else if (ev.type === 'url') sendEvent('url', { url: ev.url })
      else if (ev.type === 'error') {
        const msg = ev.message.trim()
        if (msg && isQaAnomaliesEnabled()) {
          recordQaAnomaly({
            kind: /proxy.*denied|disallowed|not allowed|blocked/i.test(msg)
              ? 'interactive_proxy_denied'
              : 'swallowed_nav_error',
            routeOrOrigin: ev.url || capture.currentUrl() || capture.targetOrigin,
            summary: `Interactive auth-capture nav_error: ${msg}`,
            detail: {
              source: 'auth_capture_stream',
              captureId: capture.id,
              projectId: capture.projectId,
            },
          })
        }
        sendEvent('nav_error', { message: ev.message, ...(ev.url ? { url: ev.url } : {}) })
      } else if (ev.type === 'status') {
        sendEvent('status', { state: ev.state, ...(ev.reason ? { reason: ev.reason } : {}) })
        if (ev.state !== 'active' && !res.writableEnded) res.end()
      }
    })
    const keepalive = setInterval(() => {
      if (!res.destroyed && !res.writableEnded) res.write(': keepalive\n\n')
    }, 15_000)
    keepalive.unref?.()
    res.once('close', () => {
      clearInterval(keepalive)
      unsubscribe()
    })
    return
  }

  if (method !== 'POST') return reject(res, 405, 'Method not allowed.')
  if (req.headers.origin !== origin) return reject(res, 403, 'Unexpected origin.')

  if (action === 'cancel') {
    req.resume()
    const canceled = await captureManager.cancel(captureId)
    return sendJson(
      res,
      canceled ? 200 : 404,
      canceled
        ? { ok: true, canceled: true }
        : { error: 'Capture session not found or already closed.' },
    )
  }

  if (action === 'complete') {
    req.resume()
    try {
      // Move U2: Keep raw captured BrowserStorageBundle strictly server-side in a single-use
      // project-bound escrow map and return ONLY { captureToken, expiresAt, verifyOrigin, verifyPath, capturedAppOrigins, capturedIdpOrigins, summary } to the UI.
      const escrowed = await captureManager.completeToEscrow(captureId)
      return sendJson(res, 200, {
        ok: true,
        captureToken: escrowed.captureToken,
        expiresAt: escrowed.expiresAt,
        verifyOrigin: escrowed.summary.verifyOrigin,
        verifyPath: escrowed.summary.verifyPath,
        capturedAppOrigins: escrowed.summary.capturedAppOrigins,
        capturedIdpOrigins: escrowed.summary.capturedIdpOrigins,
        summary: escrowed.summary,
      })
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unable to complete capture.'
      return sendJson(res, /not found|already closed|expired/i.test(message) ? 404 : 400, {
        error: message,
      })
    }
  }

  if (action === 'input') {
    const capture = captureManager.get(captureId)
    if (!capture) {
      req.resume()
      return sendJson(res, 404, { error: 'Capture session not found or expired.' })
    }
    let body: Record<string, unknown>
    try {
      body = await readBoundedJsonBody(req)
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Invalid JSON body.'
      return sendJson(res, msg.includes('too large') ? 413 : 400, { error: msg })
    }
    const kind = typeof body.kind === 'string' ? body.kind : ''
    try {
      if (kind === 'mouse') {
        const type = body.type
        if (
          type !== 'mousePressed' &&
          type !== 'mouseReleased' &&
          type !== 'mouseMoved' &&
          type !== 'mouseWheel'
        ) {
          return sendJson(res, 400, { error: 'Invalid mouse event type.' })
        }
        const input: CaptureMouseInput = {
          type,
          x: typeof body.x === 'number' ? body.x : 0,
          y: typeof body.y === 'number' ? body.y : 0,
          ...(body.button === 'none' ||
          body.button === 'left' ||
          body.button === 'middle' ||
          body.button === 'right'
            ? { button: body.button }
            : {}),
          ...(typeof body.clickCount === 'number' ? { clickCount: body.clickCount } : {}),
          ...(typeof body.deltaX === 'number' ? { deltaX: body.deltaX } : {}),
          ...(typeof body.deltaY === 'number' ? { deltaY: body.deltaY } : {}),
          ...(typeof body.modifiers === 'number' ? { modifiers: body.modifiers } : {}),
        }
        await capture.dispatchMouse(input)
        return sendJson(res, 200, { ok: true, url: capture.currentUrl() })
      }
      if (kind === 'key') {
        const type = body.type
        if (type !== 'keyDown' && type !== 'keyUp' && type !== 'char' && type !== 'insertText') {
          return sendJson(res, 400, { error: 'Invalid key event type.' })
        }
        const input: CaptureKeyInput = {
          type,
          ...(typeof body.key === 'string' ? { key: body.key } : {}),
          ...(typeof body.code === 'string' ? { code: body.code } : {}),
          ...(typeof body.text === 'string' ? { text: body.text } : {}),
          ...(typeof body.windowsVirtualKeyCode === 'number'
            ? { windowsVirtualKeyCode: body.windowsVirtualKeyCode }
            : {}),
          ...(typeof body.modifiers === 'number' ? { modifiers: body.modifiers } : {}),
        }
        await capture.dispatchKey(input)
        return sendJson(res, 200, { ok: true, url: capture.currentUrl() })
      }
      if (kind === 'navigate') {
        const navUrl = typeof body.url === 'string' ? body.url.trim() : ''
        if (!navUrl) return sendJson(res, 400, { error: 'url is required for navigate input.' })
        const resNav = await capture.navigate(navUrl)
        return sendJson(res, 200, { ok: true, url: resNav.url })
      }
      return sendJson(res, 400, { error: 'input kind must be "mouse", "key", or "navigate".' })
    } catch (err) {
      return sendJson(res, 400, {
        error: err instanceof Error ? err.message : 'Input dispatch failed.',
      })
    }
  }
  // Unreachable for the regex-bounded actions; mirrors the `/_kovo/auth-capture` 404 fallthrough.
  return reject(res, 404, 'Not found.')
}
