import { useEffect, useRef, useState } from 'react'
import type { Dispatch, SetStateAction } from 'react'
import { getKeyModifiers, parseOriginList } from './persona-form-model.ts'
import type { ActiveCaptureSession, CaptureSummary } from './persona-form-model.ts'
import type { ProjectLoaderData } from './types.ts'

/** Form state the live sign-in browser reads (start target, allowlists) and writes back after a capture. */
export interface PersonaCaptureFormBindings {
  project: Pick<ProjectLoaderData['project'], 'id'>
  origins: string
  idpOriginsText: string
  effectiveStartOrigin: string
  defaultProjectOrigins: readonly string[]
  setAdvancedOpen: Dispatch<SetStateAction<boolean>>
  setOrigins: Dispatch<SetStateAction<string>>
  setVerifyOrigin: Dispatch<SetStateAction<string>>
  setSelectedStartOrigin: Dispatch<SetStateAction<string>>
  setVerifyPath: Dispatch<SetStateAction<string>>
  setIdpOriginsText: Dispatch<SetStateAction<string>>
  setCapturedToken: Dispatch<SetStateAction<string>>
  setImportedStorageStateJson: Dispatch<SetStateAction<string>>
  setImportJsonText: Dispatch<SetStateAction<string>>
  setCapturedSummary: Dispatch<SetStateAction<CaptureSummary | null>>
}

/** Browser Session live-capture (server-side escrow captureToken) state, address bar, history and canvas input. */
export function usePersonaCaptureBrowser(form: PersonaCaptureFormBindings) {
  const {
    project,
    origins,
    idpOriginsText,
    effectiveStartOrigin,
    defaultProjectOrigins,
    setAdvancedOpen,
    setOrigins,
    setVerifyOrigin,
    setSelectedStartOrigin,
    setVerifyPath,
    setIdpOriginsText,
    setCapturedToken,
    setImportedStorageStateJson,
    setImportJsonText,
    setCapturedSummary,
  } = form
  const [activeCapture, setActiveCapture] = useState<ActiveCaptureSession | null>(null)
  const [captureUrlInput, setCaptureUrlInput] = useState('')
  const [currentRemoteUrl, setCurrentRemoteUrl] = useState('')
  const [hasReceivedFrame, setHasReceivedFrame] = useState(false)
  const [navFlags, setNavFlags] = useState({ canBack: false, canForward: false })
  const [captureBusy, setCaptureBusy] = useState(false)
  const [captureError, setCaptureError] = useState('')
  const [browserNavError, setBrowserNavError] = useState('')
  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const addressInputRef = useRef<HTMLInputElement | null>(null)
  const eventSourceRef = useRef<EventSource | null>(null)
  const lastMoveSentRef = useRef(0)
  const activeCaptureIdRef = useRef<string | null>(null)
  const isEditingUrlRef = useRef(false)
  const lastSyncedRemoteUrlRef = useRef('')
  const navHistoryRef = useRef<string[]>([])
  const navHistoryIndexRef = useRef(-1)
  const pendingHistoryIndexRef = useRef<number | null>(null)

  function syncRemoteUrl(
    remoteUrl: string | undefined,
    options?: { force?: boolean; recordHistory?: boolean },
  ) {
    const trimmed = typeof remoteUrl === 'string' ? remoteUrl.trim() : ''
    if (!trimmed) return
    const prevRemote = lastSyncedRemoteUrlRef.current
    const changed = trimmed !== prevRemote
    setCurrentRemoteUrl(trimmed)

    if (options?.recordHistory !== false && changed) {
      if (pendingHistoryIndexRef.current !== null) {
        navHistoryIndexRef.current = pendingHistoryIndexRef.current
        pendingHistoryIndexRef.current = null
      } else {
        const nextStack = navHistoryRef.current.slice(0, navHistoryIndexRef.current + 1)
        if (nextStack[nextStack.length - 1] !== trimmed) {
          nextStack.push(trimmed)
        }
        navHistoryRef.current = nextStack
        navHistoryIndexRef.current = nextStack.length - 1
      }
      setNavFlags({
        canBack: navHistoryIndexRef.current > 0,
        canForward: navHistoryIndexRef.current < navHistoryRef.current.length - 1,
      })
    }

    if (options?.force || (!isEditingUrlRef.current && changed)) {
      lastSyncedRemoteUrlRef.current = trimmed
      setCaptureUrlInput(trimmed)
    } else if (changed) {
      lastSyncedRemoteUrlRef.current = trimmed
    }
  }

  function resolveNavigationTarget(raw: string): string {
    const trimmed = raw.trim()
    if (!trimmed) return ''
    if (/^https?:\/\//i.test(trimmed)) return trimmed
    if (trimmed.startsWith('/') && activeCapture?.targetOrigin) {
      return `${activeCapture.targetOrigin.replace(/\/+$/, '')}${trimmed}`
    }
    if (/^(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i.test(trimmed)) {
      return `http://${trimmed}`
    }
    return `https://${trimmed}`
  }

  function closeLiveStream() {
    if (eventSourceRef.current) {
      eventSourceRef.current.close()
      eventSourceRef.current = null
    }
  }

  async function cancelActiveCaptureSession(captureId?: string | null) {
    const idToCancel = captureId ?? activeCaptureIdRef.current
    closeLiveStream()
    activeCaptureIdRef.current = null
    isEditingUrlRef.current = false
    lastSyncedRemoteUrlRef.current = ''
    navHistoryRef.current = []
    navHistoryIndexRef.current = -1
    pendingHistoryIndexRef.current = null
    setNavFlags({ canBack: false, canForward: false })
    setHasReceivedFrame(false)
    setCurrentRemoteUrl('')
    setBrowserNavError('')
    setActiveCapture(null)
    if (!idToCancel) return
    try {
      await fetch(`/_kovo/auth-capture/${encodeURIComponent(idToCancel)}/cancel`, {
        method: 'POST',
        credentials: 'same-origin',
      })
    } catch {
      // Best-effort cleanup on close/cancel.
    }
  }

  async function handleStartInteractiveCapture() {
    const allowlist = parseOriginList(origins)
    const targetOrigin = effectiveStartOrigin || allowlist[0] || defaultProjectOrigins[0]
    if (!targetOrigin) {
      setCaptureError('Add at least one allowed site origin in Advanced configuration first.')
      setAdvancedOpen(true)
      return
    }
    const mergedAllowlist = [...new Set([targetOrigin, ...allowlist, ...defaultProjectOrigins])]
    setCaptureBusy(true)
    setCaptureError('')
    setBrowserNavError('')
    try {
      await cancelActiveCaptureSession()
      const res = await fetch('/_kovo/auth-capture/start', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          projectId: project.id,
          targetOrigin,
          allowedOrigins: mergedAllowlist,
        }),
      })
      const payload = (await res.json().catch(() => ({}))) as {
        captureId?: string
        targetOrigin?: string
        currentUrl?: string
        lastError?: string | null
        expiresAt?: number
        viewport?: { width: number; height: number }
        error?: string
      }
      if (!res.ok || !payload.captureId) {
        throw new Error(
          payload.error || `Could not launch interactive browser (HTTP ${res.status}).`,
        )
      }
      activeCaptureIdRef.current = payload.captureId
      const initialUrl = payload.currentUrl || targetOrigin
      isEditingUrlRef.current = false
      lastSyncedRemoteUrlRef.current = initialUrl
      navHistoryRef.current = [initialUrl]
      navHistoryIndexRef.current = 0
      pendingHistoryIndexRef.current = null
      setNavFlags({ canBack: false, canForward: false })
      setHasReceivedFrame(false)
      setCurrentRemoteUrl(initialUrl)
      setCaptureUrlInput(initialUrl)
      setBrowserNavError(typeof payload.lastError === 'string' ? payload.lastError : '')
      setActiveCapture({
        captureId: payload.captureId,
        targetOrigin: payload.targetOrigin || targetOrigin,
        expiresAt: payload.expiresAt || Date.now() + 5 * 60 * 1000,
        viewport: payload.viewport || { width: 1280, height: 800 },
      })
    } catch (err) {
      setCaptureError(err instanceof Error ? err.message : 'Unable to start browser sign-in.')
    } finally {
      setCaptureBusy(false)
    }
  }

  async function handleCompleteInteractiveCapture() {
    if (!activeCapture) return
    setCaptureBusy(true)
    setCaptureError('')
    const id = activeCapture.captureId
    try {
      const res = await fetch(`/_kovo/auth-capture/${encodeURIComponent(id)}/complete`, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({}),
      })
      const payload = (await res.json().catch(() => ({}))) as {
        ok?: boolean
        captureToken?: string
        verifyOrigin?: string
        verifyPath?: string
        capturedAppOrigins?: string[]
        capturedIdpOrigins?: string[]
        summary?: CaptureSummary
        error?: string
      }
      if (!res.ok || !payload.captureToken) {
        throw new Error(payload.error || `Could not capture browser session (HTTP ${res.status}).`)
      }
      closeLiveStream()
      activeCaptureIdRef.current = null
      isEditingUrlRef.current = false
      lastSyncedRemoteUrlRef.current = ''
      navHistoryRef.current = []
      navHistoryIndexRef.current = -1
      pendingHistoryIndexRef.current = null
      setNavFlags({ canBack: false, canForward: false })
      setHasReceivedFrame(false)
      setBrowserNavError('')
      setActiveCapture(null)
      setCapturedToken(payload.captureToken)
      setImportedStorageStateJson('')
      setImportJsonText('')

      const nextVerifyOrigin =
        payload.verifyOrigin || payload.summary?.verifyOrigin || activeCapture.targetOrigin
      const nextVerifyPath = payload.verifyPath || payload.summary?.verifyPath || '/'
      const nextAppOrigins =
        payload.capturedAppOrigins ??
        payload.summary?.capturedAppOrigins ??
        (nextVerifyOrigin ? [nextVerifyOrigin] : [])
      const nextIdpOrigins = payload.capturedIdpOrigins ?? payload.summary?.capturedIdpOrigins ?? []

      const existingOrigins = parseOriginList(origins)
      const mergedAppOrigins = [
        ...(nextVerifyOrigin ? [nextVerifyOrigin] : []),
        ...nextAppOrigins,
        ...existingOrigins,
      ].filter((origin, idx, arr) => Boolean(origin) && arr.indexOf(origin) === idx)
      if (mergedAppOrigins.length > 0) {
        setOrigins(mergedAppOrigins.join('\n'))
      }
      if (nextVerifyOrigin) {
        setVerifyOrigin(nextVerifyOrigin)
        setSelectedStartOrigin(nextVerifyOrigin)
      }
      setVerifyPath(nextVerifyPath)

      const existingIdpOrigins = parseOriginList(idpOriginsText)
      const mergedIdpOrigins = [...existingIdpOrigins, ...nextIdpOrigins].filter(
        (origin, idx, arr) => Boolean(origin) && arr.indexOf(origin) === idx,
      )
      if (mergedIdpOrigins.length > 0) {
        setIdpOriginsText(mergedIdpOrigins.join('\n'))
      }

      if (payload.summary) {
        setCapturedSummary({
          ...payload.summary,
          verifyOrigin: nextVerifyOrigin,
          verifyPath: nextVerifyPath,
          capturedAppOrigins: nextAppOrigins,
          capturedIdpOrigins: nextIdpOrigins,
        })
      }
    } catch (err) {
      setCaptureError(err instanceof Error ? err.message : 'Unable to capture browser session.')
    } finally {
      setCaptureBusy(false)
    }
  }

  async function sendCaptureInput(
    body: Record<string, unknown>,
    options?: { forceUrlSync?: boolean; recordHistory?: boolean },
  ) {
    const id = activeCaptureIdRef.current
    if (!id) return
    const isHover = body.kind === 'mouse' && body.type === 'mouseMoved'
    const isNavigate = body.kind === 'navigate'
    try {
      const res = await fetch(`/_kovo/auth-capture/${encodeURIComponent(id)}/input`, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      })
      if (res.ok) {
        const data = (await res.json().catch(() => ({}))) as { url?: string }
        if (isNavigate) {
          setBrowserNavError('')
        }
        if (data.url && isNavigate) {
          isEditingUrlRef.current = false
          syncRemoteUrl(data.url, {
            force: options?.forceUrlSync ?? true,
            recordHistory: options?.recordHistory,
          })
        }
        return
      }
      const errData = (await res.json().catch(() => ({}))) as { error?: string }
      if (res.status === 401) {
        closeLiveStream()
        activeCaptureIdRef.current = null
        setActiveCapture(null)
        setCaptureError(
          'Local session expired — open the Kovo startup bootstrap URL to sign back in.',
        )
        return
      }
      if (res.status === 404) {
        closeLiveStream()
        activeCaptureIdRef.current = null
        setActiveCapture(null)
        setCaptureError(errData.error || 'Browser sign-in session ended or expired. Start again.')
        return
      }
      if (isNavigate) {
        setBrowserNavError(errData.error || `Navigation failed (HTTP ${res.status}).`)
        return
      }
      if (!isHover) {
        setCaptureError(errData.error || `Browser input failed (HTTP ${res.status}).`)
      }
    } catch {
      if (isNavigate) {
        setBrowserNavError(
          'Could not deliver navigation request to the interactive browser — check your connection.',
        )
        return
      }
      if (!isHover) {
        setCaptureError(
          'Could not deliver input to the interactive browser — check your connection.',
        )
      }
    }
  }

  function handleAddressBarNavigate(rawUrl: string) {
    const resolved = resolveNavigationTarget(rawUrl)
    if (!resolved) return
    setCaptureError('')
    setBrowserNavError('')
    isEditingUrlRef.current = false
    addressInputRef.current?.blur()
    setCaptureUrlInput(resolved)
    void sendCaptureInput(
      { kind: 'navigate', url: resolved },
      { forceUrlSync: true, recordHistory: true },
    )
  }

  function handleHistoryStep(delta: -1 | 1) {
    const targetIdx = navHistoryIndexRef.current + delta
    const targetUrl = navHistoryRef.current[targetIdx]
    if (!targetUrl) return
    pendingHistoryIndexRef.current = targetIdx
    isEditingUrlRef.current = false
    setCaptureError('')
    setBrowserNavError('')
    setCaptureUrlInput(targetUrl)
    void sendCaptureInput(
      { kind: 'navigate', url: targetUrl },
      { forceUrlSync: true, recordHistory: true },
    )
  }

  function handleBrowserReload() {
    const targetUrl = lastSyncedRemoteUrlRef.current || activeCapture?.targetOrigin || ''
    if (!targetUrl) return
    isEditingUrlRef.current = false
    setCaptureError('')
    setBrowserNavError('')
    void sendCaptureInput(
      { kind: 'navigate', url: targetUrl },
      { forceUrlSync: true, recordHistory: false },
    )
  }

  function mapCanvasCoords(e: React.MouseEvent<HTMLCanvasElement>): { x: number; y: number } {
    const canvas = canvasRef.current
    const vp = activeCapture?.viewport ?? { width: 1280, height: 800 }
    if (!canvas) return { x: 0, y: 0 }
    const rect = canvas.getBoundingClientRect()
    if (!rect.width || !rect.height) return { x: 0, y: 0 }
    return {
      x: Math.max(
        0,
        Math.min(vp.width, Math.round(((e.clientX - rect.left) / rect.width) * vp.width)),
      ),
      y: Math.max(
        0,
        Math.min(vp.height, Math.round(((e.clientY - rect.top) / rect.height) * vp.height)),
      ),
    }
  }

  function handleCanvasMouse(
    type: 'mousePressed' | 'mouseReleased' | 'mouseMoved',
    e: React.MouseEvent<HTMLCanvasElement>,
  ) {
    if (!activeCapture) return
    if (type === 'mouseMoved') {
      const now = Date.now()
      if (now - lastMoveSentRef.current < 45) return
      lastMoveSentRef.current = now
    }
    if (type === 'mousePressed') {
      canvasRef.current?.focus()
    }
    const { x, y } = mapCanvasCoords(e)
    const button = e.button === 2 ? 'right' : e.button === 1 ? 'middle' : 'left'
    void sendCaptureInput({
      kind: 'mouse',
      type,
      x,
      y,
      button: type === 'mouseMoved' ? 'none' : button,
      clickCount: type === 'mouseMoved' ? undefined : e.detail || 1,
      modifiers: getKeyModifiers(e),
    })
  }

  function handleCanvasWheel(e: React.WheelEvent<HTMLCanvasElement>) {
    if (!activeCapture) return
    e.preventDefault()
    const { x, y } = mapCanvasCoords(e)
    void sendCaptureInput({
      kind: 'mouse',
      type: 'mouseWheel',
      x,
      y,
      deltaX: Math.round(e.deltaX),
      deltaY: Math.round(e.deltaY),
    })
  }

  function handleCanvasKeyDown(e: React.KeyboardEvent<HTMLCanvasElement>) {
    if (!activeCapture) return
    if (e.key === 'Escape') return // allow dialog escape if needed
    e.preventDefault()
    e.stopPropagation()
    const isPrintable = e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey
    if (isPrintable) {
      void sendCaptureInput({ kind: 'key', type: 'insertText', text: e.key })
      return
    }
    void sendCaptureInput({
      kind: 'key',
      type: 'keyDown',
      key: e.key,
      code: e.code,
      windowsVirtualKeyCode: e.keyCode || undefined,
      modifiers: getKeyModifiers(e),
    })
  }

  function handleCanvasKeyUp(e: React.KeyboardEvent<HTMLCanvasElement>) {
    if (!activeCapture) return
    if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) return
    e.preventDefault()
    e.stopPropagation()
    void sendCaptureInput({
      kind: 'key',
      type: 'keyUp',
      key: e.key,
      code: e.code,
      windowsVirtualKeyCode: e.keyCode || undefined,
      modifiers: getKeyModifiers(e),
    })
  }

  function handleCanvasPaste(e: React.ClipboardEvent<HTMLCanvasElement>) {
    if (!activeCapture) return
    const text = e.clipboardData.getData('text')
    if (!text) return
    e.preventDefault()
    void sendCaptureInput({ kind: 'key', type: 'insertText', text })
  }

  return {
    activeCapture,
    setActiveCapture,
    captureUrlInput,
    setCaptureUrlInput,
    currentRemoteUrl,
    hasReceivedFrame,
    setHasReceivedFrame,
    navFlags,
    captureBusy,
    captureError,
    setCaptureError,
    browserNavError,
    setBrowserNavError,
    canvasRef,
    addressInputRef,
    eventSourceRef,
    activeCaptureIdRef,
    isEditingUrlRef,
    lastSyncedRemoteUrlRef,
    syncRemoteUrl,
    closeLiveStream,
    cancelActiveCaptureSession,
    handleStartInteractiveCapture,
    handleCompleteInteractiveCapture,
    handleAddressBarNavigate,
    handleHistoryStep,
    handleBrowserReload,
    handleCanvasMouse,
    handleCanvasWheel,
    handleCanvasKeyDown,
    handleCanvasKeyUp,
    handleCanvasPaste,
  }
}

export type PersonaCaptureBrowser = ReturnType<typeof usePersonaCaptureBrowser>

/** Stream live CDP JPEG frames onto the embedded <canvas> whenever a capture session is active. */
export function usePersonaCaptureStream(capture: PersonaCaptureBrowser) {
  const {
    activeCapture,
    setActiveCapture,
    setHasReceivedFrame,
    setCaptureError,
    setBrowserNavError,
    canvasRef,
    eventSourceRef,
    activeCaptureIdRef,
    isEditingUrlRef,
    syncRemoteUrl,
    closeLiveStream,
  } = capture
  useEffect(() => {
    if (!activeCapture) {
      closeLiveStream()
      return
    }
    const es = new EventSource(
      `/_kovo/auth-capture/${encodeURIComponent(activeCapture.captureId)}/stream`,
    )
    eventSourceRef.current = es

    const handleInit = (ev: MessageEvent) => {
      try {
        const payload = JSON.parse(ev.data) as { url?: string; lastError?: string | null }
        if (payload.url) syncRemoteUrl(payload.url)
        if (typeof payload.lastError === 'string' && payload.lastError.trim()) {
          setBrowserNavError(payload.lastError.trim())
        }
      } catch {
        /* ignore */
      }
    }

    const handleFrame = (ev: MessageEvent) => {
      try {
        const frame = JSON.parse(ev.data) as { data?: string; url?: string }
        setCaptureError('')
        if (frame.url) syncRemoteUrl(frame.url)
        if (!frame.data || !canvasRef.current) return
        const img = new Image()
        img.onload = () => {
          const canvas = canvasRef.current
          if (!canvas) return
          const ctx = canvas.getContext('2d')
          if (!ctx) return
          ctx.drawImage(img, 0, 0, canvas.width, canvas.height)
          setHasReceivedFrame(true)
        }
        img.src = `data:image/jpeg;base64,${frame.data}`
      } catch {
        // Ignore malformed frame payload.
      }
    }

    const handleUrl = (ev: MessageEvent) => {
      try {
        const payload = JSON.parse(ev.data) as { url?: string }
        setCaptureError('')
        if (payload.url) syncRemoteUrl(payload.url)
      } catch {
        /* ignore */
      }
    }

    const handleNavError = (ev: MessageEvent) => {
      try {
        const payload = JSON.parse(ev.data) as { message?: string }
        const message = typeof payload.message === 'string' ? payload.message.trim() : ''
        setBrowserNavError(message)
      } catch {
        /* ignore */
      }
    }

    const handleStatus = (ev: MessageEvent) => {
      try {
        const payload = JSON.parse(ev.data) as { state?: string; reason?: string }
        if (payload.state && payload.state !== 'active') {
          closeLiveStream()
          activeCaptureIdRef.current = null
          isEditingUrlRef.current = false
          setActiveCapture(null)
          if (payload.state === 'expired') {
            setCaptureError(
              payload.reason || 'Browser sign-in session expired (5 min limit). Start again.',
            )
          }
        }
      } catch {
        /* ignore */
      }
    }

    let aborted = false
    es.addEventListener('init', handleInit as EventListener)
    es.addEventListener('frame', handleFrame as EventListener)
    es.addEventListener('url', handleUrl as EventListener)
    es.addEventListener('nav_error', handleNavError as EventListener)
    es.addEventListener('status', handleStatus as EventListener)
    es.onerror = () => {
      if (aborted) return
      void fetch('/_kovo/auth/status', {
        method: 'HEAD',
        credentials: 'same-origin',
        cache: 'no-store',
      })
        .then(res => {
          if (aborted) return
          if (res.status === 401) {
            closeLiveStream()
            activeCaptureIdRef.current = null
            setActiveCapture(null)
            setCaptureError(
              'Local session expired — open the Kovo startup bootstrap URL to sign back in.',
            )
            return
          }
          if (es.readyState === EventSource.CLOSED) {
            setCaptureError(
              'Live browser stream closed. Start sign-in again if the session expired.',
            )
          } else {
            setCaptureError('Live browser stream interrupted — reconnecting…')
          }
        })
        .catch(() => {
          if (!aborted) setCaptureError('Live browser stream interrupted — reconnecting…')
        })
    }

    return () => {
      aborted = true
      es.close()
      if (eventSourceRef.current === es) eventSourceRef.current = null
    }
  }, [activeCapture])
}
