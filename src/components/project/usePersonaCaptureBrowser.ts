import { useEffect, useReducer, useRef, useState } from 'react'
import type { Dispatch, SetStateAction } from 'react'
import { getKeyModifiers, parseOriginList } from './persona-form-model.ts'
import type { ActiveCaptureSession, CaptureSummary } from './persona-form-model.ts'
import { CLOSED, nextHistory, stepTo, viewOf } from './sign-in-browser-history.ts'
import type { Step } from './sign-in-browser-history.ts'
import type { ProjectLoaderData } from './types.ts'

const STREAM_INTERRUPTED_ERROR = 'Live browser stream interrupted — reconnecting…'
const SECOND_SIGN_IN_NOTICE =
  'This app also signs requests with headers that one sign-in cannot confirm. Sign in once more with the same account to save them.'
const STREAM_CLOSED_ERROR =
  'Live browser stream closed. Start sign-in again if the session expired.'

const NO_ADDRESS_ERROR = 'The interactive browser did not say which page it opened.'
const NAVIGATION_WORDS = {
  refused: 'Navigation failed',
  unreachable:
    'Could not deliver navigation request to the interactive browser — check your connection.',
}
const INPUT_WORDS = {
  refused: 'Browser input failed',
  unreachable: 'Could not deliver input to the interactive browser — check your connection.',
}

/** What came of one input. `session_over`: its browser is closed, and the page already says so. */
type InputAnswer =
  /** `url` is empty when the answer names no page. */
  | { readonly kind: 'done'; readonly url: string }
  | { readonly kind: 'failed'; readonly message: string }
  | { readonly kind: 'session_over' }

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
  capturedToken: string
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
    capturedToken,
    setCapturedToken,
    setImportedStorageStateJson,
    setImportJsonText,
    setCapturedSummary,
  } = form
  const [activeCapture, setActiveCapture] = useState<ActiveCaptureSession | null>(null)
  const [history, tellHistory] = useReducer(nextHistory, CLOSED)
  const [hasReceivedFrame, setHasReceivedFrame] = useState(false)
  const [captureBusy, setCaptureBusy] = useState(false)
  const [captureError, setCaptureError] = useState('')
  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const addressInputRef = useRef<HTMLInputElement | null>(null)
  const eventSourceRef = useRef<EventSource | null>(null)
  const lastMoveSentRef = useRef(0)
  const activeCaptureIdRef = useRef<string | null>(null)
  /** Non-hover inputs (keys, clicks, navigation) are delivered strictly in order, one POST at a time. */
  const inputChainRef = useRef<Promise<void>>(Promise.resolve())
  /** The last capture's token while it waits for a second sign-in of the same account. */
  const secondSignInOfRef = useRef('')
  /** Bumped on every cancel/unmount so a `/start` that resolves afterwards cancels its orphaned session. */
  const captureGenerationRef = useRef(0)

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

  /** Drops all live-session state (stream, id, address bar, history) without touching the server. */
  function resetLiveState() {
    closeLiveStream()
    activeCaptureIdRef.current = null
    tellHistory({ kind: 'closed' })
    setHasReceivedFrame(false)
    setActiveCapture(null)
  }

  async function postCaptureCancel(captureId: string) {
    try {
      await fetch(`/_kovo/auth-capture/${encodeURIComponent(captureId)}/cancel`, {
        method: 'POST',
        credentials: 'same-origin',
      })
    } catch {
      // Best-effort cleanup on close/cancel; the server TTL reaps anything we fail to reach.
    }
  }

  async function cancelActiveCaptureSession(captureId?: string | null) {
    const idToCancel = captureId ?? activeCaptureIdRef.current
    captureGenerationRef.current += 1
    resetLiveState()
    if (idToCancel) await postCaptureCancel(idToCancel)
  }

  async function handleStartInteractiveCapture() {
    const allowlist = parseOriginList(origins)
    const targetOrigin = effectiveStartOrigin || allowlist[0] || defaultProjectOrigins[0]
    if (!targetOrigin) {
      setCaptureError('Add at least one allowed site origin in Advanced configuration first.')
      setAdvancedOpen(true)
      return
    }
    // Pairs once, and only while the first capture is still the one staged in this form.
    const secondSignInOf = capturedToken === secondSignInOfRef.current ? capturedToken : ''
    secondSignInOfRef.current = ''
    const mergedAllowlist = [...new Set([targetOrigin, ...allowlist, ...defaultProjectOrigins])]
    setCaptureBusy(true)
    setCaptureError('')
    try {
      await cancelActiveCaptureSession()
      const generation = captureGenerationRef.current
      const res = await fetch('/_kovo/auth-capture/start', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          projectId: project.id,
          targetOrigin,
          allowedOrigins: mergedAllowlist,
          ...(secondSignInOf ? { secondSignInOf } : {}),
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
      if (generation !== captureGenerationRef.current) {
        // Dialog closed / unmounted / restarted while /start was in flight: release the orphan session.
        await postCaptureCancel(payload.captureId)
        return
      }
      resetLiveState()
      activeCaptureIdRef.current = payload.captureId
      tellHistory({
        kind: 'opened',
        url: payload.currentUrl || targetOrigin,
        problem: payload.lastError ?? '',
      })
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
      resetLiveState()
      setCapturedToken(payload.captureToken)
      secondSignInOfRef.current = payload.summary?.needsSecondSignIn ? payload.captureToken : ''
      if (payload.summary?.needsSecondSignIn) setCaptureError(SECOND_SIGN_IN_NOTICE)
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

  /** Every input but a hover move waits for the one before it, so typed secrets and press/release pairs arrive in order. */
  function inOrder(send: () => Promise<void>) {
    inputChainRef.current = inputChainRef.current.then(send)
  }

  function sendCaptureInput(body: Record<string, unknown>) {
    const id = activeCaptureIdRef.current
    if (!id) return
    // Dropping or reordering hover moves is harmless, so a failed one is not worth a message.
    if (body.kind === 'mouse' && body.type === 'mouseMoved') {
      void deliverCaptureInput(id, body, INPUT_WORDS)
      return
    }
    inOrder(async () => {
      const answer = await deliverCaptureInput(id, body, INPUT_WORDS)
      if (answer.kind === 'failed') setCaptureError(answer.message)
    })
  }

  function takeStep(step: Step) {
    const id = activeCaptureIdRef.current
    if (!id) return
    setCaptureError('')
    tellHistory({ kind: 'began', step })
    inOrder(async () => {
      const body = { kind: 'navigate', url: step.url }
      const answer = await deliverCaptureInput(id, body, NAVIGATION_WORDS)
      if (answer.kind === 'session_over') return
      if (answer.kind === 'failed') tellHistory({ kind: 'failed', step, message: answer.message })
      else if (answer.url) tellHistory({ kind: 'arrived', step, url: answer.url })
      else tellHistory({ kind: 'failed', step, message: NO_ADDRESS_ERROR })
    })
  }

  /** Sends one input to the browser it was meant for; the answer of a browser that is closed by now changes nothing. */
  async function deliverCaptureInput(
    id: string,
    body: Record<string, unknown>,
    words: typeof INPUT_WORDS,
  ): Promise<InputAnswer> {
    if (activeCaptureIdRef.current !== id) return { kind: 'session_over' }
    let res: Response
    try {
      res = await fetch(`/_kovo/auth-capture/${encodeURIComponent(id)}/input`, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      })
    } catch {
      return { kind: 'failed', message: words.unreachable }
    }
    const data = (await res.json().catch(() => ({}))) as { url?: string; error?: string }
    if (activeCaptureIdRef.current !== id) return { kind: 'session_over' }
    if (res.ok) return { kind: 'done', url: data.url ?? '' }
    if (res.status === 401 || res.status === 404) {
      resetLiveState()
      setCaptureError(
        res.status === 401
          ? 'Local session expired — open the Kovo startup bootstrap URL to sign back in.'
          : data.error || 'Browser sign-in session ended or expired. Start again.',
      )
      return { kind: 'session_over' }
    }
    return { kind: 'failed', message: data.error || `${words.refused} (HTTP ${res.status}).` }
  }

  function handleAddressBarNavigate(rawUrl: string) {
    const url = resolveNavigationTarget(rawUrl)
    if (!url) return
    takeStep({ kind: 'open', url })
    addressInputRef.current?.blur()
  }

  function handleHistoryStep(where: 'back' | 'forward' | 'reload') {
    const step = stepTo(history, where)
    if (step !== 'nowhere') takeStep(step)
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
    sendCaptureInput({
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
    sendCaptureInput({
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
      sendCaptureInput({ kind: 'key', type: 'insertText', text: e.key })
      return
    }
    sendCaptureInput({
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
    sendCaptureInput({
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
    sendCaptureInput({ kind: 'key', type: 'insertText', text })
  }

  return {
    activeCapture,
    history: viewOf(history),
    tellHistory,
    hasReceivedFrame,
    setHasReceivedFrame,
    captureBusy,
    captureError,
    setCaptureError,
    canvasRef,
    addressInputRef,
    eventSourceRef,
    closeLiveStream,
    resetLiveState,
    cancelActiveCaptureSession,
    handleStartInteractiveCapture,
    handleCompleteInteractiveCapture,
    handleAddressBarNavigate,
    handleHistoryStep,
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
    setHasReceivedFrame,
    setCaptureError,
    tellHistory,
    canvasRef,
    eventSourceRef,
    closeLiveStream,
    resetLiveState,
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

    // A live frame proves the stream recovered; it must not wipe input / capture errors.
    const clearStreamHealthError = () =>
      setCaptureError(prev =>
        prev === STREAM_INTERRUPTED_ERROR || prev === STREAM_CLOSED_ERROR ? '' : prev,
      )

    const showPage = (url: string) => tellHistory({ kind: 'seen', url: url.trim() })

    const handleInit = (ev: MessageEvent) => {
      try {
        const payload = JSON.parse(ev.data) as { url?: string; lastError?: string | null }
        if (payload.url) showPage(payload.url)
        if (typeof payload.lastError === 'string' && payload.lastError.trim()) {
          tellHistory({ kind: 'reported', message: payload.lastError.trim() })
        }
      } catch {
        /* ignore */
      }
    }

    const handleFrame = (ev: MessageEvent) => {
      try {
        const frame = JSON.parse(ev.data) as { data?: string; url?: string }
        clearStreamHealthError()
        if (frame.url) showPage(frame.url)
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
        clearStreamHealthError()
        if (payload.url) showPage(payload.url)
      } catch {
        /* ignore */
      }
    }

    const handleNavError = (ev: MessageEvent) => {
      try {
        const payload = JSON.parse(ev.data) as { message?: string }
        const message = typeof payload.message === 'string' ? payload.message.trim() : ''
        tellHistory({ kind: 'reported', message })
      } catch {
        /* ignore */
      }
    }

    const handleStatus = (ev: MessageEvent) => {
      try {
        const payload = JSON.parse(ev.data) as { state?: string; reason?: string }
        if (payload.state && payload.state !== 'active') {
          resetLiveState()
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
            resetLiveState()
            setCaptureError(
              'Local session expired — open the Kovo startup bootstrap URL to sign back in.',
            )
            return
          }
          if (es.readyState === EventSource.CLOSED) {
            setCaptureError(STREAM_CLOSED_ERROR)
          } else {
            setCaptureError(STREAM_INTERRUPTED_ERROR)
          }
        })
        .catch(() => {
          if (!aborted) setCaptureError(STREAM_INTERRUPTED_ERROR)
        })
    }

    return () => {
      aborted = true
      es.close()
      if (eventSourceRef.current === es) eventSourceRef.current = null
    }
  }, [activeCapture])
}
