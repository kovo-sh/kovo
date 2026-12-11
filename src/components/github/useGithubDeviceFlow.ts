import { useCallback, useEffect, useRef, useState } from 'react'
import {
  cancelGithubDeviceFlowAction,
  pollGithubDeviceFlowAction,
  startGithubDeviceFlowAction,
} from '../../actions.ts'
import { backoffDelayMs, DEVICE_FLOW_POLL_BACKOFF } from '../retry-backoff.ts'
import { classifyDeviceFlowPoll, classifyDeviceFlowPollFailure, retryingCopy } from './device-flow-poll.ts'
import type { DeviceFlowPollStep } from './device-flow-poll.ts'

/** The one-time code and polling parameters returned when a GitHub Device Flow starts. */
export type ActiveDeviceFlow = Awaited<ReturnType<typeof startGithubDeviceFlowAction>>

/** Poll result after the operator approves the app on GitHub. */
export type GithubDeviceFlowAuthorized = Extract<
  Awaited<ReturnType<typeof pollGithubDeviceFlowAction>>,
  { status: 'authorized' }
>

export interface UseGithubDeviceFlowOptions {
  /** Whether the server has a GitHub App Client ID available for one-click sign-in (true by default via Kovo Security). */
  configured?: boolean
  /** Block starting or cancelling while another action on the screen is in flight. */
  disabled?: boolean
  /** Called after GitHub approves the sign-in and the account status is refreshed. */
  onAuthorized: (result: GithubDeviceFlowAuthorized) => void | Promise<void>
  /** Optional hook fired just before a new flow starts, e.g. to clear a notice. */
  onStart?: () => void
}

export interface GithubDeviceFlowState {
  flow: ActiveDeviceFlow | null
  starting: boolean
  codeCopied: boolean
  error: string
  clientId: string
  setClientId: (value: string) => void
  clearError: () => void
  start: () => Promise<void>
  cancel: () => Promise<void>
  copyCode: () => Promise<void>
}

/** Best-effort server cleanup; local state is already reset and the server TTL reaps anything missed. */
function cancelFlowQuietly(flowId: string): Promise<void> {
  return cancelGithubDeviceFlowAction({ data: { flowId } }).then(() => undefined, () => undefined)
}

function clipboardWrite(text: string): Promise<boolean> {
  if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) return Promise.resolve(false)
  return navigator.clipboard.writeText(text).then(() => true).catch(() => false)
}

/**
 * Shared GitHub App Device Flow state machine: start, poll, cancel, and copy the
 * one-time code. Consumers own account refresh and notices via `onAuthorized`.
 */
export function useGithubDeviceFlow({
  configured = true,
  disabled = false,
  onAuthorized,
  onStart,
}: UseGithubDeviceFlowOptions): GithubDeviceFlowState {
  const [flow, setFlow] = useState<ActiveDeviceFlow | null>(null)
  const [clientId, setClientIdState] = useState('')
  const [starting, setStarting] = useState(false)
  const [codeCopied, setCodeCopied] = useState(false)
  const [error, setError] = useState('')

  // Keep callbacks fresh without restarting the polling timer on every render.
  const callbacksRef = useRef({ onAuthorized })
  callbacksRef.current = { onAuthorized }

  const flowId = flow?.flowId ?? null
  const intervalSec = flow?.intervalSec ?? 5
  const expiresInSec = flow?.expiresIn ?? 0

  // Cancel the server-side flow if the screen unmounts mid-sign-in (P2-16).
  const activeFlowIdRef = useRef<string | null>(null)
  activeFlowIdRef.current = flowId
  // Wall-clock start of the active flow, so a slow_down restart does not push GitHub's expiry back.
  const flowStartedAtRef = useRef(0)
  // A start request can resolve after unmount; it must cancel its own server flow instead of orphaning it.
  const unmountedRef = useRef(false)
  useEffect(() => {
    unmountedRef.current = false
    return () => {
      unmountedRef.current = true
      const pending = activeFlowIdRef.current
      activeFlowIdRef.current = null
      if (pending) void cancelFlowQuietly(pending)
    }
  }, [])

  useEffect(() => {
    if (!flowId) return
    let cancelled = false
    let timer: ReturnType<typeof setTimeout> | undefined
    let failures = 0
    const deadlineMs = flowStartedAtRef.current + expiresInSec * 1000

    const scheduleNext = (delayMs: number) => {
      if (cancelled) return
      timer = setTimeout(() => { void pollOnce() }, Math.max(1000, delayMs))
    }

    const terminate = (message: string) => {
      activeFlowIdRef.current = null
      setFlow(null)
      setError(message)
    }

    const apply = async (step: DeviceFlowPollStep) => {
      if (step.kind === 'wait') {
        failures = 0
        setError('')
        if (step.slowDown) {
          setFlow(prev => (prev && prev.flowId === flowId ? { ...prev, intervalSec: step.intervalSec } : prev))
        }
        scheduleNext(step.intervalSec * 1000)
      } else if (step.kind === 'retry') {
        // Transient (network, 5xx, 429): keep the flow alive and back off until GitHub's own expiry.
        if (expiresInSec > 0 && Date.now() >= deadlineMs) {
          terminate('GitHub device code expired. Start sign-in again.')
          return
        }
        setError(retryingCopy(step.message))
        scheduleNext(Math.max(intervalSec * 1000, backoffDelayMs(failures++, DEVICE_FLOW_POLL_BACKOFF)))
      } else if (step.kind === 'terminal') {
        terminate(step.message)
      } else {
        activeFlowIdRef.current = null
        setFlow(null)
        setCodeCopied(false)
        setClientIdState('')
        setError('')
        await callbacksRef.current.onAuthorized(step.result)
      }
    }

    const pollOnce = async () => {
      if (cancelled) return
      let step: DeviceFlowPollStep
      try {
        step = classifyDeviceFlowPoll(await pollGithubDeviceFlowAction({ data: { flowId } }))
      } catch (err) {
        step = classifyDeviceFlowPollFailure(err)
      }
      if (!cancelled) await apply(step)
    }

    scheduleNext(intervalSec * 1000)
    return () => {
      cancelled = true
      if (timer) clearTimeout(timer)
    }
  }, [flowId, intervalSec, expiresInSec])

  const setClientId = useCallback((value: string) => {
    setClientIdState(value)
    setError('')
  }, [])

  const clearError = useCallback(() => setError(''), [])

  const start = useCallback(async () => {
    if (starting || disabled) return
    const trimmed = clientId.trim()
    if (trimmed.length > 0 && trimmed.length < 6) {
      setError('Enter a valid GitHub App Client ID (at least 6 characters).')
      return
    }
    if (!configured && trimmed.length < 6) {
      setError('Enter your GitHub App Client ID to start sign-in.')
      return
    }
    onStart?.()
    setStarting(true)
    setError('')
    setCodeCopied(false)
    try {
      const started = await startGithubDeviceFlowAction({
        data: trimmed ? { clientId: trimmed } : undefined,
      })
      if (unmountedRef.current) {
        void cancelFlowQuietly(started.flowId)
        return
      }
      activeFlowIdRef.current = started.flowId
      flowStartedAtRef.current = Date.now()
      setFlow(started)
    } catch (err) {
      if (!unmountedRef.current) setError(err instanceof Error ? err.message : 'Could not start GitHub sign-in.')
    } finally {
      if (!unmountedRef.current) setStarting(false)
    }
  }, [clientId, configured, disabled, onStart, starting])

  const cancel = useCallback(async () => {
    const activeId = flow?.flowId
    activeFlowIdRef.current = null
    setFlow(null)
    setCodeCopied(false)
    setError('')
    if (activeId) await cancelFlowQuietly(activeId)
  }, [flow?.flowId])

  const copyCode = useCallback(async () => {
    if (!flow) return
    setCodeCopied(await clipboardWrite(flow.userCode))
  }, [flow])

  return {
    flow,
    starting,
    codeCopied,
    error,
    clientId,
    setClientId,
    clearError,
    start,
    cancel,
    copyCode,
  }
}
