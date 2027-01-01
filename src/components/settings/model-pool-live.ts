import { useRouter } from '@tanstack/react-router'
import { useCallback, useEffect, useRef, useState } from 'react'
import { listModels, setModelProfilePriorities } from '../../actions.ts'
import type { PublicModelProfile } from '../../domain.ts'
import { operatorErrorCopy } from '../run/format.ts'
import { failoverPriorities } from '../../model-pool-presets.ts'

/** A circuit that is open or half-open needs live polling until it closes again. */
function needsHealthWatch(profile: PublicModelProfile): boolean {
  return profile.enabled && profile.healthState !== 'closed'
}

export const HEALTH_POLL_MS = 10_000
const COOLDOWN_TICK_MS = 1_000

/** Shared 1s clock, running only while a cooldown is counting down. */
function useCooldownClock(active: boolean): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (!active) return
    setNow(Date.now())
    const timer = window.setInterval(() => setNow(Date.now()), COOLDOWN_TICK_MS)
    return () => window.clearInterval(timer)
  }, [active])
  return now
}

/** Move one profile `delta` places in the ranked list (null when it would leave the list). */
function moveProfile(
  list: readonly PublicModelProfile[],
  index: number,
  delta: -1 | 1,
): PublicModelProfile[] | null {
  const target = index + delta
  if (index < 0 || target < 0 || target >= list.length) return null
  const next = [...list]
  const [moved] = next.splice(index, 1)
  next.splice(target, 0, moved!)
  const priorities = failoverPriorities(next.length)
  return next.map((profile, rank) => ({ ...profile, priority: priorities[rank]! }))
}

interface LiveProfiles {
  profiles: PublicModelProfile[]
  /** Why the last poll failed, so `profiles` may be out of date; `null` when they are current. */
  stale: string | null
  now: number
  reordering: boolean
  reorderError: string
  reorder: (profileId: string, delta: -1 | 1) => Promise<boolean>
}

/**
 * The model pool as shown on screen: loader data, refreshed every 10s (paused while the tab is
 * hidden) whenever a circuit is open / half-open, with optimistic reorders rolled back on error.
 * Polls read only `listModels`, so workspace / GitHub drafts are never revalidated underneath.
 */
export function useLiveProfiles(loaderProfiles: PublicModelProfile[]): LiveProfiles {
  const router = useRouter()
  const [override, setOverride] = useState<{
    source: PublicModelProfile[]
    profiles: PublicModelProfile[]
  }>()
  const [failedPoll, setFailedPoll] = useState<{ source: PublicModelProfile[]; reason: string }>()
  const [reordering, setReordering] = useState(false)
  const [reorderError, setReorderError] = useState('')
  const reorderingRef = useRef(false)
  const sourceRef = useRef(loaderProfiles)
  sourceRef.current = loaderProfiles
  const profiles =
    override && override.source === loaderProfiles ? override.profiles : loaderProfiles
  const watching = profiles.some(needsHealthWatch)
  const counting = profiles.some(
    p => p.enabled && p.healthState === 'open' && Boolean(p.cooldownUntil),
  )
  const now = useCooldownClock(counting)
  const expired = profiles.filter(
    p =>
      p.enabled && p.healthState === 'open' && p.cooldownUntil !== null && p.cooldownUntil <= now,
  ).length

  const poll = useCallback(async () => {
    if (typeof document !== 'undefined' && document.hidden) return
    try {
      const next = await listModels()
      setFailedPoll(undefined)
      if (!reorderingRef.current) setOverride({ source: sourceRef.current, profiles: next })
    } catch (failure) {
      // Keep the last known pool; the next tick retries.
      setFailedPoll({ source: sourceRef.current, reason: operatorErrorCopy(failure) })
    }
  }, [])

  useEffect(() => {
    if (!watching) return
    const timer = window.setInterval(() => void poll(), HEALTH_POLL_MS)
    const onVisible = () => {
      if (!document.hidden) void poll()
    }
    document.addEventListener('visibilitychange', onVisible)
    return () => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', onVisible)
    }
  }, [watching, poll])

  // A countdown that reaches zero flips the circuit to half-open server-side: fetch it now.
  useEffect(() => {
    if (expired > 0) void poll()
  }, [expired, poll])

  const reorder = useCallback(
    async (profileId: string, delta: -1 | 1) => {
      const previous = profiles
      const next = moveProfile(
        previous,
        previous.findIndex(p => p.id === profileId),
        delta,
      )
      if (!next || reorderingRef.current) return false
      reorderingRef.current = true
      setReordering(true)
      setReorderError('')
      setOverride({ source: sourceRef.current, profiles: next })
      try {
        await setModelProfilePriorities({ data: { order: next.map(p => p.id) } })
        await router.invalidate()
        return true
      } catch (failure) {
        setOverride({ source: sourceRef.current, profiles: previous })
        setReorderError(
          failure instanceof Error ? failure.message : 'Kovo could not save the failover order.',
        )
        return false
      } finally {
        reorderingRef.current = false
        setReordering(false)
      }
    },
    [profiles, router],
  )

  const stale = failedPoll?.source === loaderProfiles ? failedPoll.reason : null
  return { profiles, stale, now, reordering, reorderError, reorder }
}

export function poolSummary(profiles: PublicModelProfile[]): {
  label: string
  tone: 'ok' | 'warn' | 'danger' | 'neutral'
} {
  const enabled = profiles.filter(p => p.enabled)
  if (enabled.length === 0) return { label: 'No model enabled', tone: 'warn' }
  const openCount = enabled.filter(p => p.healthState === 'open').length
  const halfCount = enabled.filter(p => p.healthState === 'half_open').length
  if (openCount === enabled.length)
    return {
      label: `All models unavailable · ${enabled.length} of ${profiles.length}`,
      tone: 'danger',
    }
  if (openCount > 0)
    return {
      label: `${openCount} unavailable · ${enabled.length} of ${profiles.length} enabled`,
      tone: 'warn',
    }
  if (halfCount > 0)
    return {
      label: `${halfCount} recovering · ${enabled.length} of ${profiles.length} enabled`,
      tone: 'warn',
    }
  return { label: `Ready · ${enabled.length} of ${profiles.length} enabled`, tone: 'ok' }
}

export function toneDotClass(tone: 'ok' | 'warn' | 'bad' | 'danger' | 'off' | 'neutral'): string {
  switch (tone) {
    case 'ok':
      return 'bg-ok'
    case 'warn':
      return 'bg-warn'
    case 'bad':
    case 'danger':
      return 'bg-danger'
    case 'off':
    case 'neutral':
      return 'bg-fg-faint'
  }
}
