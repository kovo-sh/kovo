/**
 * Run-scoped sticky / exponential failback backoff for flapping provider profiles (live v9 turn driver).
 *
 * The run-shared circuit (`run-provider-circuit.ts`) decides whether a profile can be routed at all. Once a tripped
 * primary's circuit cools down (30s for a 429), every pinned session fails back to it. A primary that keeps failing
 * then costs one failure plus one cold-prefill failover per recovery. Canary runs showed 10-34 failovers per app.
 *
 * Every circuit-tripping transient fault (`FailbackBackoffFaultKind`: stall timeout, 429, 5xx, stream drop) is a
 * backoff episode ("stall" below). Coordinated sibling preemptions are never one: the preempting turn's own fault
 * is the single episode, and the preempted hop is recorded under `PROVIDER_FAILOVER_SIBLING_PREEMPTED_COUNTER`.
 *
 * This ledger decides which profile is preferred. It never removes one from the turn:
 *   - each fresh stall episode on a profile demotes it behind its non-demoted siblings for
 *     `floorMs * 2^(n-1)` (capped at `ceilingMs`). A demoted profile is never a failback target, but it stays a
 *     last-resort hop, so routing keeps every profile available;
 *   - at `stickyConsecutiveStalls` consecutive episodes (a flapping profile) the demotion becomes the bounded sticky
 *     window `stickyCooldownMs`: turns route straight to the healthy sibling instead of re-stalling on it every turn.
 *     Once the window expires the profile may be probed again; a further stall re-arms the sticky window;
 *   - a success on an attempt started after the cooldown expired starts a recovery. If the profile then runs
 *     stall-free for one full cooldown, the counter resets and the entry is dropped. A stall during that hold counts
 *     as consecutive, so an intermittently stalling primary still escalates to sticky;
 *   - when every candidate is demoted the turn still routes (fail-available), earliest-expiring demotion first.
 *
 * A stall or success on an attempt that was already in flight before the latest escalation is evidence from the same
 * episode. It never escalates or resets (parallel siblings stalling together count once).
 *
 * State lives in closures owned by the run's single turn driver (one entry per pool profile at most), so nothing leaks
 * across runs. It only reorders candidates and never touches prompt messages or the KV prefix.
 */
import type { PROVIDER_FAILBACK_BACKOFF_BOUNDS } from '../core/budgets/run-safety-budgets-llm.ts'
import type { Run, Store } from '../store.ts'
import { assertNever } from './coding-swarm/seam-contracts.ts'
import type { ProviderCircuitFailureKind } from './provider-circuit-breaker.ts'

/** Live-trace counter: a turn whose leading profile was demoted behind a healthy sibling (failback suppressed). */
export const PROVIDER_FAILBACK_DEMOTED_COUNTER = 'provider.failback_backoff_demoted'
/** Live-trace counter: a failover hop forced by a sibling's coordinated preemption (not an independent fault). */
export const PROVIDER_FAILOVER_SIBLING_PREEMPTED_COUNTER = 'provider.failover_sibling_preempted'

/** Transient, circuit-tripping provider-health faults that open a failback backoff episode. */
export type FailbackBackoffFaultKind = 'stall_timeout' | 'rate_limited' | 'server' | 'stream_drop'

/**
 * The backoff episode kind of a recorded provider failure, or `null` when it is no failback evidence: quota / auth are
 * hard-failure custody (`HardFailedProfiles`), a prompt overflow is request-shaped, and `other` is untyped.
 */
export function failbackBackoffFaultKind(
  kind: ProviderCircuitFailureKind,
): FailbackBackoffFaultKind | null {
  switch (kind) {
    case 'stall':
    case 'stall_timeout':
      return 'stall_timeout'
    case 'rate_limited':
    case 'server':
    case 'stream_drop':
      return kind
    case 'quota':
    case 'auth':
    case 'context_overflow':
    case 'other':
      return null
    default:
      return assertNever(kind, 'failbackBackoffFaultKind')
  }
}

export type ProviderFailbackBackoffPolicy = {
  readonly [K in keyof typeof PROVIDER_FAILBACK_BACKOFF_BOUNDS]: number
}

/** Turn coordinates stamped on telemetry. */
export interface FailbackBackoffTurnRef {
  readonly asset: { readonly assetId: string }
  readonly turn: number
}

export interface ProviderFailbackBackoffInput {
  readonly storage: Pick<Store, 'event'>
  readonly run: Pick<Run, 'id'>
  readonly policy: ProviderFailbackBackoffPolicy
  readonly now: () => number
  readonly bumpCounter: (key: string, detail: Readonly<Record<string, unknown>>) => void
}

export interface ProviderFailbackBackoff {
  /** Stable partition: non-demoted candidates first, demoted ones after them (never dropped). */
  route<T extends { readonly id: string }>(
    candidates: readonly T[],
    ref: FailbackBackoffTurnRef,
  ): T[]
  /** A transient provider-health fault on `profileId` (attempt began at `attemptStartedAtMs`). */
  noteFault(
    profileId: string,
    fault: FailbackBackoffFaultKind,
    attemptStartedAtMs: number,
    ref: FailbackBackoffTurnRef,
  ): void
  /** A served turn on `profileId` (attempt began at `attemptStartedAtMs`). */
  noteSuccess(profileId: string, attemptStartedAtMs: number, ref: FailbackBackoffTurnRef): void
}

interface BackoffEntry {
  /** `sticky`: the bounded `stickyCooldownMs` window of a flapping profile; `cooling`: an exponential episode. */
  readonly kind: 'cooling' | 'sticky'
  readonly consecutiveStalls: number
  readonly lastStallAtMs: number
  readonly cooldownMs: number
  readonly recoveredAtMs: number | null
}

const BACKOFF_EVENT = 'v9.option7.provider_failback_backoff'
const RECOVERED_EVENT = 'v9.option7.provider_failback_backoff_recovered'

export function createProviderFailbackBackoff(
  input: ProviderFailbackBackoffInput,
): ProviderFailbackBackoff {
  const { policy, now } = input
  const entries = new Map<string, BackoffEntry>()
  const emit = (kind: string, message: string, data: Readonly<Record<string, unknown>>): void => {
    try {
      input.storage.event(input.run.id, kind, message, data)
    } catch {
      /* telemetry is additive; routing stays authoritative */
    }
  }
  /** Drop (and report) an entry whose post-cooldown recovery held stall-free for one full escalated cooldown. */
  const settle = (
    profileId: string,
    at: number,
    ref: FailbackBackoffTurnRef,
  ): BackoffEntry | undefined => {
    const entry = entries.get(profileId)
    if (
      entry === undefined ||
      entry.recoveredAtMs === null ||
      at - entry.recoveredAtMs < entry.cooldownMs
    )
      return entry
    entries.delete(profileId)
    emit(
      RECOVERED_EVENT,
      `Option 7 v9 reset the failback backoff of recovered profile ${profileId}.`,
      {
        assetId: ref.asset.assetId,
        turn: ref.turn,
        profileId,
        consecutiveStalls: 0,
        priorConsecutiveStalls: entry.consecutiveStalls,
        provider_failback_cooldown_ms: 0,
        provider_failover_sticky: false,
      },
    )
    return undefined
  }
  /** Demotion expiry of `profileId` at `at`, or `null` while it is not demoted. */
  const demotedUntil = (
    profileId: string,
    at: number,
    ref: FailbackBackoffTurnRef,
  ): number | null => {
    const entry = settle(profileId, at, ref)
    if (!entry) return null
    const until = entry.lastStallAtMs + entry.cooldownMs
    return at < until ? until : null
  }
  return {
    route(candidates, ref) {
      if (entries.size === 0 || candidates.length < 2) return [...candidates]
      const at = now()
      const lead: (typeof candidates)[number][] = []
      const demotedTail: { readonly c: (typeof candidates)[number]; readonly until: number }[] = []
      for (const c of candidates) {
        const until = demotedUntil(c.id, at, ref)
        if (until === null) lead.push(c)
        else demotedTail.push({ c, until })
      }
      // Stable sort: the earliest-expiring demotion leads the tail (and the whole turn when every profile is demoted).
      const tail = demotedTail.sort((a, b) => a.until - b.until).map(d => d.c)
      if (tail.length > 0 && lead.length > 0 && tail[0] === candidates[0]) {
        input.bumpCounter(PROVIDER_FAILBACK_DEMOTED_COUNTER, {
          assetId: ref.asset.assetId,
          turn: ref.turn,
          profileId: candidates[0]!.id,
          toProfileId: lead[0]!.id,
        })
      }
      return [...lead, ...tail]
    },
    noteFault(profileId, fault, attemptStartedAtMs, ref) {
      const at = now()
      const prior = settle(profileId, at, ref)
      if (prior && attemptStartedAtMs < prior.lastStallAtMs) return // same episode (in flight before the escalation)
      const consecutiveStalls = (prior?.consecutiveStalls ?? 0) + 1
      const sticky = consecutiveStalls >= policy.stickyConsecutiveStalls
      const cooldownMs = sticky
        ? policy.stickyCooldownMs
        : Math.min(policy.ceilingMs, policy.floorMs * 2 ** (consecutiveStalls - 1))
      entries.set(profileId, {
        kind: sticky ? 'sticky' : 'cooling',
        consecutiveStalls,
        lastStallAtMs: at,
        cooldownMs,
        recoveredAtMs: null,
      })
      const message = sticky
        ? `Option 7 v9 sticky-demoted flapping profile ${profileId} (${fault}) for ${cooldownMs}ms ` +
          `(${consecutiveStalls} consecutive faults).`
        : `Option 7 v9 demoted failing profile ${profileId} (${fault}) for ${cooldownMs}ms ` +
          `(${consecutiveStalls} consecutive fault(s)).`
      emit(BACKOFF_EVENT, message, {
        assetId: ref.asset.assetId,
        turn: ref.turn,
        profileId,
        failureKind: fault,
        consecutiveStalls,
        provider_failback_cooldown_ms: cooldownMs,
        provider_failover_sticky: sticky,
        stickyConsecutiveStalls: policy.stickyConsecutiveStalls,
      })
    },
    noteSuccess(profileId, attemptStartedAtMs, ref) {
      const at = now()
      const entry = settle(profileId, at, ref)
      if (entry === undefined || entry.recoveredAtMs !== null) return // healthy or already recovering
      // Only an attempt started after the cooldown expired is a recovery probe; the reset waits for it to hold.
      if (attemptStartedAtMs >= entry.lastStallAtMs + entry.cooldownMs)
        entries.set(profileId, { ...entry, recoveredAtMs: at })
    },
  }
}
