/**
 * Failback demotion stage of the provider circuit (`provider-circuit.ts`, policy `failback`).
 *
 * Every fresh transient fault episode (stall timeout / 429 / 5xx / stream drop) demotes the profile behind its
 * non-demoted siblings for `floorMs * 2^(n-1)` (capped at `ceilingMs`), and `stickyConsecutiveStalls` consecutive
 * episodes pin the bounded `stickyCooldownMs` window. A demotion only reorders: it never sheds a profile, never moves a
 * sticky pin (KV prefix), and never opens the circuit. A success on an attempt sent after the demotion expired starts a
 * recovery that resets the episode count once it holds fault-free for one full cooldown. Episode dedup is owned by the
 * router: it notes a fault here only for a failure it counted as an independent strike.
 */
import type { PROVIDER_FAILBACK_BACKOFF_BOUNDS } from '../../core/budgets/run-safety-budgets-llm.ts'
import type { ProviderCircuitFailureKind } from './provider-circuit-failure.ts'
import type { FallbackLatencyReason } from './provider-latency.ts'

/** Transient, circuit-tripping provider-health faults that open a failback demotion episode. */
export type ProviderFailbackFaultKind = 'stall_timeout' | 'rate_limited' | 'server' | 'stream_drop'

/** Failback demotion bounds (`PROVIDER_FAILBACK_BACKOFF_BOUNDS`). */
export type ProviderFailbackPolicy = {
  readonly [K in keyof typeof PROVIDER_FAILBACK_BACKOFF_BOUNDS]: number
}

/** A failback state transition, returned to the caller for typed telemetry (the router itself never does I/O). */
export type ProviderFailbackEvent =
  | {
      readonly kind: 'demoted'
      readonly profileId: string
      readonly fault: ProviderFailbackFaultKind
      readonly consecutiveFaults: number
      readonly cooldownMs: number
      readonly sticky: boolean
      readonly stickyConsecutiveFaults: number
    }
  | {
      readonly kind: 'recovered'
      readonly profileId: string
      readonly priorConsecutiveFaults: number
    }

/** The leading candidate was demoted behind a healthy sibling (failback suppressed). */
export interface ProviderFailbackDemotedLead {
  readonly profileId: string
  readonly toProfileId: string
}

/** A session's fallback pin released at a turn boundary in favor of its higher-priority lead. */
export type ProviderFailbackRelease = FallbackLatencyReason & {
  readonly sessionKey: string
  readonly fromProfileId: string
  readonly toProfileId: string
  readonly pinAgeMs: number
}

/** One failback demotion episode (`sticky`: the bounded window of a flapping profile; `cooling`: exponential). */
interface FailbackDemotion {
  readonly kind: 'cooling' | 'sticky'
  readonly consecutiveFaults: number
  /** The fault that opened this window; a fault inside an active sticky window does not move it. */
  readonly lastFaultAtMs: number
  /**
   * Start of the capped hold behind a slow fallback: `lastFaultAtMs`, until a fault arrives after that hold ran out (the
   * profile was retried and failed again), which starts a new hold without extending the sticky window.
   */
  readonly holdFromMs: number
  readonly cooldownMs: number
  readonly recoveredAtMs: number | null
}

/** Per-profile failback state; `demotion` is `null` while the profile is a healthy failback target. */
export interface FailbackDemotionState {
  demotion: FailbackDemotion | null
}

export function createFailbackDemotionState(): FailbackDemotionState {
  return { demotion: null }
}

/**
 * The failback episode kind of a recorded provider failure, or `null` when it is no failback evidence: quota / auth are
 * hard-failure custody (`HardFailedProfiles`), a prompt overflow is request-shaped, and `other` is untyped.
 */
export function failbackFaultKind(
  kind: ProviderCircuitFailureKind,
): ProviderFailbackFaultKind | null {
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
    case 'request_rejected':
    case 'request_size_limit':
    case 'no_allowed_host':
    case 'other':
      return null
    default: {
      const unhandled: never = kind
      throw new Error(`unhandled provider failure kind: ${String(unhandled)}`)
    }
  }
}

/** Drop (and report) a demotion whose post-expiry recovery held fault-free for one full escalated cooldown. */
function settle(
  providerId: string,
  state: FailbackDemotionState,
  now: number,
  events: ProviderFailbackEvent[],
): FailbackDemotion | null {
  const d = state.demotion
  if (d === null || d.recoveredAtMs === null || now - d.recoveredAtMs < d.cooldownMs) return d
  state.demotion = null
  events.push({
    kind: 'recovered',
    profileId: providerId,
    priorConsecutiveFaults: d.consecutiveFaults,
  })
  return null
}

/**
 * Escalate the demotion for ONE independent fault episode (the circuit already deduplicated overlapping evidence).
 * Returns the transitions for telemetry; a non-failback kind or a `null` policy is a no-op. A fault inside an active sticky
 * window never slides that window; `holdMs` is the capped hold (`effectiveFailbackDemotedUntilMs`) it may restart.
 */
export function noteFailbackFaultEpisode(
  policy: ProviderFailbackPolicy | null,
  providerId: string,
  state: FailbackDemotionState,
  kind: ProviderCircuitFailureKind,
  now: number,
  holdMs: number = policy?.floorMs ?? 0,
): ProviderFailbackEvent[] {
  const fault = failbackFaultKind(kind)
  if (policy === null || fault === null) return []
  const events: ProviderFailbackEvent[] = []
  const prior = settle(providerId, state, now, events)
  const consecutiveFaults = (prior?.consecutiveFaults ?? 0) + 1
  const sticky = consecutiveFaults >= policy.stickyConsecutiveStalls
  const cooldownMs = sticky
    ? policy.stickyCooldownMs
    : Math.min(policy.ceilingMs, policy.floorMs * 2 ** (consecutiveFaults - 1))
  const active =
    prior?.kind === 'sticky' && now < prior.lastFaultAtMs + prior.cooldownMs ? prior : null
  state.demotion = {
    kind: sticky ? 'sticky' : 'cooling',
    consecutiveFaults,
    lastFaultAtMs: active?.lastFaultAtMs ?? now,
    holdFromMs: active !== null && now < active.holdFromMs + holdMs ? active.holdFromMs : now,
    cooldownMs,
    recoveredAtMs: null,
  }
  events.push({
    kind: 'demoted',
    profileId: providerId,
    fault,
    consecutiveFaults,
    cooldownMs,
    sticky,
    stickyConsecutiveFaults: policy.stickyConsecutiveStalls,
  })
  return events
}

/** Note a served turn: only an attempt sent after the demotion expired is a recovery probe (the reset waits for it). */
export function noteFailbackSuccess(
  policy: ProviderFailbackPolicy | null,
  providerId: string,
  state: FailbackDemotionState,
  startedAtMs: number,
  now: number,
): ProviderFailbackEvent[] {
  if (policy === null) return []
  const events: ProviderFailbackEvent[] = []
  const d = settle(providerId, state, now, events)
  if (d !== null && d.recoveredAtMs === null && startedAtMs >= d.lastFaultAtMs + d.cooldownMs)
    state.demotion = { ...d, recoveredAtMs: now }
  return events
}

/** When a profile's current failback demotion expires (`-Infinity` when it was never demoted). */
export function failbackDemotedUntilMs(state: FailbackDemotionState | undefined): number {
  const d = state?.demotion
  return d ? d.lastFaultAtMs + d.cooldownMs : Number.NEGATIVE_INFINITY
}

/**
 * When the demotion stops holding the profile back: its full expiry, or `capCooldownMs` after the hold started when that
 * is sooner (the only alternative is a slow fallback, so waiting out the whole window costs more than one retry).
 */
export function effectiveFailbackDemotedUntilMs(
  state: FailbackDemotionState | undefined,
  capCooldownMs?: number,
): number {
  const untilMs = failbackDemotedUntilMs(state)
  const d = state?.demotion
  return d && capCooldownMs !== undefined
    ? Math.min(untilMs, d.holdFromMs + capCooldownMs)
    : untilMs
}

/**
 * Stable failback partition: non-demoted candidates first, demoted ones after them (never dropped), the earliest-
 * expiring demotion leading the tail (and the whole list when every candidate is demoted: fail-available).
 * `demotedUntilOf` overrides when a demotion ends (the router's latency-aware cap).
 */
export function rankFailbackCandidates<T extends { readonly id: string }>(
  policy: ProviderFailbackPolicy | null,
  candidates: readonly T[],
  stateOf: (id: string) => FailbackDemotionState | undefined,
  now: number,
  demotedUntilOf: (id: string) => number = id => failbackDemotedUntilMs(stateOf(id)),
): { readonly ranked: readonly T[]; readonly failbackDemoted: ProviderFailbackDemotedLead | null } {
  if (policy === null || candidates.length < 2) return { ranked: candidates, failbackDemoted: null }
  const lead: T[] = []
  const demoted: { readonly c: T; readonly until: number }[] = []
  for (const c of candidates) {
    const until = demotedUntilOf(c.id)
    if (now < until) demoted.push({ c, until })
    else lead.push(c)
  }
  if (demoted.length === 0) return { ranked: candidates, failbackDemoted: null }
  const tail = demoted.sort((a, b) => a.until - b.until).map(d => d.c)
  const first = candidates[0]!
  const failbackDemoted =
    lead.length > 0 && lead[0] !== first ? { profileId: first.id, toProfileId: lead[0]!.id } : null
  return { ranked: [...lead, ...tail], failbackDemoted }
}
