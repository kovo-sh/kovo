/**
 * Chain-scoped warm-specialist roster state machine.
 *
 * The v5 M5 specialist board *tool surface* (board_post / board_read / `<board_delta>`) was retired
 * with the v5–v8 worker loop (KILL-DEAD-ENGINE Tier A) and its guardrail prompt copy with the dead
 * worker-investigation scenario (BL-R5 stream 4). What remains is `WarmSpecialistController`, which
 * `ExecBoardManager` uses to mirror roster members (pause/resume on Tier 3 approvals, the 60-turn /
 * context-ceiling retirement on assignment completion, and per-run eviction).
 */
import type { BoardMemberState } from '../domain.ts'
import { normalizeBoardHandle } from '../domain.ts'

/** Soft cap: a specialist may post at most 12 times per warm session. */
export const boardPostsPerSessionLimit = 12

// ---------------------------------------------------------------------------
// Warm specialist state machine (module-level, pure in-memory)
// ---------------------------------------------------------------------------

export interface WarmSpecialistSession {
  handle: string
  sessionId: string
  state: BoardMemberState
  turnsUsed: number
  contextTokens: number
  contextWindow: number
  postsCount: number
  peerHopsUsed: number
  lastReadSeq: number
  wakeCount: number
  activeAssignmentId: string | null
  retiredReason: string | null
  createdAt: number
  lastTransitionAt: number
}

export interface WarmSpecialistInit {
  sessionId?: string
  state?: Extract<BoardMemberState, 'working' | 'waiting' | 'paused'>
  turnsUsed?: number
  contextTokens?: number
  contextWindow?: number
  postsCount?: number
  peerHopsUsed?: number
  lastReadSeq?: number
  activeAssignmentId?: string | null
}

export interface WarmSpecialistConfig {
  /** Hard turn ceiling before forced closure + retirement (SPEC: 60). */
  maxTurnsCeiling?: number
  /** Fraction of the model context window that forces closure + retirement (SPEC: ~60%). */
  contextCeilingRatio?: number
  maxPostsPerSession?: number
  defaultContextWindow?: number
  now?: () => number
}

export interface WarmTurnResult {
  state: BoardMemberState
  turnsUsed: number
  closureRequired: boolean
  retiredReason: string | null
  sessionId: string
}

/**
 * `resume` outcome: a woken member always keeps its durable sessionId (no cold start); a refusal names why (an unknown
 * handle has no session, a retired one keeps its sessionId for audit).
 */
export type WarmWakeResult =
  | { ok: true; state: 'working'; sessionId: string; keptSession: true; reason: null }
  | {
      ok: false
      state: 'retired'
      sessionId: string | null
      keptSession: false
      reason: 'retired' | 'unknown'
    }

/**
 * Chain-scoped warm-specialist lifecycle controller.
 *
 * `waiting` keeps the durable sessionId and lastReadSeq at $0 idle cost; `woken` resumes the
 * same session; context/turn ceilings force a closure summary then `retired`. Execution.ts
 * documents its hooks below but this module intentionally holds no scheduler, budget, or
 * concurrency state.
 *
 * EXECUTION_HOOKS:
 *   - after a ChainStep assignment finishes: controller.sleep(handle) or completeTurn(...)
 *   - on an evidence-backed board @mention: controller.wake(handle) → enqueue under
 *     `workerConcurrency`/budget gates; paused members require approval resume first
 *   - Tier 3 gate: pause(handle); approval/deny: resume(handle)
 *   - scope revoke / run stop / early-stop: retire(handle, reason)
 *   - when completeTurn returns closureRequired: post a closure summary, then mark retired
 */
export class WarmSpecialistController {
  private readonly sessions = new Map<string, WarmSpecialistSession>()
  private readonly config: Required<Omit<WarmSpecialistConfig, 'now'>> & { now: () => number }

  constructor(config: WarmSpecialistConfig = {}) {
    this.config = {
      maxTurnsCeiling: 60,
      contextCeilingRatio: 0.6,
      maxPostsPerSession: boardPostsPerSessionLimit,
      defaultContextWindow: 128_000,
      ...config,
      now: config.now ?? Date.now,
    }
  }

  private sessionKey(handle: string, runId?: string): string | null {
    const normalized = normalizeBoardHandle(handle)
    if (!normalized) return null
    const trimmedRun = runId?.trim()
    return trimmedRun ? `${trimmedRun}\0${normalized}` : normalized
  }

  register(handle: string, init: WarmSpecialistInit = {}, runId?: string): WarmSpecialistSession {
    const normalized = normalizeBoardHandle(handle)
    const key = this.sessionKey(handle, runId)
    if (!normalized || !key) throw new Error(`Invalid warm specialist handle "${handle}".`)
    const existing = this.sessions.get(key)
    if (existing) return { ...existing }
    const now = this.config.now()
    const session: WarmSpecialistSession = {
      handle: normalized,
      sessionId: init.sessionId ?? `warm_${normalized}_${Math.random().toString(36).slice(2, 10)}`,
      state: init.state ?? 'waiting',
      turnsUsed: Math.max(0, init.turnsUsed ?? 0),
      contextTokens: Math.max(0, init.contextTokens ?? 0),
      contextWindow: Math.max(1, init.contextWindow ?? this.config.defaultContextWindow),
      postsCount: Math.max(0, init.postsCount ?? 0),
      peerHopsUsed: Math.max(0, init.peerHopsUsed ?? 0),
      lastReadSeq: Math.max(0, init.lastReadSeq ?? 0),
      wakeCount: 0,
      activeAssignmentId: init.activeAssignmentId ?? null,
      retiredReason: null,
      createdAt: now,
      lastTransitionAt: now,
    }
    this.sessions.set(key, session)
    return { ...session }
  }
  /** working → waiting; the durable sessionId, cursor and counters are retained. */
  pause(handle: string, activeAssignmentId: string | null = null, runId?: string): WarmSpecialistSession | undefined {
    const session = this.sessions.get(this.sessionKey(handle, runId) ?? '')
    if (!session || session.state === 'retired') return session ? { ...session } : undefined
    session.state = 'paused'
    session.activeAssignmentId = activeAssignmentId
    session.lastTransitionAt = this.config.now()
    return { ...session }
  }

  resume(handle: string, activeAssignmentId?: string | null, runId?: string): WarmWakeResult {
    const session = this.sessions.get(this.sessionKey(handle, runId) ?? '')
    if (!session) return { ok: false, state: 'retired', sessionId: null, keptSession: false, reason: 'unknown' }
    if (session.state === 'retired') {
      return { ok: false, state: 'retired', sessionId: session.sessionId, keptSession: false, reason: 'retired' }
    }
    session.state = 'working'
    session.wakeCount += 1
    session.lastTransitionAt = this.config.now()
    if (activeAssignmentId !== undefined) session.activeAssignmentId = activeAssignmentId
    return { ok: true, state: 'working', sessionId: session.sessionId, keptSession: true, reason: null }
  }

  retire(handle: string, reason: string, runId?: string): WarmSpecialistSession | undefined {
    const session = this.sessions.get(this.sessionKey(handle, runId) ?? '')
    if (!session) return undefined
    session.state = 'retired'
    session.retiredReason = reason
    session.activeAssignmentId = null
    session.lastTransitionAt = this.config.now()
    return { ...session }
  }
  /**
   * Record a completed turn. Sleeps (waiting, same session) unless a ceiling is hit, in which
   * case it retires and reports `closureRequired` so execution can post the closure summary.
   */
  completeTurn(
    handle: string,
    usage: { tokensUsed?: number; contextTokens?: number } = {},
    runId?: string,
  ): WarmTurnResult | undefined {
    const session = this.sessions.get(this.sessionKey(handle, runId) ?? '')
    if (!session) return undefined
    session.turnsUsed += 1
    if (typeof usage.contextTokens === 'number') session.contextTokens = Math.max(0, usage.contextTokens)
    else if (typeof usage.tokensUsed === 'number') session.contextTokens += Math.max(0, usage.tokensUsed)

    let closureRequired = false
    let reason: string | null = null
    if (session.turnsUsed >= this.config.maxTurnsCeiling) {
      closureRequired = true
      reason = 'turn_ceiling'
    } else if (session.contextTokens / session.contextWindow >= this.config.contextCeilingRatio) {
      closureRequired = true
      reason = 'context_ceiling'
    }

    if (closureRequired && reason) {
      session.state = 'retired'
      session.retiredReason = reason
      session.activeAssignmentId = null
    } else if (session.state !== 'retired' && session.state !== 'paused') {
      session.state = 'waiting'
      session.activeAssignmentId = null
    }
    session.lastTransitionAt = this.config.now()
    return {
      state: session.state,
      turnsUsed: session.turnsUsed,
      closureRequired,
      retiredReason: session.retiredReason,
      sessionId: session.sessionId,
    }
  }

  noteEvidence(handle?: string, runId?: string): void {
    const trimmedRun = runId?.trim()
    if (handle) {
      const session = this.sessions.get(this.sessionKey(handle, trimmedRun) ?? '')
      if (session) session.peerHopsUsed = 0
      return
    }
    const prefix = trimmedRun ? `${trimmedRun}\0` : null
    for (const [key, session] of this.sessions) {
      if (prefix && !key.startsWith(prefix)) continue
      session.peerHopsUsed = 0
    }
  }

  /** Evict all warm specialist sessions scoped to `runId` without affecting sibling runs. */
  evictRun(runId: string): number {
    const trimmed = runId.trim()
    if (!trimmed) return 0
    const prefix = `${trimmed}\0`
    let removed = 0
    for (const key of [...this.sessions.keys()]) {
      if (key.startsWith(prefix)) {
        this.sessions.delete(key)
        removed += 1
      }
    }
    return removed
  }

  clear(): void {
    this.sessions.clear()
  }
}
