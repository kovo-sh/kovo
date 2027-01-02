/** Session pins of the provider circuit router (`provider-circuit.ts`): which provider each conversation is warm on. */

/** Session affinity input: a canonical key string, or `{ investigatorId ?? sessionId }`. */
export type SessionKeyInput =
  | string
  | { sessionId?: string | null; investigatorId?: string | null }
  | null
  | undefined

/** Canonical affinity key: a string is used as-is; objects resolve `investigatorId ?? sessionId`. */
export function resolveSessionKey(session: SessionKeyInput): string | null {
  if (session === null || session === undefined) return null
  const raw =
    typeof session === 'string' ? session : session.investigatorId?.trim() || session.sessionId
  const key = raw?.trim()
  return key ? key : null
}

/** A session pin: the provider that last served it and when the session first pinned to that provider. */
export interface SessionPin {
  readonly providerId: string
  readonly pinnedAtMs: number
  /** The conversation already spent its one move off a saturated primary; survives every later re-pin and release. */
  readonly shiftedForSaturation: boolean
}

/** A released conversation keeps an entry only to remember that its one saturation shift is spent. */
type PinEntry = SessionPin | { readonly providerId: null; readonly shiftedForSaturation: true }

/** LRU-bounded session pins; the least recently served conversation is forgotten first. */
export class SessionPins {
  private readonly entries = new Map<string, PinEntry>()
  private readonly maxSessions: number

  constructor(maxSessions: number) {
    this.maxSessions = maxSessions
  }

  get(key: string): SessionPin | undefined {
    const entry = this.entries.get(key)
    return entry === undefined || entry.providerId === null ? undefined : entry
  }

  /** Sessions pinned right now. */
  activeCount(): number {
    let n = 0
    for (const { providerId } of this.entries.values()) if (providerId !== null) n++
    return n
  }

  /** Pin (LRU-refresh) a session; the pin age restarts only when the session moves to a different provider. */
  pin(key: string, profileId: string, now: number): void {
    const prior = this.entries.get(key)
    const pinnedAtMs = prior?.providerId === profileId ? prior.pinnedAtMs : now
    this.entries.delete(key)
    while (this.entries.size >= this.maxSessions) {
      const oldest = this.entries.keys().next()
      if (oldest.done) break
      this.entries.delete(oldest.value)
    }
    const shiftedForSaturation = prior?.shiftedForSaturation ?? false
    this.entries.set(key, { providerId: profileId, pinnedAtMs, shiftedForSaturation })
  }

  /** Unpin a session. */
  release(key: string): void {
    if (this.entries.get(key)?.shiftedForSaturation)
      this.entries.set(key, { providerId: null, shiftedForSaturation: true })
    else this.entries.delete(key)
  }

  /** Spend the session's one saturation shift; the pin itself moves when the sibling serves. */
  spendSaturationShift(key: string): void {
    const pin = this.get(key)
    if (pin) this.entries.set(key, { ...pin, shiftedForSaturation: true })
  }
}
