/** Type surface for `pool-events.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
type Env = Readonly<Record<string, string | undefined>>
/** One sanitized journal event (schema v1; see pool-events.mjs header). */
export interface PoolEvent {
  readonly v: number
  readonly ts: number
  readonly type: 'place' | 'wait' | 'release' | 'probe'
  readonly node?: string
  readonly jobKind?: string
  readonly cores?: number
  readonly queueWaitMs?: number
  readonly waitId?: string
}
export declare function readPoolEvents(opts?: {
  env?: Env
  path?: string
  sinceMs?: number
  tailBytes?: number
}): { events: PoolEvent[]; malformed: number; truncated: boolean }
/** Allowlist one raw event (null = unknown type / invalid timestamp). */
export declare function sanitizePoolEvent(raw: unknown, now?: number): PoolEvent | null
/** Append one event (sanitized); null when disabled, rejected or unwritable. Never throws on IO. */
export declare function appendPoolEvent(event: unknown, opts?: { env?: Env }): PoolEvent | null
