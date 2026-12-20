/**
 * Target log port (`layer: core`): the sanitized, bounded read of the lab target's server stdout / stderr and its
 * database query log. Every line crossing this port has passed the log-only sanitizer (`LogSanitizerPort`): registered
 * secrets (raw and encoded, SQL-escaped included), DSN userinfo and SQL literals never reach a caller. A reader with
 * no sanitizer, no target or an unreadable source answers the typed `available: false` (fail closed), never raw text.
 */

/** `server`: the target container's stdout + stderr. `sql`: the DB query log. `all`: both, merged in time order. */
export type TargetLogSource = 'server' | 'sql' | 'all'

/** Opaque resume point of a reader: lines at or before it are never returned again. */
export type TargetLogCursor = string

export type TargetLogUnavailableReason =
  | 'proof_round'
  | 'no_lab_target'
  | 'sanitizer_unavailable'
  | 'log_driver_none'
  | 'sql_log_unavailable'
  | 'read_timeout'
  | 'read_error'

export interface TargetLogQuery {
  readonly source?: TargetLogSource
  /** Only lines stamped at or after this epoch (ms). */
  readonly sinceEpochMs?: number
  /** Only lines after the cursor a previous read returned. */
  readonly cursor?: TargetLogCursor
  /** Newest lines to read (default: the inline line bound). */
  readonly tail?: number
  /** Case-insensitive literal substring (never a regex), matched on the sanitized line. */
  readonly grep?: string
}

export type TargetLogReadResult =
  | {
      readonly available: true
      readonly source: TargetLogSource
      readonly lines: readonly string[]
      readonly cursor: TargetLogCursor
      /** Lines or bytes were dropped (inline bounds or the engine tail-keep ring). */
      readonly truncated: boolean
      /** Every sanitized line of the read when the inline window dropped some (byte-bounded). */
      readonly spillBytes?: string
      readonly sqlStatus?: 'live' | 'armed_now' | 'unavailable'
      readonly sqlUnavailableReason?: string
    }
  | {
      readonly available: false
      readonly source: TargetLogSource
      readonly reason: TargetLogUnavailableReason
    }

export interface LogSanitizerPort {
  /** Redacts one server-log chunk; `headTruncated` drops its partial first line, `tailTruncated` masks a cut secret. */
  sanitizeServerChunk(
    raw: string,
    opts?: { readonly headTruncated?: boolean; readonly tailTruncated?: boolean },
  ): string
  /** Masks every SQL literal to `?`, then redacts registered secrets. */
  sanitizeSqlStatement(rawSql: string): string
}

export interface TargetLogReaderPort {
  read(query: TargetLogQuery, signal?: AbortSignal): Promise<TargetLogReadResult>
  /** Restores every DB query-log setting the reader armed (idempotent). */
  dispose(): Promise<void>
}
