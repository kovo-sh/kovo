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
  | 'lab_copy_round'
  | 'no_lab_target'
  | 'sanitizer_unavailable'
  | 'log_driver_none'
  | 'sql_log_unavailable'
  | 'read_timeout'
  | 'read_error'

/**
 * Why the lab DB's own statement log cannot be read. The last three are an `all` read whose SQL channel alone failed; a
 * `sql` read answers them as its own `reason`.
 */
export type SqlLogUnavailableReason =
  | 'sqlite_no_server_query_log'
  | 'no_lab_db_connection'
  | 'db_admin_login_refused'
  | 'postgres_logging_collector_on'
  | 'postgres_log_settings_unreadable'
  | 'mysql_log_settings_unreadable'
  | 'query_log_armed_elsewhere'
  | 'query_log_arm_failed'
  | 'query_log_recovery_failed'
  | 'query_log_ledger_untrusted'
  | 'query_log_ledger_unwritable'
  | 'target_log_reader_disposed'
  | 'log_driver_none'
  | 'read_timeout'
  | 'read_error'

/** Why no line was read; an unreadable SQL log always says which of its own reasons held. */
export type TargetLogUnavailability =
  | { readonly reason: Exclude<TargetLogUnavailableReason, 'sql_log_unavailable'> }
  | {
      readonly reason: 'sql_log_unavailable'
      readonly sqlUnavailableReason: SqlLogUnavailableReason
    }

export interface TargetLogQuery {
  readonly source?: TargetLogSource
  /** Only lines stamped at or after this epoch (ms). */
  readonly sinceEpochMs?: number
  /** Only lines after the cursor a previous read returned. */
  readonly cursor?: TargetLogCursor
  /** Newest lines to read (default: every line the read's byte bound holds). */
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
      /** Lines or bytes were dropped (`tail` or the engine tail-keep ring). */
      readonly truncated: boolean
      readonly sqlStatus?: 'live' | 'armed_now' | 'unavailable'
      readonly sqlUnavailableReason?: SqlLogUnavailableReason
    }
  | ({ readonly available: false; readonly source: TargetLogSource } & TargetLogUnavailability)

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
