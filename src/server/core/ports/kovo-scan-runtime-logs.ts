/**
 * Log sanitizer port (`layer: core`): the log-only redaction applied to lab target server stdout / stderr and database
 * statements before any excerpt leaves the host (lab boot-failure diagnostics). Registered secrets (raw and encoded,
 * SQL-escaped included), DSN userinfo and SQL literals never survive; a throwing resolver yields only a placeholder.
 */

export interface LogSanitizerPort {
  /** Redacts one server-log chunk; `headTruncated` drops its partial first line, `tailTruncated` masks a cut secret. */
  sanitizeServerChunk(
    raw: string,
    opts?: { readonly headTruncated?: boolean; readonly tailTruncated?: boolean },
  ): string
  /** Masks every SQL literal to `?`, then redacts registered secrets. */
  sanitizeSqlStatement(rawSql: string): string
}
