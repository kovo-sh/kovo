/**
 * Shared typed wire schemas between Kovo scripts: one versioned, zero-dependency module that the producer formats
 * with and every consumer parses with, so harness scripts never scrape each other's freeform stdout.
 *
 *   - `kovo.preflight-canary/v1` — `scripts/preflight-provider-canary.mjs --json` report (pretty JSON, may be
 *                                  surrounded by log lines on the consumer's captured stdout). Produced by
 *                                  `formatPreflightResult`; consumed ONLY through `parsePreflightResult`
 *                                  (`recall-canary-collect.mjs` `parsePreflightReport` -> `recall-canary.mjs`).
 *
 * The parser is fail-closed and returns a discriminated `{ ok: true, value } | { ok: false, error }` (`error` is a
 * stable code, never free text).
 */

export const PREFLIGHT_SCHEMA = 'kovo.preflight-canary/v1'

/** A parsed JSON object (string-keyed, values untrusted). */
type JsonObject = Record<string, unknown>

/** Canary verdict carried by a `kovo.preflight-canary/v1` report. */
type PreflightVerdict = 'PASS' | 'FAIL'

/** Stable, fail-closed parse error codes of `parsePreflightResult`. */
type PreflightParseError =
  | 'no_json_object'
  | 'schema_mismatch'
  | 'invalid_verdict'
  | 'ok_verdict_mismatch'
  | 'invalid_providers'

/** Validated `kovo.preflight-canary/v1` report; every other producer field is preserved untyped. */
interface PreflightReport extends JsonObject {
  schema: typeof PREFLIGHT_SCHEMA
  verdict: PreflightVerdict
  ok: boolean
  providers: JsonObject[]
}

type PreflightParseResult =
  | { ok: true; value: PreflightReport }
  | { ok: false; error: PreflightParseError }

const PREFLIGHT_VERDICTS: readonly unknown[] = Object.freeze(['PASS', 'FAIL'])

const isPlainObject = (v: unknown): v is JsonObject =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
const fail = (error: PreflightParseError): PreflightParseResult => ({ ok: false, error })

/**
 * Every balanced top-level `{...}` span in `text` that parses as a JSON object, in order. String-aware, so braces
 * inside JSON strings never unbalance the scan; tolerates log prefixes/suffixes, fences, and pretty-printing. The
 * single scanner shared by the preflight parser and `recall-canary-collect.mjs` prove-result telemetry.
 */
export function jsonObjectsIn(text: unknown): JsonObject[] {
  const s = String(text ?? '')
  const out: JsonObject[] = []
  let depth = 0
  let start = -1
  let inStr = false
  let esc = false
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i]
    if (inStr) {
      if (esc) esc = false
      else if (ch === '\\') esc = true
      else if (ch === '"') inStr = false
      continue
    }
    if (ch === '"' && depth > 0) inStr = true
    else if (ch === '{') {
      if (depth === 0) start = i
      depth += 1
    } else if (ch === '}' && depth > 0) {
      depth -= 1
      if (depth === 0) {
        try {
          const v: unknown = JSON.parse(s.slice(start, i + 1))
          if (isPlainObject(v)) out.push(v)
        } catch {
          // Not JSON (e.g. a brace in prose): rescan from the character after this span's opening brace.
          i = start
        }
      }
    }
  }
  return out
}

/**
 * Serialize a preflight canary result. `record` is `{ pass, reason, failing, rows, requireAll }` (the canary's
 * verdict + rows); every input field is preserved and the typed envelope adds `schema`, `verdict`, `ok`, and
 * `providers` (the rows). Throws on a malformed record — the producer fails closed instead of emitting a bad report.
 */
export function formatPreflightResult(record: unknown): string {
  if (!isPlainObject(record) || typeof record.pass !== 'boolean')
    throw new TypeError('formatPreflightResult: record.pass must be a boolean')
  const rows: unknown = record.rows ?? []
  if (!Array.isArray(rows) || !rows.every(isPlainObject))
    throw new TypeError('formatPreflightResult: rows must be an array of objects')
  const verdict = record.pass ? 'PASS' : 'FAIL'
  const typed = { schema: PREFLIGHT_SCHEMA, verdict, ok: record.pass, ...record, providers: rows }
  return JSON.stringify(typed, null, 2)
}

/** Validate one candidate preflight object; `{ ok: true, value }` or a stable error code. */
function validatePreflight(obj: JsonObject): PreflightParseResult {
  if (!PREFLIGHT_VERDICTS.includes(obj.verdict)) return fail('invalid_verdict')
  if (typeof obj.ok !== 'boolean' || obj.ok !== (obj.verdict === 'PASS'))
    return fail('ok_verdict_mismatch')
  if (!Array.isArray(obj.providers) || !obj.providers.every(isPlainObject))
    return fail('invalid_providers')
  return { ok: true, value: obj as PreflightReport }
}

/**
 * Extract + validate the LAST `kovo.preflight-canary/v1` report in captured stdout (leading/trailing log lines
 * tolerated). Returns `{ ok: true, value: { schema, verdict: 'PASS'|'FAIL', ok, providers, ... } }`, else
 * `{ ok: false, error }` with `error` ∈ `no_json_object | schema_mismatch | invalid_verdict | ok_verdict_mismatch |
 * invalid_providers` — never a silent `verdict: null`.
 */
export function parsePreflightResult(rawText: unknown): PreflightParseResult {
  const objs = jsonObjectsIn(rawText)
  if (objs.length === 0) return fail('no_json_object')
  const report = objs.findLast(o => o.schema === PREFLIGHT_SCHEMA)
  return report ? validatePreflight(report) : fail('schema_mismatch')
}
