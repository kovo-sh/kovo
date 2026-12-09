/**
 * Shared typed wire schemas between Kovo scripts: one versioned, zero-dependency module that every producer formats
 * with and every consumer parses with, so harness scripts never scrape each other's freeform stdout.
 *
 *   - `kovo.preflight-canary/v1`   — `scripts/preflight-provider-canary.mjs --json` report (pretty JSON, may be
 *                                    surrounded by log lines on the consumer's captured stdout).
 *   - `kovo.arena-event/v1`        — one-line NDJSON arena progress events (`cell-done` | `cell-tick` | `race-done`)
 *                                    consumed by `scripts/run-babysitter.mjs`.
 *   - `kovo.prove-tool-result/v1`  — normalized prove tool result across every engine wire: bash `kovo-run --prove`
 *                                    (`exit=<n>\n<verdict JSON>`) and bare `run_proof_script` / `prove` JSON.
 *
 * Every parser is fail-closed and returns a discriminated `{ ok: true, value } | { ok: false, error }` (`error` is a
 * stable code, never free text); `parseArenaEventLine` additionally returns `null` for a line that is not a typed
 * event at all, so callers can fall back to legacy text lines. Only code-shaped strings survive normalization.
 */

export const PREFLIGHT_SCHEMA = 'kovo.preflight-canary/v1'
/** Pre-`script-schemas` preflight report id; still accepted by `parsePreflightResult` for archived outputs. */
export const LEGACY_PREFLIGHT_SCHEMA = 'kovo.preflight-provider-canary/v1'
export const ARENA_EVENT_SCHEMA = 'kovo.arena-event/v1'
export const PROVE_RESULT_SCHEMA = 'kovo.prove-tool-result/v1'

const PREFLIGHT_VERDICTS = Object.freeze(['PASS', 'FAIL'])
const ARENA_EVENT_KINDS = Object.freeze(['cell-done', 'cell-tick', 'race-done'])
const ARENA_DONE_STATUSES = Object.freeze(['pass', 'fail', 'premature'])
/** Optional live-tick counters a `cell-tick` event may carry (the `[cell-tick]` heartbeat's numeric fields). */
const ARENA_TICK_COUNTERS = Object.freeze(['turns', 'proveCalls', 'rejected', 'exit127'])

const CODE_RE = /^[A-Za-z0-9_.:/@-]{1,120}$/
const EXIT_LINE_RE = /^exit=(\d+)$/
const codeOrNull = v => (typeof v === 'string' && CODE_RE.test(v) ? v : null)
const isPlainObject = v => v !== null && typeof v === 'object' && !Array.isArray(v)
const isCount = v => Number.isInteger(v) && v >= 0
const isSeconds = v => typeof v === 'number' && Number.isFinite(v) && v >= 0
const fail = error => ({ ok: false, error })

/**
 * Every balanced top-level `{...}` span in `text`, in order, as `{ value }` (parsed object) or `{ error }`.
 * String-aware, so braces inside JSON strings never unbalance the scan; tolerates log prefixes/suffixes, fences and
 * pretty-printing. A span that fails to parse is rescanned from the character after its opening brace.
 */
function jsonObjectSpans(text) {
  const s = String(text ?? '')
  const out = []
  let depth = 0
  let start = -1
  let inString = false
  let escaped = false
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i]
    if (inString) {
      if (escaped) escaped = false
      else if (ch === '\\') escaped = true
      else if (ch === '"') inString = false
      continue
    }
    if (ch === '"' && depth > 0) inString = true
    else if (ch === '{') {
      if (depth === 0) start = i
      depth += 1
    } else if (ch === '}' && depth > 0) {
      depth -= 1
      if (depth !== 0) continue
      try {
        const v = JSON.parse(s.slice(start, i + 1))
        out.push(isPlainObject(v) ? { value: v } : { error: 'not_an_object' })
      } catch {
        out.push({ error: 'invalid_json' })
        i = start
      }
    }
  }
  return out
}

// ---------------------------------------------------------------------------------------------------------------
// kovo.preflight-canary/v1
// ---------------------------------------------------------------------------------------------------------------

/**
 * Serialize a preflight canary result. `record` is `{ pass, reason, failing, rows, requireAll }` (the canary's
 * verdict + rows); every input field is preserved and the typed envelope adds `schema`, `verdict`, `ok`, and
 * `providers` (the rows). Throws on a malformed record — the producer fails closed instead of emitting a bad report.
 */
export function formatPreflightResult(record) {
  if (!isPlainObject(record) || typeof record.pass !== 'boolean')
    throw new TypeError('formatPreflightResult: record.pass must be a boolean')
  const rows = record.rows ?? record.providers ?? []
  if (!Array.isArray(rows) || !rows.every(isPlainObject))
    throw new TypeError('formatPreflightResult: rows must be an array of objects')
  const verdict = record.pass ? 'PASS' : 'FAIL'
  const typed = { schema: PREFLIGHT_SCHEMA, verdict, ok: record.pass, ...record, providers: rows }
  return JSON.stringify(typed, null, 2)
}

/** Validate one candidate preflight object; `{ ok: true, value }` or a stable error code. */
function validatePreflight(obj) {
  if (obj.schema !== PREFLIGHT_SCHEMA && obj.schema !== LEGACY_PREFLIGHT_SCHEMA)
    return fail('schema_mismatch')
  const verdict =
    obj.schema === LEGACY_PREFLIGHT_SCHEMA && typeof obj.pass === 'boolean'
      ? obj.pass
        ? 'PASS'
        : 'FAIL'
      : obj.verdict
  if (!PREFLIGHT_VERDICTS.includes(verdict)) return fail('invalid_verdict')
  const ok = obj.ok ?? obj.pass
  if (typeof ok !== 'boolean' || ok !== (verdict === 'PASS')) return fail('ok_verdict_mismatch')
  const providers = obj.providers ?? obj.rows
  if (!Array.isArray(providers) || !providers.every(isPlainObject)) return fail('invalid_providers')
  return { ok: true, value: { ...obj, schema: obj.schema, verdict, ok, providers } }
}

/**
 * Extract + validate the LAST preflight report in captured stdout (leading/trailing log lines tolerated). Returns
 * `{ ok: true, value: { schema, verdict: 'PASS'|'FAIL', ok, providers, ... } }`, else `{ ok: false, error }` with
 * `error` ∈ `no_json_object | invalid_json | schema_mismatch | invalid_verdict | ok_verdict_mismatch |
 * invalid_providers` — never a silent `verdict: null`.
 */
export function parsePreflightResult(rawText) {
  const spans = jsonObjectSpans(rawText)
  if (spans.length === 0) return fail('no_json_object')
  const candidates = spans.filter(s => s.value && typeof s.value.schema === 'string')
  const report = candidates.findLast(
    s => s.value.schema === PREFLIGHT_SCHEMA || s.value.schema === LEGACY_PREFLIGHT_SCHEMA,
  )
  if (report) return validatePreflight(report.value)
  if (candidates.length > 0) return fail('schema_mismatch')
  return fail(spans.some(s => s.error === 'invalid_json') ? 'invalid_json' : 'schema_mismatch')
}

// ---------------------------------------------------------------------------------------------------------------
// kovo.arena-event/v1
// ---------------------------------------------------------------------------------------------------------------

/** Validate + normalize one arena event object; `{ ok: true, value }` or a stable error code. */
function validateArenaEvent(ev) {
  if (!isPlainObject(ev) || ev.schema !== ARENA_EVENT_SCHEMA) return fail('schema_mismatch')
  if (!ARENA_EVENT_KINDS.includes(ev.event)) return fail('invalid_event')
  const isCell = ev.event !== 'race-done'
  const engine = codeOrNull(ev.engine)
  const target = codeOrNull(ev.target)
  if (isCell && (engine === null || target === null)) return fail('invalid_cell')
  if ((ev.engine !== undefined && engine === null) || (ev.target !== undefined && target === null))
    return fail('invalid_cell')
  const done = ev.event !== 'cell-tick'
  if (
    done
      ? !ARENA_DONE_STATUSES.includes(ev.status)
      : ev.status !== undefined && ev.status !== 'running'
  )
    return fail('invalid_status')
  for (const k of ['confirmed', 'fp']) {
    if (ev[k] === undefined && ev.event === 'race-done') continue
    if (!isCount(ev[k])) return fail(`invalid_${k}`)
  }
  if (!isSeconds(ev.elapsedSec)) return fail('invalid_elapsedSec')
  if (ev.stopReason !== undefined && ev.stopReason !== null && codeOrNull(ev.stopReason) === null)
    return fail('invalid_stopReason')
  const counters = {}
  for (const k of ARENA_TICK_COUNTERS) {
    if (ev[k] === undefined) continue
    if (ev.event !== 'cell-tick' || !isCount(ev[k])) return fail(`invalid_${k}`)
    counters[k] = ev[k]
  }
  const value = { schema: ARENA_EVENT_SCHEMA, event: ev.event }
  if (engine !== null) value.engine = engine
  if (target !== null) value.target = target
  if (ev.status !== undefined) value.status = ev.status
  if (ev.confirmed !== undefined) value.confirmed = ev.confirmed
  if (ev.fp !== undefined) value.fp = ev.fp
  value.elapsedSec = ev.elapsedSec
  value.stopReason = ev.stopReason ?? null
  return { ok: true, value: { ...value, ...counters } }
}

/**
 * One NDJSON line (no trailing newline) for an arena event `{ event, engine, target, status, confirmed, fp,
 * elapsedSec, stopReason, ...tickCounters }`. Throws on an invalid event so a producer can never emit a malformed one.
 */
export function formatArenaEvent(ev) {
  const res = validateArenaEvent({ ...ev, schema: ARENA_EVENT_SCHEMA })
  if (!res.ok) throw new TypeError(`formatArenaEvent: ${res.error}`)
  return JSON.stringify(res.value)
}

/**
 * Parse one output line. `null` = not a typed arena event (not a JSON object line, or a JSON line without the
 * `kovo.arena-event/*` schema) so the caller falls back to legacy text. A line claiming the arena-event schema
 * that fails validation (or an unknown version) returns `{ ok: false, error }` — never silently ignored.
 */
export function parseArenaEventLine(line) {
  const s = typeof line === 'string' ? line.trim() : ''
  if (!s.startsWith('{') || !s.endsWith('}')) return null
  let obj
  try {
    obj = JSON.parse(s)
  } catch {
    return s.includes('"kovo.arena-event/') ? fail('invalid_json') : null
  }
  if (!isPlainObject(obj) || typeof obj.schema !== 'string') return null
  if (!obj.schema.startsWith('kovo.arena-event/')) return null
  return validateArenaEvent(obj)
}

// ---------------------------------------------------------------------------------------------------------------
// kovo.prove-tool-result/v1
// ---------------------------------------------------------------------------------------------------------------

/** `{ exitCode, body }`: strips a leading `exit=<n>` line (bash wire), else the whole text is the body. */
function splitExitLine(text) {
  const s = String(text ?? '')
  const nl = s.indexOf('\n')
  const m = EXIT_LINE_RE.exec((nl === -1 ? s : s.slice(0, nl)).trim())
  if (!m) return { exitCode: null, body: s }
  return { exitCode: Number(m[1]), body: nl === -1 ? '' : s.slice(nl + 1) }
}

const isVerdictObject = v => typeof v.confirmed === 'boolean' || typeof v.ok === 'boolean'

/**
 * Normalize one prove tool result from any engine wire into `{ ok: true, value: { schema, tool, exitCode, ok,
 * confirmed, oracle, reasonCode, stage } }`:
 *   - minimal: bash `kovo-run --prove` → `exit=<n>\n[log lines]\n<verdict JSON>`;
 *   - high-coord: bare `run_proof_script` / `prove` verdict JSON;
 *   - accelerated: bare (possibly fenced / text-wrapped) `run_proof_script` verdict JSON.
 * `value.ok` = the tool settled a kernel verdict without a tool error (`ok` field when present, else a boolean
 * `confirmed`); `confirmed` is true only for an explicit `confirmed: true`. `stage` falls back to `failedStage`,
 * `stage`, `errorClass`, then `'prove'` for the direct `prove` / `prove_kernel` tools. Fail-closed errors:
 * `no_verdict_json` (no verdict object, e.g. `exit=127`) and `contradictory_verdict` (`confirmed: true, ok: false`).
 */
export function parseProveToolResult(rawOutput, { tool = null } = {}) {
  const { exitCode, body } = splitExitLine(rawOutput)
  const verdict = jsonObjectSpans(body)
    .filter(s => s.value && isVerdictObject(s.value))
    .at(-1)?.value
  if (!verdict) return { ...fail('no_verdict_json'), exitCode }
  const confirmed = verdict.confirmed === true
  const ok = typeof verdict.ok === 'boolean' ? verdict.ok : typeof verdict.confirmed === 'boolean'
  if (confirmed && !ok) return { ...fail('contradictory_verdict'), exitCode }
  const directProve = tool === 'prove' || tool === 'prove_kernel'
  return {
    ok: true,
    value: {
      schema: PROVE_RESULT_SCHEMA,
      tool: codeOrNull(tool),
      exitCode,
      ok,
      confirmed,
      oracle: codeOrNull(verdict.oracle),
      reasonCode:
        codeOrNull(verdict.reasonCode) ?? codeOrNull(verdict.reason) ?? codeOrNull(verdict.error),
      stage:
        codeOrNull(verdict.failedStage) ??
        codeOrNull(verdict.stage) ??
        codeOrNull(verdict.errorClass) ??
        (directProve ? 'prove' : null),
    },
  }
}
