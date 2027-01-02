/**
 * Shared read-only `node:sqlite` funnel-ledger reader for `kovo.sqlite` and its sibling
 * `agent-sessions/*.sqlite` durable transcripts (consumed by `scripts/recall-death-map.mjs`).
 *
 * Secret-free contract: only counts and sanitized codes leave this module. It never selects
 * request/response bodies, headers, cookies, paths, event `message` text, or transcript content;
 * every emitted string is a code (`[A-Za-z0-9_.:-]`, <= 64 chars) or `redacted`. Every table read
 * is schema-probed first, so older / partial data dirs degrade to `null` instead of throwing.
 *
 * Rejections are a `(stage, oracle, reasonCode)` histogram: `events` verify verdicts, `kernel_input_snapshots` and
 * live `verification_leads` are separate stages (one attempt lands in all three, so they are never summed).
 * Confirmed findings use the product's `COUNTED_FINDING_FILTER`; leads use the live-lead filter.
 */
import { existsSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { isCredentialShapedCode } from './secret-code-sanitizer.mts'

const REDACTED = 'redacted'
const SESSIONS_DIR = 'agent-sessions'

const CODE_RE = /^[A-Za-z0-9_.:-]{1,64}$/
/** Free-text label filter (directory names). Never applied to codes: canonical kernel codes such as
 * `oob_token_mismatch` / `secret_disclosed` are identifiers, and credential VALUES are caught by shape below. */
const SECRETISH_RE =
  /(?:bearer|token|secret|password|passwd|cookie|session=|api[_-]?key|eyJ[A-Za-z0-9])/i
const JWT_HEADER_PREFIX_RE = /eyJ[A-Za-z0-9]/

/**
 * A stable code or `redacted`: never a URL, path, header value, credential token, or free text. Identifier-shaped
 * codes pass verbatim (the shared `isCredentialShapedCode` rule, as in `kovo-why` / `recall-factory`).
 */
export function sanitizeCode(value) {
  if (value === undefined || value === null) return null
  const s = String(value).trim()
  if (!CODE_RE.test(s) || JWT_HEADER_PREFIX_RE.test(s) || isCredentialShapedCode(s)) return REDACTED
  return s
}

/** `value` as a code when it is one, else `null` (so a prose / credential field never wins a precedence chain). */
function structuredCode(value) {
  const c = sanitizeCode(value)
  return c === REDACTED ? null : c
}

/** Target labels come from directory names; keep them code-shaped too. */
export function sanitizeLabel(value) {
  const s = String(value)
    .replace(/[^A-Za-z0-9_.:-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64)
  return s && !SECRETISH_RE.test(s) ? s : REDACTED
}

/** Leading machine code of a free-text reason (`missing_x: details` -> `missing_x`). */
function leadingCode(reason) {
  if (typeof reason !== 'string') return null
  const m = /^([a-z][a-z0-9_.-]{2,63})(?=$|[:\s(])/.exec(reason.trim())
  return m ? m[1] : null
}

const num = v => (typeof v === 'number' && Number.isFinite(v) ? v : null)

function parseJsonObject(raw) {
  if (typeof raw !== 'string' || raw.length === 0) return null
  try {
    const v = JSON.parse(raw)
    return v && typeof v === 'object' && !Array.isArray(v) ? v : null
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
}

function bump(map, key, by = 1) {
  if (key === null || key === undefined) return
  map.set(key, (map.get(key) ?? 0) + by)
}

function maxOf(...values) {
  const nums = values.filter(v => v !== null)
  return nums.length ? Math.max(...nums) : null
}

async function openReadOnly(path) {
  const { DatabaseSync } = await import('node:sqlite')
  return new DatabaseSync(path, { readOnly: true })
}

/** Column set of `table`, or `null` when the table is absent (older schema). */
function tableColumns(db, table) {
  const exists = db
    .prepare(`SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = ?`)
    .get(table)
  if (!exists) return null
  return new Set(
    db
      .prepare(`PRAGMA table_info(${table})`)
      .all()
      .map(c => c.name),
  )
}

const countRows = (db, table) =>
  tableColumns(db, table) ? db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get().n : null

/**
 * Intake stamps of operator-assisted runs (`--report` / `--focus-report` / `--focus-endpoint`). The producers
 * (`discovery/external-report-intake.ts`, `discovery/focus-endpoints-intake.ts`) write one only with
 * `scoredBenchmarkEligible: false`, so the row's presence alone marks the run: a malformed detail never restores credit.
 */
const ASSISTED_INTAKE_KINDS = Object.freeze([
  'run.external_report_intake',
  'run.focus_endpoints_intake',
])

/**
 * Structured lifecycle / verify event kinds (only `kind` + `detail` are read; `message` is never selected).
 * Producers: `engine/coding-swarm/index.ts` (completed / failed), `seam-kernel-port.ts` (verify_result),
 * `boundary/transport/persona-auth-custody.ts` (persona_auth.*), `verify/replay/live-kis-sink.ts` (kis.persist_failed).
 */
export const FUNNEL_EVENT_KINDS = Object.freeze([
  ...ASSISTED_INTAKE_KINDS,
  'session.static_surface.built',
  'phase0.completed',
  'v9.option7.verify_result',
  'v9.option7.submit_verify_script',
  'v9.option7.completed',
  'v9.option7.failed',
  'v9.option7.counters_checkpoint',
  'broker.persona_auth.degraded',
  'broker.persona_auth.healed',
  'v11.kis.persist_failed',
])

const eventKindsSql = runCol => `SELECT kind, detail, ${runCol} AS run_id FROM events
  WHERE kind IN (${FUNNEL_EVENT_KINDS.map(k => `'${k}'`).join(', ')})
    OR kind LIKE 'autorize.harvest.%'
    OR (json_valid(detail) AND (json_extract(detail, '$.tool') IS NOT NULL
      OR json_extract(detail, '$.toolName') IS NOT NULL))
  ORDER BY rowid`

/** Run-counter snapshot events: each carries the run's CUMULATIVE `engineCounters` (never a delta). */
const COUNTER_SNAPSHOT_KINDS = new Set(['v9.option7.completed', 'v9.option7.counters_checkpoint'])
/** Coding-swarm tool-call counters (`coding_swarm[_minimal].tool.<name>`, `engine/coding-swarm/worker-loop.ts`). */
const SWARM_TOOL_COUNTER_RE = /^coding_swarm(?:_minimal)?\.tool\.([A-Za-z0-9_.:-]+)$/
/** Per-worker first-prove histogram bucket (`core/budgets/turn-gate.ts`): one `+1` per worker at its turn. */
const FIRST_PROVE_AT_RE = /(?:^|\.)turns_to_first_prove_at\.(\d+)$/

/** Fold one cumulative snapshot: per `(run, counter)` the latest (= max) value wins; runs are summed later. */
function foldCounterSnapshot(byRun, runId, counters) {
  if (!counters || typeof counters !== 'object' || Array.isArray(counters)) return
  const run = byRun.get(runId) ?? new Map()
  for (const [name, value] of Object.entries(counters))
    if (num(value) !== null) run.set(name, Math.max(run.get(name) ?? 0, value))
  byRun.set(runId, run)
}

function sumRuns(byRun) {
  const totals = new Map()
  for (const run of byRun.values()) for (const [name, v] of run) bump(totals, name, v)
  return totals
}

/**
 * Exact per-worker first-prove turns from the histogram buckets: `{ workers, sum, min, max }`, or `null` when no
 * worker proved. Never derived from the run-wide additive sum alone (that is not a per-worker value).
 */
function firstProveOf(totals) {
  const at = []
  for (const [name, count] of totals) {
    const m = FIRST_PROVE_AT_RE.exec(name)
    if (m && count > 0) at.push([Number(m[1]), count])
  }
  if (!at.length) return null
  at.sort((a, b) => a[0] - b[0])
  return {
    workers: at.reduce((n, [, c]) => n + c, 0),
    sum: at.reduce((n, [turn, c]) => n + turn * c, 0),
    min: at[0][0],
    max: at.at(-1)[0],
  }
}

/** Coding-swarm tool counters -> the tool-call histogram (tool CALLS, never turns). */
function bumpSwarmTools(tools, totals) {
  for (const [name, count] of totals) {
    const m = SWARM_TOOL_COUNTER_RE.exec(name)
    if (m) bump(tools, sanitizeCode(m[1]), count)
  }
}

/** Rejection stages: each source table / event kind is its own histogram (never summed into one map). */
export const REJECTION_STAGES = Object.freeze({
  verify: 'verify',
  submitVerifyScript: 'submit_verify_script',
  kernelInput: 'kernel_input',
  lead: 'lead',
})

/**
 * Code of a verify rejection: the structured `errorCode` / `rejectedBy` verbatim first (a `:`-bearing code is never cut
 * to its leading word), else the leading code of free-text `reason`; prose-only fields are `redacted`, and a rejection
 * without any code is `uncoded` (never dropped).
 */
const rejectCodeOf = d =>
  structuredCode(d.errorCode) ??
  structuredCode(d.rejectedBy) ??
  sanitizeCode(leadingCode(d.reason) ?? d.errorCode ?? d.rejectedBy ?? 'uncoded')

const isRejectedVerdict = d =>
  d.confirmed !== true && d.verified !== true && d.outcome !== 'confirmed'

/** One histogram cell per `(stage, oracle, reasonCode)`; oracle `null` when the producer did not carry one. */
function bumpRejection(hist, stage, oracle, reasonCode, by = 1) {
  const o = oracle === null || oracle === undefined ? null : sanitizeCode(oracle)
  const key = [stage, o ?? '', reasonCode].join('\u0000')
  const prev = hist.get(key) ?? { stage, oracle: o, reasonCode, count: 0 }
  prev.count += by
  hist.set(key, prev)
}

function newLifecycle() {
  return {
    completed: 0,
    failed: 0,
    countersCheckpoints: 0,
    submitVerifyScripts: 0,
    personaAuthDegraded: 0,
    personaAuthHealed: 0,
    kisPersistFailed: 0,
    terminationReason: null,
    failureErrorName: null,
    engineConfirmed: null,
    distinct2xxOps: null,
    turnsExecuted: null,
    probes: null,
    personaDegradedReasons: new Map(),
    kisPersistFailures: new Map(),
  }
}

function readLifecycle(kind, d, acc) {
  const lc = acc.lifecycle
  if (kind === 'v9.option7.completed' || kind === 'v9.option7.failed') {
    if (kind === 'v9.option7.completed') {
      lc.completed += 1
      lc.terminationReason = sanitizeCode(d.terminationReason) ?? lc.terminationReason
      lc.distinct2xxOps = maxOf(lc.distinct2xxOps, num(d.distinct2xxOps))
      lc.turnsExecuted = maxOf(lc.turnsExecuted, num(d.turnsExecuted) ?? num(d.engineTurnsUsed))
    } else {
      lc.failed += 1
      lc.failureErrorName = sanitizeCode(d.errorName) ?? lc.failureErrorName
    }
    lc.engineConfirmed = maxOf(lc.engineConfirmed, num(d.confirmedCount))
    lc.probes = maxOf(lc.probes, num(d.probes))
  } else if (kind === 'v9.option7.counters_checkpoint') {
    lc.countersCheckpoints += 1
    lc.probes = maxOf(lc.probes, num(d.probes))
    lc.turnsExecuted = maxOf(lc.turnsExecuted, num(d.turnsExecuted) ?? num(d.engineTurnsUsed))
  } else if (kind === 'broker.persona_auth.degraded') {
    lc.personaAuthDegraded += 1
    bump(lc.personaDegradedReasons, sanitizeCode(leadingCode(d.reason) ?? 'uncoded'))
  } else if (kind === 'broker.persona_auth.healed') {
    lc.personaAuthHealed += 1
  } else if (kind === 'v11.kis.persist_failed') {
    lc.kisPersistFailed += 1
    bumpRejection(
      lc.kisPersistFailures,
      'kis_persist',
      d.oracle,
      sanitizeCode(leadingCode(d.reason) ?? 'uncoded'),
    )
  } else if (kind === 'v9.option7.submit_verify_script') {
    lc.submitVerifyScripts += 1
    if (isRejectedVerdict(d))
      bumpRejection(
        acc.rejections,
        REJECTION_STAGES.submitVerifyScript,
        d.oracleId ?? d.oracle,
        rejectCodeOf(d),
      )
  }
}

function readEvents(db, acc) {
  const cols = tableColumns(db, 'events')
  if (!cols || !cols.has('kind') || !cols.has('detail')) return
  const sql = eventKindsSql(cols.has('run_id') ? 'run_id' : 'NULL')
  for (const row of db.prepare(sql).iterate()) {
    const d = parseJsonObject(row.detail) ?? {}
    const kind = row.kind
    if (COUNTER_SNAPSHOT_KINDS.has(kind))
      foldCounterSnapshot(acc.engineCounters, row.run_id ?? '', d.engineCounters)
    if (ASSISTED_INTAKE_KINDS.includes(kind)) {
      acc.scoredBenchmarkEligible = false
    } else if (kind === 'session.static_surface.built') {
      const th = num(d.tenantHeaders) ?? num(d.tenantHeadersObserved) ?? num(d.tenantHeaderHints)
      acc.tenantHeaders = maxOf(acc.tenantHeaders, th)
    } else if (kind === 'phase0.completed') {
      acc.harvestEvent = maxOf(
        acc.harvestEvent,
        num(d.harvested2xxOps) ?? num(d.ops2xx) ?? num(d.harvested),
      )
    } else if (kind.startsWith('autorize.harvest.')) {
      if (/2xx|harvested|ops/.test(kind))
        acc.harvestEvent = maxOf(acc.harvestEvent, num(d.count) ?? num(d.value) ?? num(d.n))
    } else if (kind === 'v9.option7.verify_result') {
      if (isRejectedVerdict(d))
        bumpRejection(
          acc.rejections,
          REJECTION_STAGES.verify,
          d.oracleId ?? d.oracle,
          rejectCodeOf(d),
        )
    } else readLifecycle(kind, d, acc)
    const tool = d.tool ?? d.toolName
    if (typeof tool === 'string') bump(acc.tools, sanitizeCode(tool))
  }
}

/**
 * Mirror of `storage/repos/telemetry-settings.ts` `COUNTED_FINDING_FILTER` (superseded + triaged false positives
 * excluded), kept import-free of `src/server`; `tests/counted-finding-filter-parity.test.ts` pins the two equal.
 */
export const COUNTED_FINDING_FILTER =
  "superseded_by_finding_id IS NULL AND triage_status != 'false_positive'"
/** Live verification leads: not superseded by a confirmed finding and not dismissed by the operator. */
export const LIVE_LEAD_FILTER =
  "superseded_by_finding_id IS NULL AND operator_disposition != 'dismissed'"

/** The counted-finding filter, applied when the (older / partial) schema carries its columns. */
const countedFindingClause = cols =>
  cols.has('superseded_by_finding_id') && cols.has('triage_status')
    ? ` AND ${COUNTED_FINDING_FILTER}`
    : ''

/** Why a confirmed-findings count could not be read (the count is unknown, never `0`). */
const FINDINGS_UNAVAILABLE = Object.freeze({
  tableMissing: 'findings_table_missing',
  schemaUnknown: 'findings_schema_unknown',
})

/**
 * Confirmed-finding count with provenance. A missing `findings` table or a schema without a status column is
 * `{ status: 'unavailable', reason }`, never a silent `0`: a broken / partial DB must not read as a 0-FP clean twin.
 */
function readFindings(db) {
  const cols = tableColumns(db, 'findings')
  if (!cols) return { status: 'unavailable', reason: FINDINGS_UNAVAILABLE.tableMissing }
  const counted = countedFindingClause(cols)
  const where = cols.has('status')
    ? "status = 'confirmed'"
    : cols.has('finding')
      ? "json_extract(finding, '$.status') = 'confirmed'"
      : null
  if (where === null) return { status: 'unavailable', reason: FINDINGS_UNAVAILABLE.schemaUnknown }
  const n = db.prepare(`SELECT COUNT(*) AS n FROM findings WHERE ${where}${counted}`).get().n
  return { status: 'ok', confirmed: n }
}

/** Counts only: `path_and_query` is aggregated inside SQLite and never returned. */
function readExchanges(db) {
  for (const table of ['broker_exchanges', 'http_exchanges']) {
    const cols = tableColumns(db, table)
    if (!cols || !cols.has('status')) continue
    const total = db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get().n
    const ok = db
      .prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE status BETWEEN 200 AND 299`)
      .get().n
    const pathCol = cols.has('path_and_query') ? 'path_and_query' : cols.has('path') ? 'path' : null
    const ops =
      cols.has('method') && pathCol
        ? db
            .prepare(
              `SELECT COUNT(DISTINCT method || ' ' || ${pathCol}) AS n FROM ${table} WHERE status BETWEEN 200 AND 299`,
            )
            .get().n
        : ok
    return { total, ok, ops }
  }
  return null
}

function readTurns(db) {
  for (const table of ['assignments', 'runs']) {
    const cols = tableColumns(db, table)
    if (cols?.has('turns_used')) {
      const n = db.prepare(`SELECT COALESCE(SUM(turns_used), 0) AS n FROM ${table}`).get().n
      if (n > 0) return n
    }
  }
  return null
}

/**
 * Kernel-input snapshot + live verification-lead rejections, each in its OWN stage of the histogram: one rejected
 * attempt typically lands in `events` (verify), `kernel_input_snapshots` and `verification_leads` at once, so the
 * stages are never summed into one reason count. Dismissed / superseded leads are not live and are skipped.
 */
function readStageRejections(db, hist) {
  const kis = tableColumns(db, 'kernel_input_snapshots')
  if (kis?.has('outcome')) {
    const oracle = kis.has('oracle') ? 'oracle' : 'NULL'
    const code = kis.has('reason_code') ? 'reason_code' : 'NULL'
    const rows = db
      .prepare(`SELECT ${oracle} AS oracle, ${code} AS code, COUNT(*) AS n FROM kernel_input_snapshots
      WHERE outcome <> 'confirmed' GROUP BY 1, 2`)
      .all()
    for (const r of rows)
      bumpRejection(
        hist,
        REJECTION_STAGES.kernelInput,
        r.oracle,
        sanitizeCode(r.code ?? 'uncoded'),
        r.n,
      )
  }
  const leads = tableColumns(db, 'verification_leads')
  if (leads?.has('reject_code')) {
    const live =
      leads.has('superseded_by_finding_id') && leads.has('operator_disposition')
        ? ` AND ${LIVE_LEAD_FILTER}`
        : ''
    const oracle = leads.has('oracle') ? 'oracle' : 'NULL'
    const rows = db
      .prepare(`SELECT ${oracle} AS oracle, reject_code AS code, COUNT(*) AS n FROM verification_leads
      WHERE reject_code IS NOT NULL${live} GROUP BY 1, 2`)
      .all()
    for (const r of rows)
      bumpRejection(hist, REJECTION_STAGES.lead, r.oracle, sanitizeCode(r.code), r.n)
  }
}

const cmpStr = (a, b) => {
  const x = a ?? ''
  const y = b ?? ''
  return x < y ? -1 : x > y ? 1 : 0
}

/** Deterministic histogram order: count desc, then the full `(stage, oracle, reasonCode)` tuple. */
export const compareRejectionTuples = (a, b) =>
  b.count - a.count ||
  cmpStr(a.stage, b.stage) ||
  cmpStr(a.oracle, b.oracle) ||
  cmpStr(a.reasonCode, b.reasonCode)

const sortedTuples = hist => [...hist.values()].sort(compareRejectionTuples)

function finishLifecycle(lc) {
  const { personaDegradedReasons, kisPersistFailures, ...counts } = lc
  return {
    ...counts,
    personaDegradedReasons: [...personaDegradedReasons.entries()]
      .sort((a, b) => b[1] - a[1] || cmpStr(a[0], b[0]))
      .map(([reasonCode, count]) => ({ reasonCode, count })),
    kisPersistFailures: sortedTuples(kisPersistFailures),
  }
}

/**
 * Durable transcript turns from `<dataDir>/agent-sessions/*.sqlite` (`entries.record` JSON):
 * counts assistant messages only; transcript text is parsed in-process and never returned.
 */
export async function readAgentSessions(dataDir) {
  const dir = join(dataDir, SESSIONS_DIR)
  if (!existsSync(dir)) return { sessions: 0, turns: 0 }
  let sessions = 0
  let turns = 0
  for (const name of readdirSync(dir).sort()) {
    if (!name.endsWith('.sqlite')) continue
    const db = await openReadOnly(join(dir, name))
    try {
      const cols = tableColumns(db, 'entries')
      if (!cols?.has('record')) continue
      sessions += 1
      for (const row of db.prepare('SELECT record FROM entries').iterate()) {
        const models = parseJsonObject(row.record)?.model
        if (Array.isArray(models)) turns += models.filter(m => m?.role === 'assistant').length
      }
    } finally {
      db.close()
    }
  }
  return { sessions, turns }
}

/** One `kovo.sqlite` -> secret-free funnel counters (see module doc for the output contract). */
export async function readFunnel(path) {
  const db = await openReadOnly(path)
  try {
    const acc = {
      // DB-wide, like the confirmed count (never split by run): one assisted run makes the whole count ineligible.
      scoredBenchmarkEligible: true,
      tenantHeaders: null,
      harvestEvent: null,
      rejections: new Map(),
      tools: new Map(),
      engineCounters: new Map(),
      lifecycle: newLifecycle(),
    }
    const findings = readFindings(db)
    readEvents(db, acc)
    readStageRejections(db, acc.rejections)
    const { engineCounters, ...rest } = acc
    const counterTotals = sumRuns(engineCounters)
    bumpSwarmTools(acc.tools, counterTotals)
    return {
      ...rest,
      rejections: sortedTuples(acc.rejections),
      lifecycle: finishLifecycle(acc.lifecycle),
      // `null` = unknown (missing table / unknown schema), never a silent 0; `findings` carries the provenance.
      confirmed: findings.status === 'ok' ? findings.confirmed : null,
      findings,
      firstProve: firstProveOf(counterTotals),
      exchanges: readExchanges(db),
      turns: readTurns(db),
      stageRows: {
        endpoints: countRows(db, 'endpoints'),
        swarmUnits: countRows(db, 'swarm_unit_ledger'),
        verificationLeads: countRows(db, 'verification_leads'),
        kernelInputSnapshots: countRows(db, 'kernel_input_snapshots'),
      },
    }
  } finally {
    db.close()
  }
}
