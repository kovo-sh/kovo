/**
 * recall-canary collection helpers: worker-side, read-only durable-transcript telemetry (prove calls, exit=127,
 * code-shaped rejection tuples) for every engine wire format, plus parsing of the provider preflight
 * (`scripts/preflight-provider-canary.mjs --json`) report.
 *
 * Tool-result wire formats covered (all from `agent-sessions/*.sqlite` `entries.record.model[]`):
 *   - bash `kovo-run --prove ...` (minimal): `exit=<n>\n<body>` where the body is (or embeds) the kernel verdict JSON;
 *   - direct `run_proof_script` / `prove` / `prove_kernel` (archived transcripts): the bare kernel outcome JSON,
 *     possibly wrapped in text or a fenced block.
 * Results are linked to their call through `toolCallId` (or `toolName`); only prove-call results yield rejects.
 * Only counts and code-shaped strings (`CODE_RE`) ever leave SQLite — never bodies, scripts, or free text.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { safeJsonParse } from '../../src/server/core/ports/store-primitives.ts'
import { snapshotDataDir } from './data-dir-snapshot.mts'
import { isKovoRunProve, PROVE_TOOL_NAMES } from './harness-contracts.mts'
import { jsonObjectsIn, parsePreflightResult } from './script-schemas.mts'

export { jsonObjectsIn, PROVE_TOOL_NAMES }

const CODE_RE = /^[A-Za-z0-9_.:/-]{1,80}$/
const EXIT_LINE_RE = /^exit=(\d+)$/
export const codeOrNull = v => (typeof v === 'string' && CODE_RE.test(v) ? v : null)
export const cellDirName = (engine, target) =>
  `${engine}@${target}`.replace(/[^A-Za-z0-9._-]/g, '_')

/** Last whole-line JSON value in `text` (single-line machine output such as the remote `collect` subcommand). */
export function lastJsonLine(text) {
  for (const line of String(text ?? '')
    .trim()
    .split('\n')
    .reverse()) {
    try {
      return JSON.parse(line)
    } catch {
      // not a JSON line; keep scanning upwards
    }
  }
  return null
}

/** Parsed JSON file, or `null` when it is absent or unparseable (callers fail closed on `null`). */
export const readJsonOrNull = path => {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch {
    return null
  }
}

/**
 * True for a toolCall that reaches the confirmation kernel: a direct prove tool, or bash `kovo-run --prove` matched by
 * the strict token matcher (`kovo-runner`, `--prover`, `echo kovo-run --prove` never count).
 */
export function isProveCall(call) {
  if (!call || call.type !== 'toolCall') return false
  return PROVE_TOOL_NAMES.includes(call.name) || isKovoRunProve(call.arguments?.command)
}

/** `{ exitCode, body }`: strips a leading `exit=<n>` line (bash wire), else the whole text is the body. */
export function splitExitLine(text) {
  const s = String(text ?? '')
  const nl = s.indexOf('\n')
  const first = nl === -1 ? s : s.slice(0, nl)
  const m = EXIT_LINE_RE.exec(first.trim())
  if (!m) return { exitCode: null, body: s }
  return { exitCode: Number(m[1]), body: nl === -1 ? '' : s.slice(nl + 1) }
}

const rejectedVerdict = (v, linked) =>
  v.confirmed === false || (linked && v.ok === false && v.confirmed !== true)

/**
 * Code-shaped rejection tuple `{ oracle, failedStage, reasonCode }` from one prove tool result, or null.
 * `linked` = the result is known to answer a prove call (then `ok:false` counts too); unlinked results count only
 * with an explicit `confirmed:false` kernel verdict. `defaultStage` fills a missing stage (direct `prove` => 'prove').
 * A rejected verdict without any code-shaped reason yields `reasonCode: null` (counted as uncoded, never dropped);
 * a coded verdict later in the body wins over an uncoded one.
 * @param {string} text
 * @param {{ linked?: boolean, defaultStage?: string | null }} [opts]
 */
export function rejectFromResultText(text, { linked = false, defaultStage = null } = {}) {
  const { body } = splitExitLine(text)
  const objs = jsonObjectsIn(body)
  /** @type {{ oracle: string | null, failedStage: string | null, reasonCode: string | null } | null} */
  let uncoded = null
  for (let i = objs.length - 1; i >= 0; i -= 1) {
    const v = objs[i]
    if (!rejectedVerdict(v, linked)) continue
    const reasonCode = codeOrNull(v.reasonCode) ?? codeOrNull(v.reason) ?? codeOrNull(v.error)
    const tuple = {
      oracle: codeOrNull(v.oracle),
      failedStage:
        codeOrNull(v.failedStage) ??
        codeOrNull(v.stage) ??
        codeOrNull(v.errorClass) ??
        defaultStage,
      reasonCode,
    }
    if (reasonCode !== null) return tuple
    uncoded ??= tuple
  }
  return uncoded
}

const proveToolStage = name => (name === 'prove' || name === 'prove_kernel' ? 'prove' : null)

/** Per-session counts over parsed `model[]` message arrays (one per `entries` row). */
export function telemetryFromModels(models) {
  const calls = new Map()
  const messages = models.flatMap(m => (Array.isArray(m) ? m : []))
  let proveCalls = 0
  for (const msg of messages)
    if (msg?.role === 'assistant' && Array.isArray(msg.content))
      for (const c of msg.content) {
        if (c?.type !== 'toolCall') continue
        if (isProveCall(c)) proveCalls += 1
        if (c.id) calls.set(c.id, c)
      }
  let exit127 = 0
  let rejectsUncoded = 0
  const rejects = []
  for (const msg of messages) {
    if (msg?.role !== 'toolResult' || !Array.isArray(msg.content)) continue
    const call = msg.toolCallId ? calls.get(msg.toolCallId) : undefined
    const name = call?.name ?? msg.toolName ?? null
    const linked = call ? isProveCall(call) : PROVE_TOOL_NAMES.includes(name)
    for (const c of msg.content) {
      if (c?.type !== 'text' || typeof c.text !== 'string') continue
      if (splitExitLine(c.text).exitCode === 127) exit127 += 1
      // A result linked to a non-prove call (http_send, ls, ...) never yields a kernel reject.
      if (call && !linked) continue
      const r = rejectFromResultText(c.text, { linked, defaultStage: proveToolStage(name) })
      if (r?.reasonCode === null) rejectsUncoded += 1
      else if (r) rejects.push(r)
    }
  }
  return { proveCalls, exit127, rejects, rejectsUncoded }
}

const byName = (a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)
const cmpStr = (a, b) => {
  const x = a ?? ''
  const y = b ?? ''
  return x < y ? -1 : x > y ? 1 : 0
}

/** Deterministic reject order: count desc, then the full `(target, oracle, failedStage, reasonCode)` tuple. */
export const compareRejectTuples = (a, b) =>
  b.count - a.count ||
  cmpStr(a.target, b.target) ||
  cmpStr(a.oracle, b.oracle) ||
  cmpStr(a.failedStage, b.failedStage) ||
  cmpStr(a.reasonCode, b.reasonCode)

/**
 * Every `agent-sessions/*.sqlite` under `<transcripts>/<slot>/<cellDir>/`, keyed by cell dir name. Every
 * `readdirSync` level is sorted by name so session order (and any order-sensitive tally) is deterministic.
 */
function sessionFilesByCell(transcriptsRoot) {
  const out = new Map()
  const dirs = p =>
    existsSync(p)
      ? readdirSync(p, { withFileTypes: true })
          .filter(d => d.isDirectory())
          .sort(byName)
      : []
  for (const slot of dirs(transcriptsRoot))
    for (const cell of dirs(join(transcriptsRoot, slot.name))) {
      const sessions = join(transcriptsRoot, slot.name, cell.name, 'agent-sessions')
      if (!existsSync(sessions)) continue
      const files = readdirSync(sessions)
        .filter(f => f.endsWith('.sqlite'))
        .sort()
        .map(f => join(sessions, f))
      out.set(cell.name, [...(out.get(cell.name) ?? []), ...files])
    }
  return out
}

function readSessionTelemetry(file) {
  const db = new DatabaseSync(file, { readOnly: true })
  try {
    const models = []
    let unreadableRows = 0
    for (const row of db.prepare('SELECT record FROM entries').iterate()) {
      /** @type {unknown} */
      const record = typeof row.record === 'string' ? safeJsonParse(row.record, null) : null
      if (!record || typeof record !== 'object' || Array.isArray(record)) {
        unreadableRows += 1
        continue
      }
      if ('model' in record) {
        if (Array.isArray(record.model)) models.push(record.model)
        else unreadableRows += 1
      }
    }
    return { ...telemetryFromModels(models), unreadableRows }
  } finally {
    db.close()
  }
}

const CELL_COUNTERS = Object.freeze([
  'proveCalls',
  'exit127',
  'sessions',
  'unreadableSessions',
  'rejectsUncoded',
])

/** Tally one session's coded rejects into its cell's `(oracle, failedStage, reasonCode)` map. */
function tallyRejects(tally, rejects) {
  for (const r of rejects) {
    const key = [r.oracle, r.failedStage, r.reasonCode].join('\u0000')
    const prev = tally.get(key) ?? { ...r, count: 0 }
    prev.count += 1
    tally.set(key, prev)
  }
}

/**
 * Worker-side, read-only transcript counts per engine plus `cells[]`: the same counts per `--targets` cell in
 * order. Rejects are kept PER CELL (`cells[i].rejects`): a clean-twin cell's rejects are never merged into the
 * vulnerable cell's tuples; the engine-level `rejects` lists every cell's tuples tagged with their `target`.
 * A rejected verdict without a code-shaped reason is counted in `rejectsUncoded` (per cell + engine), never dropped.
 * Only counts and code-shaped rejection tuples leave SQLite. Partially readable sessions retain their valid-row
 * counts and are included in `unreadableSessions` so corruption reaches the canary gate.
 */
export function collectTranscriptTelemetry(transcriptsRoot, { engines, targets }) {
  const byCell = sessionFilesByCell(transcriptsRoot)
  const telemetry = {}
  for (const engine of engines) {
    const t = {
      proveCalls: 0,
      exit127: 0,
      sessions: 0,
      unreadableSessions: 0,
      unreadableRows: 0,
      rejectsUncoded: 0,
      /** @type {Array<Record<string, unknown> & { count: number }>} */
      rejects: [],
      /**
       * @type {Array<{ target: string, proveCalls: number, exit127: number, sessions: number,
       *   unreadableSessions: number, rejectsUncoded: number, rejects: Array<object> }>}
       */
      cells: [],
    }
    for (const target of targets) {
      const c = {
        target,
        proveCalls: 0,
        exit127: 0,
        sessions: 0,
        unreadableSessions: 0,
        rejectsUncoded: 0,
        /** @type {Array<Record<string, unknown> & { count: number }>} */
        rejects: [],
      }
      const tally = new Map()
      for (const file of byCell.get(cellDirName(engine, target)) ?? []) {
        let s
        try {
          s = readSessionTelemetry(file)
        } catch {
          // Counted and carried into every row; evaluateCanaryGate fails closed on any unreadable session.
          c.unreadableSessions += 1
          continue
        }
        if (s.unreadableRows > 0) c.unreadableSessions += 1
        else c.sessions += 1
        t.unreadableRows += s.unreadableRows
        c.proveCalls += s.proveCalls
        c.exit127 += s.exit127
        c.rejectsUncoded += s.rejectsUncoded
        tallyRejects(tally, s.rejects)
      }
      c.rejects = [...tally.values()].sort(compareRejectTuples)
      for (const k of CELL_COUNTERS) t[k] += c[k]
      t.rejects.push(...c.rejects.map(r => ({ target, ...r })))
      t.cells.push(c)
    }
    t.rejects.sort(compareRejectTuples)
    telemetry[engine] = t
  }
  return telemetry
}

const intOrNull = v => (Number.isInteger(v) ? v : null)

/**
 * Structured provider preflight summary from `preflight-provider-canary.mjs --json` stdout (pretty-printed, maybe
 * surrounded by log lines), parsed ONLY through the typed `parsePreflightResult` (`kovo.preflight-canary/v1`):
 * `{ code, verdict: 'PASS'|'FAIL'|null, parseError, reason, error, providers[] }`. `verdict` is null
 * exactly when the typed parser rejected the output, and then `parseError` carries its stable code — the caller
 * fails closed on any non-PASS verdict. Per-provider rows keep code-shaped fields and numbers only.
 * @param {{ code?: unknown, stdout?: unknown, error?: unknown }} [input]
 */
export function parsePreflightReport({ code, stdout, error } = {}) {
  const parsed = parsePreflightResult(stdout)
  const report = parsed.ok ? parsed.value : null
  return {
    code,
    verdict: report?.verdict ?? null,
    parseError: parsed.ok ? null : parsed.error,
    reason: codeOrNull(report?.reason),
    error: codeOrNull(error),
    providers: (report?.providers ?? []).map(r => ({
      provider: codeOrNull(r.provider),
      model: codeOrNull(r.model),
      rank: intOrNull(r.rank),
      ok: r.ok === true,
      multiToolOk: r.multiToolOk === true,
      status: intOrNull(r.status),
      latencyMs: intOrNull(r.latencyMs),
      errorCode: codeOrNull(r.errorCode),
    })),
  }
}

/**
 * Ephemeral, owner-only preflight data dir under `scratchRoot` (the shared lock-free `snapshotDataDir`): never the
 * live dir or its `process-lock*`. `cleanup()` removes the whole dir.
 */
export function snapshotPreflightDataDir(sourceDir, scratchRoot) {
  return snapshotDataDir(sourceDir, scratchRoot, 'recall-canary-preflight-')
}

// ---------------------------------------------------------------------------------------------------------------
// Air-gapped warm-farm target manifest (operator diagnostics only; never read by src/server/** or worker/**)
// ---------------------------------------------------------------------------------------------------------------

/** `bugSource` values a target manifest may declare. */
export const TARGET_BUG_SOURCES = Object.freeze(['upstream-cve', 'planted'])
/** Docker label namespace whose `<prefix><field>` entries override manifest fields (`surfaceProtocols` is a csv). */
export const TARGET_LABEL_PREFIX = 'kovo.target.'
const MANIFEST_STRING_FIELDS = Object.freeze([
  'app',
  'vulnVersion',
  'cleanVersion',
  'bugSource',
  'notes',
])
const TARGET_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/

export class TargetManifestError extends Error {}

export const targetManifestPath = (foundryDir, target) =>
  join(foundryDir, 'scripts', 'oss-dogfood', 'targets', `${target}.manifest.json`)

/** `kovo.target.<field>` Docker labels -> manifest field overrides (only known fields; csv protocols split). */
function manifestFieldsFromLabels(labels) {
  const out = {}
  if (labels === null || labels === undefined) return out
  if (typeof labels !== 'object' || Array.isArray(labels))
    throw new TargetManifestError('container labels must be a { label: value } object')
  for (const field of [...MANIFEST_STRING_FIELDS, 'surfaceProtocols']) {
    const v = labels[`${TARGET_LABEL_PREFIX}${field}`]
    if (v === undefined) continue
    if (typeof v !== 'string')
      throw new TargetManifestError(`label ${TARGET_LABEL_PREFIX}${field} must be a string`)
    out[field] =
      field === 'surfaceProtocols'
        ? v
            .split(',')
            .map(x => x.trim())
            .filter(Boolean)
        : v
  }
  return out
}

/** Validate + normalize the merged manifest; any schema violation fails fast (never a half-read header). */
function validateTargetManifest(raw, where) {
  const bad = detail => new TargetManifestError(`target manifest (${where}): ${detail}`)
  for (const f of ['app', 'vulnVersion', 'cleanVersion'])
    if (typeof raw[f] !== 'string' || raw[f].trim() === '')
      throw bad(`${f} must be a non-empty string`)
  if (!TARGET_BUG_SOURCES.includes(raw.bugSource))
    throw bad(`bugSource must be one of ${TARGET_BUG_SOURCES.join(' | ')}`)
  const protocols = raw.surfaceProtocols
  if (!Array.isArray(protocols) || protocols.some(p => typeof p !== 'string' || p.trim() === ''))
    throw bad('surfaceProtocols must be an array of non-empty strings')
  if (raw.notes !== undefined && typeof raw.notes !== 'string') throw bad('notes must be a string')
  const oneLine = v => v.replace(/\s+/g, ' ').trim()
  return {
    app: oneLine(raw.app),
    vulnVersion: oneLine(raw.vulnVersion),
    cleanVersion: oneLine(raw.cleanVersion),
    bugSource: raw.bugSource,
    surfaceProtocols: protocols.map(oneLine),
    ...(raw.notes !== undefined && oneLine(raw.notes) !== '' ? { notes: oneLine(raw.notes) } : {}),
  }
}

/**
 * Air-gapped target manifest for the canary header: `<foundryDir>/scripts/oss-dogfood/targets/<target>.manifest.json`
 * merged under any `kovo.target.*` container labels (labels win). Schema: `{ app, vulnVersion, cleanVersion,
 * bugSource: 'upstream-cve' | 'planted', surfaceProtocols: string[], notes? }`. Returns null when neither a manifest
 * nor a `kovo.target.*` label exists (ad-hoc targets); a present but malformed one throws `TargetManifestError`.
 * @param {{ target?: unknown, foundryDir?: unknown, containerLabels?: unknown }} [input]
 */
export function loadTargetManifest({ target, foundryDir, containerLabels } = {}) {
  if (!TARGET_NAME_RE.test(String(target ?? '')))
    throw new TargetManifestError(`invalid target name '${target}'`)
  // The caller owns foundry resolution (recall-canary's resolveFoundryDir) so the manifest and the race read the
  // same checkout; there is deliberately no second default here.
  if (typeof foundryDir !== 'string' || foundryDir === '')
    throw new TargetManifestError('foundryDir is required (resolve it with resolveFoundryDir)')
  const file = targetManifestPath(resolve(foundryDir), target)
  /** @type {Record<string, unknown> | null} */
  let fromFile = null
  if (existsSync(file)) {
    try {
      fromFile = JSON.parse(readFileSync(file, 'utf8'))
    } catch (err) {
      throw new TargetManifestError(
        `target manifest ${file} is not valid JSON (${err instanceof Error ? err.name : 'error'})`,
      )
    }
    if (!fromFile || typeof fromFile !== 'object' || Array.isArray(fromFile))
      throw new TargetManifestError(`target manifest ${file} must hold a JSON object`)
  }
  const fromLabels = manifestFieldsFromLabels(containerLabels)
  const labelled = Object.keys(fromLabels).length > 0
  if (fromFile === null && !labelled) return null
  const where = [
    fromFile !== null ? file : null,
    labelled ? `${TARGET_LABEL_PREFIX}* labels` : null,
  ]
    .filter(Boolean)
    .join(' + ')
  return validateTargetManifest({ ...fromFile, ...fromLabels }, where)
}

/** The 1-2 line diagnostic header: `Target: <app> <vuln> vs <clean> | source=<bugSource> | protocols=[...]`. */
export function formatTargetManifestHeader(manifest) {
  if (!manifest) return []
  const head =
    `Target: ${manifest.app} ${manifest.vulnVersion} vs ${manifest.cleanVersion} | ` +
    `source=${manifest.bugSource} | protocols=[${manifest.surfaceProtocols.join(',')}]`
  return manifest.notes ? [head, `Notes: ${manifest.notes}`] : [head]
}
