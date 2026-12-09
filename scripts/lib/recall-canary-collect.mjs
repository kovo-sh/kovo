/**
 * recall-canary collection helpers: worker-side, read-only durable-transcript telemetry (prove calls, exit=127,
 * code-shaped rejection tuples) for every engine wire format, plus parsing of the provider preflight
 * (`scripts/preflight-provider-canary.mjs --json`) report.
 *
 * Tool-result wire formats covered (all from `agent-sessions/*.sqlite` `entries.record.model[]`):
 *   - bash `kovo-run --prove ...` (minimal): `exit=<n>\n<body>` where the body is (or embeds) the kernel verdict JSON;
 *   - direct `run_proof_script` / `prove` / `prove_kernel` (high-coord, accelerated): the bare kernel outcome JSON,
 *     possibly wrapped in text or a fenced block.
 * Results are linked to their call through `toolCallId` (or `toolName`); only prove-call results yield rejects.
 * Only counts and code-shaped strings (`CODE_RE`) ever leave SQLite — never bodies, scripts, or free text.
 */
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'

/** Kernel prove tools dispatched directly (not through bash `kovo-run --prove`). */
export const PROVE_TOOL_NAMES = Object.freeze(['run_proof_script', 'prove', 'prove_kernel'])
/** Schema the provider preflight prints under `--json` (`REPORT_SCHEMA` in preflight-provider-canary.mjs). */
export const PREFLIGHT_REPORT_SCHEMA = 'kovo.preflight-provider-canary/v1'

const CODE_RE = /^[A-Za-z0-9_.:/-]{1,80}$/
const EXIT_LINE_RE = /^exit=(\d+)$/
export const codeOrNull = v => (typeof v === 'string' && CODE_RE.test(v) ? v : null)
export const cellDirName = (engine, target) =>
  `${engine}@${target}`.replace(/[^A-Za-z0-9._-]/g, '_')

/**
 * Every balanced top-level `{...}` span in `text` that parses as a JSON object, in order. String-aware, so braces
 * inside JSON strings never unbalance the scan; tolerates log prefixes/suffixes, fences, and pretty-printing.
 */
export function jsonObjectsIn(text) {
  const s = String(text ?? '')
  const out = []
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
          const v = JSON.parse(s.slice(start, i + 1))
          if (v && typeof v === 'object' && !Array.isArray(v)) out.push(v)
        } catch {
          // Not JSON (e.g. a brace in prose): rescan from the character after this span's opening brace.
          i = start
        }
      }
    }
  }
  return out
}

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

const isKovoRunProve = command => {
  const c = typeof command === 'string' ? command.trimStart() : ''
  return c.startsWith('kovo-run') && c.includes('--prove')
}

/** True for a toolCall that reaches the confirmation kernel (direct prove tool or bash `kovo-run --prove`). */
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
 */
export function rejectFromResultText(text, { linked = false, defaultStage = null } = {}) {
  const { body } = splitExitLine(text)
  const objs = jsonObjectsIn(body)
  for (let i = objs.length - 1; i >= 0; i -= 1) {
    const v = objs[i]
    if (!rejectedVerdict(v, linked)) continue
    const reasonCode = codeOrNull(v.reasonCode) ?? codeOrNull(v.reason) ?? codeOrNull(v.error)
    if (reasonCode === null) continue
    return {
      oracle: codeOrNull(v.oracle),
      failedStage:
        codeOrNull(v.failedStage) ??
        codeOrNull(v.stage) ??
        codeOrNull(v.errorClass) ??
        defaultStage,
      reasonCode,
    }
  }
  return null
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
      if (r) rejects.push(r)
    }
  }
  return { proveCalls, exit127, rejects }
}

/** Every `agent-sessions/*.sqlite` under `<transcripts>/<slot>/<cellDir>/`, keyed by cell dir name. */
function sessionFilesByCell(transcriptsRoot) {
  const out = new Map()
  const dirs = p =>
    existsSync(p) ? readdirSync(p, { withFileTypes: true }).filter(d => d.isDirectory()) : []
  for (const slot of dirs(transcriptsRoot))
    for (const cell of dirs(join(transcriptsRoot, slot.name))) {
      const sessions = join(transcriptsRoot, slot.name, cell.name, 'agent-sessions')
      if (!existsSync(sessions)) continue
      const files = readdirSync(sessions)
        .filter(f => f.endsWith('.sqlite'))
        .map(f => join(sessions, f))
      out.set(cell.name, [...(out.get(cell.name) ?? []), ...files])
    }
  return out
}

function readSessionModels(file) {
  const db = new DatabaseSync(file, { readOnly: true })
  try {
    return db
      .prepare(
        `SELECT json_extract(record, '$.model') AS model FROM entries WHERE json_valid(record)`,
      )
      .all()
      .map(r => (typeof r.model === 'string' ? JSON.parse(r.model) : null))
  } finally {
    db.close()
  }
}

/**
 * Worker-side, read-only transcript counts per engine (summed over its vuln + twin cells). Only counts and
 * code-shaped rejection tuples leave SQLite; an unreadable session is counted in `unreadableSessions`.
 */
export function collectTranscriptTelemetry(transcriptsRoot, { engines, targets }) {
  const byCell = sessionFilesByCell(transcriptsRoot)
  const telemetry = {}
  for (const engine of engines) {
    const t = { proveCalls: 0, exit127: 0, sessions: 0, unreadableSessions: 0, rejects: [] }
    const tally = new Map()
    for (const target of targets)
      for (const file of byCell.get(cellDirName(engine, target)) ?? []) {
        let s
        try {
          s = telemetryFromModels(readSessionModels(file))
        } catch {
          // Counted and carried into every row; evaluateCanaryGate fails closed on any unreadable session.
          t.unreadableSessions += 1
          continue
        }
        t.sessions += 1
        t.proveCalls += s.proveCalls
        t.exit127 += s.exit127
        for (const r of s.rejects) {
          const key = [r.oracle, r.failedStage, r.reasonCode].join('\u0000')
          const prev = tally.get(key) ?? { ...r, count: 0 }
          prev.count += 1
          tally.set(key, prev)
        }
      }
    t.rejects = [...tally.values()].sort(
      (a, b) => b.count - a.count || String(a.reasonCode).localeCompare(String(b.reasonCode)),
    )
    telemetry[engine] = t
  }
  return telemetry
}

const intOrNull = v => (Number.isInteger(v) ? v : null)

/**
 * Structured provider preflight summary from `preflight-provider-canary.mjs --json` stdout (pretty-printed, maybe
 * surrounded by log lines): `{ code, verdict: 'PASS'|'FAIL'|null, reason, requireAll, providers[] }`. `verdict` is
 * null only when no report could be parsed; per-provider rows keep code-shaped fields and numbers only.
 */
export function parsePreflightReport({ code, stdout, error } = {}) {
  const objs = jsonObjectsIn(stdout)
  const report =
    objs.findLast(o => o.schema === PREFLIGHT_REPORT_SCHEMA) ??
    objs.findLast(o => typeof o.pass === 'boolean' || typeof o.verdict === 'string') ??
    null
  let verdict = null
  if (typeof report?.pass === 'boolean') verdict = report.pass ? 'PASS' : 'FAIL'
  else if (report?.verdict === 'PASS' || report?.verdict === 'FAIL') verdict = report.verdict
  const rows = Array.isArray(report?.rows) ? report.rows : []
  return {
    code,
    verdict,
    reason: codeOrNull(report?.reason),
    requireAll: typeof report?.requireAll === 'boolean' ? report.requireAll : null,
    error: codeOrNull(error),
    providers: rows.map(r => ({
      provider: codeOrNull(r?.provider),
      model: codeOrNull(r?.model),
      rank: intOrNull(r?.rank),
      ok: r?.ok === true,
      multiToolOk: r?.multiToolOk === true,
      status: intOrNull(r?.status),
      latencyMs: intOrNull(r?.latencyMs),
      errorCode: codeOrNull(r?.errorCode),
    })),
  }
}

/** Top-level data-dir files the snapshot carries besides `kovo.sqlite` (profile breaker metadata). */
const SNAPSHOT_EXTRA_FILES = Object.freeze(['.model-profile-failures.json'])

/**
 * Ephemeral, owner-only preflight data dir under `scratchRoot`: `kovo.sqlite` copied through a read-only
 * `VACUUM INTO` (consistent even mid-write under WAL) plus the regular files of `credentials/` at mode 600.
 * Nothing else is copied, so `process-lock*` is never read or touched. `cleanup()` removes the whole dir.
 */
export function snapshotPreflightDataDir(sourceDir, scratchRoot) {
  mkdirSync(scratchRoot, { recursive: true, mode: 0o700 })
  const dir = mkdtempSync(join(scratchRoot, 'recall-canary-preflight-'))
  chmodSync(dir, 0o700)
  const cleanup = () => rmSync(dir, { recursive: true, force: true })
  try {
    const db = join(sourceDir, 'kovo.sqlite')
    if (existsSync(db)) {
      const dest = join(dir, 'kovo.sqlite')
      const src = new DatabaseSync(db, { readOnly: true })
      try {
        src.exec(`VACUUM INTO '${dest.replaceAll("'", "''")}'`)
      } finally {
        src.close()
      }
      chmodSync(dest, 0o600)
    }
    const copy = (from, to) => {
      copyFileSync(from, to)
      chmodSync(to, 0o600)
    }
    for (const f of SNAPSHOT_EXTRA_FILES)
      if (existsSync(join(sourceDir, f))) copy(join(sourceDir, f), join(dir, f))
    const creds = join(sourceDir, 'credentials')
    if (existsSync(creds)) {
      mkdirSync(join(dir, 'credentials'), { mode: 0o700 })
      for (const e of readdirSync(creds, { withFileTypes: true }))
        if (e.isFile()) copy(join(creds, e.name), join(dir, 'credentials', e.name))
    }
  } catch (err) {
    cleanup()
    throw err
  }
  return { dir, cleanup }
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

/** Default foundry checkout for the manifest: `KOVO_FOUNDRY_DIR`, else the repo's sibling `../foundry`. */
export const defaultManifestFoundryDir = (env = process.env) =>
  env.KOVO_FOUNDRY_DIR
    ? resolve(env.KOVO_FOUNDRY_DIR)
    : resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', 'foundry')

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
 */
export function loadTargetManifest({
  target,
  foundryDir,
  containerLabels,
  env = process.env,
} = {}) {
  if (!TARGET_NAME_RE.test(String(target ?? '')))
    throw new TargetManifestError(`invalid target name '${target}'`)
  const file = targetManifestPath(
    foundryDir ? resolve(foundryDir) : defaultManifestFoundryDir(env),
    target,
  )
  let fromFile = null
  if (existsSync(file)) {
    try {
      fromFile = JSON.parse(readFileSync(file, 'utf8'))
    } catch (err) {
      throw new TargetManifestError(
        `target manifest ${file} is not valid JSON (${err?.name ?? 'error'})`,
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
