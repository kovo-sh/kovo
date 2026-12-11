/**
 * Shared fingerprint ledger primitives (one module for `scripts/bug-hunt-gate.mjs` and the
 * `kovo.ground-truth/v2` funnel-ledger in `scripts/lib/ground-truth-schema.mjs`).
 *
 * - `loadLedger` / `saveLedger`: atomic JSON ledger (`{ lastAuditedSha, rotationCursor, runs, findings }`).
 *   A missing ledger is empty; an unparseable one fails fast (exit 2) and is never silently overwritten.
 * - `atomicWriteFile`: temp file in the same dir + `renameSync` (mode 600), shared by both ledgers.
 * - `fingerprintOf`: deterministic finding key (explicit `id`, else `file:symbol:class`).
 * - `recordFinding`: upsert one finding by fingerprint (explicit `fingerprint`/`id`, else `file:symbol:class`),
 *   preserving every other ledger field; status / fixBranch transitions append to its `history`, so a reopened
 *   P0/P1 re-enters the class-flush window.
 * - `markAudited`: append one audited run (retention-capped) and advance `lastAuditedSha`.
 * - `git` / `isReachable` / `jsonObject` / `intFlag`: the gate CLIs' shared git + flag primitives.
 * - `detectClassFlushAlerts`: `$0` class-flush trigger shared by bug-hunt + shift-left gate output.
 * - `isP0OrP1` / `fixedSiblingSweeps`: P0/P1 severity predicate and the bug-hunt first-hit sibling-sweep list.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'

export const OPEN_STATUSES = Object.freeze(['open', 'in_flight'])
export const CLOSED_STATUSES = Object.freeze(['fixed', 'wont_fix'])

/** Expected failures carry an exit code (1 bad input, 2 corrupt state / git failure). */
export const fail = (message, exitCode = 1) => Object.assign(new Error(message), { exitCode })
export const isObj = v => !!v && typeof v === 'object' && !Array.isArray(v)

const EMPTY_LEDGER = '{"lastAuditedSha":null,"rotationCursor":0,"runs":[],"findings":{}}'
const emptyLedger = () => JSON.parse(EMPTY_LEDGER)

/**
 * Missing ledger -> empty; unparseable ledger fails fast (never silently overwritten).
 * `rotationModulo` (lens count) wraps the cursor; when omitted the stored cursor is kept as-is.
 */
export function loadLedger(path, { rotationModulo } = {}) {
  if (!existsSync(path)) return emptyLedger()
  let raw
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw fail(`corrupt ledger ${path}: ${err.message} (fix or delete it)`, 2)
  }
  if (!isObj(raw)) throw fail(`corrupt ledger ${path}: top level must be an object`, 2)
  const cursor = raw.rotationCursor
  const valid = Number.isInteger(cursor) && cursor >= 0
  return {
    lastAuditedSha: typeof raw.lastAuditedSha === 'string' ? raw.lastAuditedSha : null,
    rotationCursor: !valid ? 0 : rotationModulo ? cursor % rotationModulo : cursor,
    runs: Array.isArray(raw.runs) ? raw.runs : [],
    findings: isObj(raw.findings) ? raw.findings : {},
  }
}

/** Atomic write: temp file in the same dir + `renameSync`. */
export function atomicWriteFile(path, text) {
  mkdirSync(dirname(path), { recursive: true })
  const tmp = `${path}.tmp-${process.pid}-${Math.random().toString(36).slice(2, 10)}`
  try {
    writeFileSync(tmp, text, { mode: 0o600 })
    renameSync(tmp, path)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}

export function saveLedger(path, ledger) {
  atomicWriteFile(path, `${JSON.stringify(ledger, null, 2)}\n`)
}

/** Deterministic key: explicit `id`, else `file:symbol:class`. */
export function fingerprintOf(f, flag = '--record-finding') {
  if (typeof f.id === 'string' && f.id.trim()) return f.id.trim()
  const parts = [f.file, f.symbol, f.class]
  if (parts.every(v => typeof v === 'string' && v.trim())) return parts.join(':')
  throw fail(`${flag}: needs a non-empty \`id\` or \`file\` + \`symbol\` + \`class\``)
}

const FINDING_FIELDS = Object.freeze([
  'file',
  'symbol',
  'class',
  'line',
  'severity',
  'lens',
  'summary',
  'fixBranch',
])

/** Upsert one finding by fingerprint; status / fixBranch transitions append to its `history`. */
export function recordFinding({ ledgerPath, finding }) {
  const explicit = typeof finding.fingerprint === 'string' ? finding.fingerprint : undefined
  const id = fingerprintOf(explicit ? { ...finding, id: explicit } : finding)
  const status = finding.status ?? 'open'
  const statuses = [...OPEN_STATUSES, ...CLOSED_STATUSES]
  if (!statuses.includes(status))
    throw fail(`--record-finding: status must be ${statuses.join('|')}`)
  const ledger = loadLedger(ledgerPath)
  const prev = isObj(ledger.findings[id]) ? ledger.findings[id] : null
  const at = new Date().toISOString()
  const entry = { id, status, history: Array.isArray(prev?.history) ? [...prev.history] : [] }
  for (const k of FINDING_FIELDS) entry[k] = finding[k] ?? prev?.[k] ?? null
  entry.firstSeenAt = prev?.firstSeenAt ?? at
  entry.updatedAt = at
  const transitioned =
    !prev || prev.status !== status || (prev.fixBranch ?? null) !== entry.fixBranch
  if (transitioned) entry.history.push({ at, status, fixBranch: entry.fixBranch })
  ledger.findings[id] = entry
  saveLedger(ledgerPath, ledger)
  return {
    action: 'RECORDED_FINDING',
    fingerprint: id,
    created: !prev,
    transitioned,
    finding: entry,
  }
}

/** Runs git; returns stdout, or `null` on failure when `soft` (else throws an exit-2 error). */
export function git(repo, args, soft = false) {
  try {
    const opts = { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 64 << 20 }
    return execFileSync('git', ['-C', repo, ...args], opts)
  } catch (err) {
    if (soft) return null
    const why = String(err.stderr || err.message)
      .split('\n')
      .find(Boolean)
    throw fail(`git ${args[0]} failed in ${repo}: ${why}`, 2)
  }
}

/** `sha` names a commit that is an ancestor of `HEAD` in `repo`. */
export function isReachable(repo, sha) {
  if (!sha || !/^[0-9a-f]{4,64}$/i.test(sha)) return false
  if (git(repo, ['cat-file', '-e', `${sha}^{commit}`], true) === null) return false
  return git(repo, ['merge-base', '--is-ancestor', sha, 'HEAD'], true) !== null
}

/** Append one audited run (keeping the last `retention`) and advance `lastAuditedSha` to `sha`. */
export function markAudited({ repo, ledgerPath, sha, summary = null, retention }) {
  const resolved = git(repo, ['rev-parse', '--verify', '--quiet', `${sha}^{commit}`], true)?.trim()
  if (!resolved) throw fail(`--mark-audited: cannot resolve commit ${sha}`)
  const ledger = loadLedger(ledgerPath)
  const run = { sha: resolved, previousSha: ledger.lastAuditedSha, at: new Date().toISOString() }
  if (summary) run.summary = summary
  ledger.runs = [...ledger.runs, run].slice(-retention)
  ledger.lastAuditedSha = resolved
  saveLedger(ledgerPath, ledger)
  return { action: 'MARKED_AUDITED', lastAuditedSha: resolved, runs: ledger.runs.length }
}

/** Parse a CLI flag value that must be a JSON object (exit 1 otherwise). */
export function jsonObject(raw, flag) {
  let v
  try {
    v = JSON.parse(raw)
  } catch (err) {
    throw fail(`${flag}: invalid JSON (${err.message})`)
  }
  if (!isObj(v)) throw fail(`${flag}: expected a JSON object`)
  return v
}

/** Parse an integer CLI flag `>= min` (exit 1 otherwise). */
export function intFlag(raw, flag, min) {
  const n = Number(raw)
  if (!Number.isInteger(n) || n < min) throw fail(`${flag} must be an integer >= ${min}`)
  return n
}

const FLUSH_SEVERITIES = Object.freeze(['P0', 'P1'])
const HOUR_MS = 3_600_000

/** `severity` normalizes (trim + upper-case) to `P0` or `P1`. */
export const isP0OrP1 = severity =>
  FLUSH_SEVERITIES.includes(
    String(severity ?? '')
      .trim()
      .toUpperCase(),
  )

/**
 * When a currently `fixed` finding last transitioned into `fixed`: the latest `fixed` history entry, else
 * `updatedAt` (pre-history ledgers). `NaN` when the finding is not fixed or no timestamp parses.
 */
function fixedAtMs(f) {
  if (f.status !== 'fixed') return Number.NaN
  const history = Array.isArray(f.history) ? f.history : []
  const times = history.filter(h => isObj(h) && h.status === 'fixed').map(h => Date.parse(h.at))
  const parsed = times.filter(Number.isFinite)
  return parsed.length ? Math.max(...parsed) : Date.parse(f.updatedAt)
}

/**
 * First-hit sibling sweeps: every P0/P1 finding whose status became `fixed` strictly after `sinceMs`
 * (the previous audit run's timestamp; `null` = no prior audit, so every fixed P0/P1 qualifies).
 * Sorted by `fixedAt`, then fingerprint.
 */
export function fixedSiblingSweeps(ledger, { sinceMs }) {
  if (sinceMs !== null && !Number.isFinite(sinceMs))
    throw fail('fixedSiblingSweeps: sinceMs must be a finite epoch ms or null')
  const sweeps = []
  for (const [fp, f] of Object.entries(ledger.findings)) {
    if (!isObj(f) || !isP0OrP1(f.severity)) continue
    const fixedMs = fixedAtMs(f)
    if (!Number.isFinite(fixedMs) || (sinceMs !== null && fixedMs <= sinceMs)) continue
    const fixedAt = new Date(fixedMs).toISOString()
    sweeps.push({ fingerprint: fp, file: f.file ?? null, class: f.class ?? null, fixedAt })
  }
  return sweeps.sort(
    (a, b) => a.fixedAt.localeCompare(b.fixedAt) || a.fingerprint.localeCompare(b.fingerprint),
  )
}

/**
 * Latest time a finding entered the ledger as live work: `firstSeenAt`, any `history` transition into
 * an open status, or (open findings without either) `updatedAt`. `NaN` when no timestamp parses.
 */
function lastOpenedMs(f) {
  const times = [Date.parse(f.firstSeenAt)]
  for (const h of Array.isArray(f.history) ? f.history : []) {
    if (isObj(h) && OPEN_STATUSES.includes(h.status)) times.push(Date.parse(h.at))
  }
  const parsed = times.filter(Number.isFinite)
  if (!parsed.length && OPEN_STATUSES.includes(f.status)) parsed.push(Date.parse(f.updatedAt))
  return parsed.length ? Math.max(...parsed) : Number.NaN
}

/**
 * `$0` class-flush trigger: P0/P1 findings opened within the last `windowHours`, grouped by
 * normalized `class`; every class with `>= threshold` distinct fingerprints yields one alert
 * recommending a single class-wide flush instead of another point patch. Classless findings and
 * future-dated timestamps never count. Alerts sort by count desc, then class.
 */
export function detectClassFlushAlerts(ledger, { nowMs, windowHours = 24, threshold = 2 }) {
  if (!Number.isFinite(nowMs)) throw fail('detectClassFlushAlerts: nowMs must be a finite epoch ms')
  const since = nowMs - windowHours * HOUR_MS
  const byClass = new Map()
  for (const [fp, f] of Object.entries(ledger.findings)) {
    if (!isObj(f) || typeof f.class !== 'string' || !f.class.trim()) continue
    if (!isP0OrP1(f.severity)) continue
    const opened = lastOpenedMs(f)
    if (!(opened >= since && opened <= nowMs)) continue
    const cls = f.class.trim().toLowerCase()
    const group = byClass.get(cls) ?? { fingerprints: new Set(), files: new Set() }
    group.fingerprints.add(fp)
    if (typeof f.file === 'string' && f.file) group.files.add(f.file)
    byClass.set(cls, group)
  }
  const alerts = []
  for (const [cls, g] of byClass) {
    if (g.fingerprints.size < threshold) continue
    alerts.push({
      class: cls,
      count: g.fingerprints.size,
      windowHours,
      fingerprints: [...g.fingerprints].sort(),
      files: [...g.files].sort(),
      recommendation: 'CLASS_FLUSH_RECOMMENDED',
    })
  }
  return alerts.sort((a, b) => b.count - a.count || a.class.localeCompare(b.class))
}
