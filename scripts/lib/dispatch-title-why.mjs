/**
 * Human-readable dispatch labels (`ACT-TITLES: a`): an optional plain-English `title` and 1-line `why`
 * per dispatched job (plus an optional DAG `wave_title`), so Pino's Activity panel can show what a
 * job does and why instead of a bare stream slug.
 *
 * Labels are display metadata only: they never affect placement, merging, or the worker prompt. They are
 * sanitized to one line (control characters / newlines collapse to a single space) and echoed JSON-quoted
 * in `[kovo-dispatch] start` / `[dispatch-worker] start` lines and persisted on the worker-registry entry.
 * Omitting them keeps every existing caller byte-for-byte unchanged.
 */

import { resolve } from 'node:path'

export const WORKER_TITLE_ENV = 'KOVO_JOB_TITLE'
export const WORKER_WHY_ENV = 'KOVO_JOB_WHY'
export const LABEL_KEYS = Object.freeze(['title', 'why'])
const LABEL_ENV = Object.freeze({ title: WORKER_TITLE_ENV, why: WORKER_WHY_ENV })
const MANIFEST_OBJECT_KEYS = new Set([
  'title',
  'jobs',
  'allowDeepDagReason',
  'originRoom',
  'milestoneId',
])

/** One display line: control chars / newlines -> single space, whitespace collapsed, trimmed. */
export function sanitizeLabel(value) {
  if (value === undefined || value === null) return ''
  return String(value)
    .replace(/[\u0000-\u001f\u007f-\u009f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
}

/** JSON-quoted single-line label (safe to embed in a `key="..."` log token). */
export function quoteLabel(value) {
  return JSON.stringify(sanitizeLabel(value))
}

/** Validate + sanitize `{ title?, why? }` from a job object; empty-after-sanitize labels are dropped. */
export function normalizeLabels(raw, where, UsageError = Error) {
  const out = {}
  for (const key of LABEL_KEYS) {
    if (raw?.[key] === undefined) continue
    if (typeof raw[key] !== 'string') throw new UsageError(`${where}: ${key} must be a string`)
    const clean = sanitizeLabel(raw[key])
    if (clean) out[key] = clean
  }
  return out
}

/** Labels from `KOVO_JOB_TITLE` / `KOVO_JOB_WHY` (sanitized; absent/blank -> omitted). */
export function labelsFromEnv(env = {}) {
  const out = {}
  for (const key of LABEL_KEYS) {
    const clean = sanitizeLabel(env?.[LABEL_ENV[key]])
    if (clean) out[key] = clean
  }
  return out
}

/** Explicit labels win over env labels, key by key. */
export function resolveLabels(explicit, env) {
  return { ...labelsFromEnv(env), ...normalizeLabels(explicit, 'labels') }
}

/** ` title="..." why="..."` (leading space) for the labels that are set; '' when none. */
export function labelLogFields(labels = {}) {
  return LABEL_KEYS.filter(k => labels[k])
    .map(k => ` ${k}=${quoteLabel(labels[k])}`)
    .join('')
}

/** ` wave_title="..."` (leading space) when set; '' otherwise. */
export function waveTitleLogField(waveTitle) {
  const clean = sanitizeLabel(waveTitle)
  return clean ? ` wave_title=${JSON.stringify(clean)}` : ''
}

/** `--title <t> --why <w>` worker argv for the labels that are set. */
export function labelArgv(labels = {}) {
  return LABEL_KEYS.flatMap(k => (labels[k] ? [`--${k}`, labels[k]] : []))
}

/**
 * Shell lines that pin the label env for the job's node. Absent labels are `unset` so a dispatch launched
 * from inside another worker never inherits that parent's title / why.
 */
export function labelEnvShellLines(labels = {}, shellQuote) {
  return LABEL_KEYS.map(k => {
    const name = LABEL_ENV[k]
    return labels[k] ? `${name}=${shellQuote(labels[k])}; export ${name}` : `unset ${name}`
  })
}

/**
 * Read a DAG manifest as a bare job array or as jobs with an optional display title, DAG-wide
 * `allowDeepDagReason` (the audited dag-parallelism-gate override) and the raw DAG-wide sign-off pair
 * `signoffOrigin` (`originRoom` / `milestoneId`, validated by kovo-dispatch-signoff.mts).
 */
export function readDispatchManifest(file, { cwd, readFile, UsageError }) {
  const path = resolve(cwd, file)
  let parsed
  try {
    parsed = JSON.parse(readFile(path))
  } catch (err) {
    throw new UsageError(`cannot read --dag ${file}: ${err?.message ?? err}`)
  }
  if (Array.isArray(parsed) || !parsed || typeof parsed !== 'object')
    return { path, list: parsed, waveTitle: '', signoffOrigin: {} }
  const unknown = Object.keys(parsed).filter(k => !MANIFEST_OBJECT_KEYS.has(k))
  if (unknown.length) {
    throw new UsageError(
      `--dag manifest object has unknown key(s): ${unknown.join(', ')} (allowed: ${[...MANIFEST_OBJECT_KEYS].join(', ')})`,
    )
  }
  if (parsed.title !== undefined && typeof parsed.title !== 'string')
    throw new UsageError('--dag manifest title must be a string')
  const deep = parsed.allowDeepDagReason
  if (deep !== undefined && typeof deep !== 'string')
    throw new UsageError('--dag manifest allowDeepDagReason must be a string')
  return {
    path,
    list: parsed.jobs,
    waveTitle: sanitizeLabel(parsed.title),
    allowDeepDagReason: deep,
    signoffOrigin: { originRoom: parsed.originRoom, milestoneId: parsed.milestoneId },
  }
}
