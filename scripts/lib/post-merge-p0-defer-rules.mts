/**
 * Post-merge P0 deferral rules (AGENTS.md rule 6: findings folded into a structural ticket), read by
 * post-merge-p0-dispatch.mts: `<state>/post-merge-p0-defer.json` `{ "rules": [{ "ticket", "pathPrefixes": [...],
 * "reason", "until"? }] }`. Whole-file validation: one bad rule makes the file malformed; a rule past `until` is dead.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const message = (err: unknown): string => String((err as Error)?.message ?? err)

export const P0_DEFER_FILE = 'post-merge-p0-defer.json'
export const p0DeferPath = (stateDir: string): string => join(stateDir, P0_DEFER_FILE)
export interface P0DeferRule {
  ticket: string
  pathPrefixes: string[]
  reason: string
  /** Expiry instant (epoch ms); null = no expiry. */
  untilMs: number | null
}
export type P0DeferRules =
  | { kind: 'absent' }
  | { kind: 'loaded'; rules: P0DeferRule[] }
  | { kind: 'malformed'; error: string }

const nonEmptyString = (v: unknown): v is string => typeof v === 'string' && v.trim() !== ''

function parseDeferRule(raw: unknown, i: number): P0DeferRule {
  const r = (raw ?? {}) as Record<string, unknown>
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw))
    throw new Error(`rules[${i}] is not an object`)
  if (!nonEmptyString(r.ticket)) throw new Error(`rules[${i}].ticket must be a non-empty string`)
  const prefixes = r.pathPrefixes
  if (!Array.isArray(prefixes) || !prefixes.length || !prefixes.every(nonEmptyString))
    throw new Error(`rules[${i}].pathPrefixes must be a non-empty string array`)
  if (typeof r.reason !== 'string') throw new Error(`rules[${i}].reason must be a string`)
  let untilMs: number | null = null
  if (r.until !== undefined) {
    untilMs = typeof r.until === 'string' ? Date.parse(r.until) : Number.NaN
    if (!Number.isFinite(untilMs)) throw new Error(`rules[${i}].until must be an ISO date`)
  }
  return { ticket: r.ticket, pathPrefixes: prefixes, reason: r.reason, untilMs }
}

/** Read + validate the deferral rules file (whole-file: one bad rule makes the file malformed). */
export function readP0DeferRules(stateDir: string): P0DeferRules {
  let text: string
  try {
    text = readFileSync(p0DeferPath(stateDir), 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return { kind: 'absent' }
    return { kind: 'malformed', error: `unreadable: ${message(err)}` }
  }
  try {
    const doc = JSON.parse(text) as { rules?: unknown }
    if (!doc || typeof doc !== 'object' || !Array.isArray(doc.rules))
      throw new Error('top level must be { "rules": [...] }')
    return { kind: 'loaded', rules: doc.rules.map(parseDeferRule) }
  } catch (err) {
    return { kind: 'malformed', error: message(err) }
  }
}

const repoRelative = (file: string): string => file.replace(/^(?:\.\/)+/, '')

/** The first live (unexpired) rule whose prefix covers `file`, or null. */
export function matchP0DeferRule(
  rules: readonly P0DeferRule[],
  file: string,
  nowMs: number,
): P0DeferRule | null {
  const rel = repoRelative(file)
  for (const r of rules) {
    if (r.untilMs !== null && r.untilMs <= nowMs) continue
    if (r.pathPrefixes.some(p => rel.startsWith(repoRelative(p)))) return r
  }
  return null
}
