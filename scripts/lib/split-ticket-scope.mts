/**
 * Path-scoped `Split-ticket:` waivers for the size ratchet (`scripts/check-function-growth.ts`).
 *
 * Grammar: `Split-ticket: <id> <path> [<path> ...] [free-text reason]`. Only tokens containing `/` are
 * scope paths: an exact repo-relative file (`src/server/a.ts`) or a directory prefix ending in `/`
 * (`src/server/engine/`). A ticket waives growth ONLY for files its paths cover; a bare
 * `Split-ticket: <id>` names no path and waives nothing (fail closed).
 *
 * Commit messages come from `<baseRef>..HEAD` (verdict-bearing `gateGitRead`: an unresolvable base fails
 * the gate closed) or, with no base, the tip commit only (absent git = no waivers = strictest verdict).
 */
import { gateGitProbe, gateGitRead } from './gate-git.mts'

export const SPLIT_TICKET_TRAILER_RE = /^\s*Split-ticket:\s*([A-Za-z0-9][A-Za-z0-9._:/-]{1,80})(?:[ \t]+(.*))?$/gim

export interface SplitTicketScope {
  id: string
  /** Exact repo-relative files, or directory prefixes ending in `/`. */
  paths: string[]
}

function normalizeScopePath(token: string): string | null {
  const t = token.replace(/^[`'"(<[]+|[`'"),;>\]]+$/g, '').replace(/\\/g, '/').replace(/^\.\//, '')
  if (!t.includes('/') || t.startsWith('/') || t.split('/').includes('..')) return null
  return /^[A-Za-z0-9_.@-][A-Za-z0-9_.@/-]*$/.test(t) ? t : null
}

/** Every `Split-ticket:` trailer in the messages, with the scope paths it names (deduped by id+paths). */
export function extractSplitTicketScopes(commitMessages: readonly string[]): SplitTicketScope[] {
  const out: SplitTicketScope[] = []
  const seen = new Set<string>()
  for (const msg of commitMessages) {
    SPLIT_TICKET_TRAILER_RE.lastIndex = 0
    for (const match of msg.matchAll(SPLIT_TICKET_TRAILER_RE)) {
      const id = match[1]?.trim()
      if (!id) continue
      const paths = (match[2] ?? '').split(/\s+/).map(normalizeScopePath).filter((p): p is string => p !== null)
      const dedupKey = `${id}\0${paths.join('\0')}`
      if (seen.has(dedupKey)) continue
      seen.add(dedupKey)
      out.push({ id, paths })
    }
  }
  return out
}

/** Distinct ticket ids across all `Split-ticket:` trailers (scoped or not), in first-seen order. */
export function extractSplitTickets(commitMessages: readonly string[]): string[] {
  return [...new Set(extractSplitTicketScopes(commitMessages).map(s => s.id))]
}

/** Ticket ids whose scope covers `file` (exact path or `dir/` prefix); empty = growth stays unwaived. */
export function splitTicketsCoveringFile(scopes: readonly SplitTicketScope[], file: string): string[] {
  return scopes
    .filter(s => s.paths.some(p => (p.endsWith('/') ? file.startsWith(p) : file === p)))
    .map(s => s.id)
}

/** Commit bodies in `<baseRef>..HEAD` (fails closed via `GateGitReadError`), else the tip commit only. */
export function readSplitTicketCommitMessages(rootDir: string, baseRef?: string | null): string[] {
  const raw = baseRef
    ? gateGitRead(rootDir, ['log', '--format=%B%x00', `${baseRef}..HEAD`])
    : gateGitProbe(rootDir, ['log', '-1', '--format=%B%x00']).stdout
  return raw
    .split('\0')
    .map(s => s.trim())
    .filter(Boolean)
}
