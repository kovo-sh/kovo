#!/usr/bin/env node
/**
 * What counts as a fix commit (`isFixCommit`: a `Fixes: <id>` trailer or a `fix(...)!:` / hotfix / regression subject),
 * the boundary of a shallow clone, and the R3-10 text of the status report. `scripts/parallel-pulse.sh` requires this
 * module. The files repaired most often are listed there as information: nothing refuses work because of them.
 *
 * CLI: node scripts/lib/repeat-hit-adt-gate.mts render-r310 < <R3-10 JSON>   -> text (parallel-pulse.sh)
 */

import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const FIX_SUBJECT_RE = /^fix(?:\([^)]*\))?[!:]|\b(?:hotfix|regression)\b/i
const FIXES_LINE_RE = /^\s*Fixes:\s*(.+)$/gim
const FIX_ID_TOKEN_RE =
  /^(?:R[1-4]-[CHML]-\d+[a-z]?|R[2-3]-\d+[a-z]?|CQ-\d+[a-z]?|[CHML]-\d+[a-z]?|DD-\d+|#[0-9]+)$/i

/** `Fixes:` trailer IDs (first token of each clause, plus later tokens shaped like audit IDs), deduped. */
export function extractFixesIds(body: string): string[] {
  const out: string[] = []
  const seen = new Set<string>()
  for (const m of body.matchAll(FIXES_LINE_RE)) {
    const val = (m[1] ?? '').trim()
    if (!val) continue
    for (const clause of val.split(',')) {
      const tokens = clause.trim().split(/\s+/).filter(Boolean)
      for (let i = 0; i < tokens.length; i += 1) {
        const cleaned = (tokens[i] ?? '').replace(/^[`([{"']+|[`)\]}"'.,;:]+$/g, '')
        if (
          !cleaned ||
          !/[A-Za-z0-9]/.test(cleaned) ||
          /^(?:none|n\/a|null|todo|tbd)$/i.test(cleaned)
        )
          continue
        if (i !== 0 && !FIX_ID_TOKEN_RE.test(cleaned)) continue
        const key = cleaned.toUpperCase()
        if (seen.has(key)) continue
        seen.add(key)
        out.push(cleaned)
      }
    }
  }
  return out
}

/** The one "fix commit" rule. */
export function isFixCommit(c: { readonly subject: string; readonly body: string }): boolean {
  return extractFixesIds(c.body).length > 0 || FIX_SUBJECT_RE.test(c.subject)
}

export function git(root: string, args: readonly string[]): string {
  return execFileSync('git', ['-C', root, ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 64 * 1024 * 1024,
  })
}

const nonEmptyLines = (s: string): string[] =>
  s
    .split('\n')
    .map(l => l.trim())
    .filter(Boolean)

/**
 * Grafted boundary commits of a shallow clone. `git log --name-only` lists the WHOLE TREE as the diff of
 * such a parentless graft, so every reader of fix history must skip them (else one fix commit marks every
 * file).
 */
export function readShallowBoundary(root: string): Set<string> {
  const abs = resolve(root, git(root, ['rev-parse', '--git-path', 'shallow']).trim())
  if (!existsSync(abs)) return new Set()
  return new Set(nonEmptyLines(readFileSync(abs, 'utf8')))
}

// --- R3-10 pulse render ---

interface R310Escalation {
  file: string
  reasons: string[]
  fixesIds?: string[]
  commits?: string[]
}
interface R310DebtEntry {
  id: string
  legacyPath: string
  replacement: string
  owner: string
  target: string
  status: string
  overdue?: boolean
  retired?: boolean
}
interface R310Stream {
  sha: string
  subject: string
  added: number
  deleted: number
  net: number
}
export interface R310Data {
  repeatPatchEscalations?: R310Escalation[]
  repeatPatchWindow?: number
  deletionDebt?: {
    path: string
    open: number
    overdue: number
    retired: number
    entries?: R310DebtEntry[]
  }
  netServerLoc?: {
    baseRef: string | null
    totalAdded: number
    totalDeleted: number
    totalNet: number
    streams?: R310Stream[]
  }
  shallowHistory?: { shallow: boolean; skippedBoundaryCommits?: string[] }
}

export function renderR310(data: R310Data): string[] {
  const lines: string[] = []
  const esc = Array.isArray(data.repeatPatchEscalations) ? data.repeatPatchEscalations : []
  if (esc.length > 0) {
    for (const item of esc) {
      const fixesStr =
        item.fixesIds && item.fixesIds.length > 0 ? `; Fixes: ${item.fixesIds.join(', ')}` : ''
      const commitsStr =
        item.commits && item.commits.length > 0 ? `; commits: ${item.commits.join(', ')}` : ''
      lines.push(`often changed: ${item.file} (${item.reasons.join('; ')}${commitsStr}${fixesStr})`)
    }
  } else {
    lines.push(`often changed files (last ${data.repeatPatchWindow ?? 30} commits): none`)
  }
  const dd = data.deletionDebt ?? {
    path: 'STREAM-BACKLOG.md',
    open: 0,
    overdue: 0,
    retired: 0,
    entries: [],
  }
  const entries = dd.entries ?? []
  lines.push(
    `deletion debt (${dd.path}): ${dd.open} open, ${dd.overdue} overdue, ${dd.retired} retired`,
  )
  for (const e of entries.filter(x => x.overdue)) {
    lines.push(
      `ACTION DELETION DEBT OVERDUE: ${e.id} (${e.legacyPath}) owner=${e.owner} target=${e.target}`,
    )
  }
  for (const e of entries.filter(x => !x.retired && !x.overdue).slice(0, 6)) {
    lines.push(
      `  ${e.id} [${e.status}] ${e.legacyPath} -> ${e.replacement} (owner: ${e.owner}, target: ${e.target})`,
    )
  }
  const loc = data.netServerLoc ?? {
    baseRef: null,
    totalAdded: 0,
    totalDeleted: 0,
    totalNet: 0,
    streams: [],
  }
  const streams = loc.streams ?? []
  const fmtSigned = (n: number): string => (n >= 0 ? `+${n}` : `${n}`)
  lines.push(
    `net src/server LOC (last ${streams.length} landed commits${loc.baseRef ? ` on ${loc.baseRef}` : ''}): ` +
      `${fmtSigned(loc.totalNet)} (+${loc.totalAdded}/-${loc.totalDeleted})`,
  )
  for (const s of streams.filter(x => x.added > 0 || x.deleted > 0).slice(0, 8)) {
    lines.push(`  ${s.sha}  net ${fmtSigned(s.net)} (+${s.added}/-${s.deleted})  ${s.subject}`)
  }
  if (data.shallowHistory?.shallow) {
    const skipped = data.shallowHistory.skippedBoundaryCommits ?? []
    lines.push(
      `WARN shallow clone: ${skipped.length} grafted boundary commit(s) excluded from the repair and LOC history` +
        (skipped.length > 0 ? ` (${skipped.join(', ')})` : '') +
        ' — fetch full history for a complete audit',
    )
  }
  return lines
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv[2] !== 'render-r310') {
    process.stderr.write('usage: repeat-hit-adt-gate.mts render-r310 < <R3-10 JSON>\n')
    process.exitCode = 2
  } else {
    const raw = readFileSync(0, 'utf8')
    console.log(renderR310((raw.trim() ? JSON.parse(raw) : {}) as R310Data).join('\n'))
  }
}
