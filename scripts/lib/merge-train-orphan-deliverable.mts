/**
 * The `## Deliverable Check` section of an orphan-repair brief for a cutover-shaped stream (merge-train-orphan-sweep.mts
 * `prepareJob`). The dispatch brief lint (check-worker-brief.mjs `deliverable-check-required`) rejects a cutover-shaped
 * stream's brief without one, so a repair brief that omitted it was rejected on every retry and never repaired.
 *
 *   original       the stream's own brief (a live dispatcher's `--dag` / `--batch` job-list `promptFile`) carries a
 *                  schema-valid Deliverable Check: its section is copied verbatim.
 *   branch_paths   otherwise a conflict-repair manifest over the branch's own diff against main: every path it adds
 *                  or modifies `must_exist`, every path it deletes `must_not_exist` (typed `file` rules,
 *                  cutover-manifest-check.mts). An unreadable or empty diff throws: the sweep records
 *                  ORPHAN_REPAIR_FAILED and retries, never dispatching a brief the lint rejects.
 */
import { readFileSync } from 'node:fs'
import { basename } from 'node:path'
import {
  DELIVERABLE_CHECK_HEADING,
  type DeliverableManifest,
  isCutoverStream,
  parseDeliverableCheck,
} from './cutover-manifest-check.mts'
import { liveDispatchBriefs, type ProcessRow } from './merge-train-dispatch-owners.mts'
import { git } from './merge-train-orphan-lock.mts'

type Say = (line: string) => void
const SECTION_END_RE = /^#{1,2}\s/

/** The raw `## Deliverable Check` section of a brief whose block parses `present` (heading .. next h1/h2), or null. */
function deliverableSection(brief: string): string | null {
  if (parseDeliverableCheck(brief).kind !== 'present') return null
  const lines = brief.split(/\r?\n/)
  const head = lines.findIndex(l => l.trim() === DELIVERABLE_CHECK_HEADING)
  const rest = lines.slice(head + 1)
  const end = rest.findIndex(l => SECTION_END_RE.test(l))
  return [lines[head], ...(end < 0 ? rest : rest.slice(0, end))].join('\n').trimEnd()
}

/** Paths `sha` changed against its fork point with main, split by `--diff-filter` (null: unreadable). */
function diffPaths(repo: string, sha: string, filter: 'd' | 'D'): string[] | null {
  const args = ['diff', '--name-only', '-z', '--no-renames', `--diff-filter=${filter}`]
  const out = git(repo, [...args, `refs/heads/main...${sha}`])
  return out === null ? null : out.split('\0').filter(Boolean).sort()
}

/** The conflict-repair manifest over the branch's own diff (throws when unreadable or empty). */
function branchPathsManifest(repo: string, sha: string): DeliverableManifest {
  const kept = diffPaths(repo, sha, 'd')
  const deleted = diffPaths(repo, sha, 'D')
  if (kept === null || deleted === null)
    throw new Error(`deliverable_check_unbuildable: branch diff unreadable at ${sha.slice(0, 12)}`)
  if (kept.length + deleted.length === 0)
    throw new Error(`deliverable_check_unbuildable: empty branch diff at ${sha.slice(0, 12)}`)
  return {
    must_exist: kept.map(path => ({ kind: 'file', path }) as const),
    must_not_exist: deleted.map(path => ({ kind: 'file', path }) as const),
    exit_commands: [],
  }
}

/**
 * The Deliverable Check section to append to a cutover-shaped stream's repair brief ('' for any other stream). An
 * unreadable live job list or brief is surfaced on `say` and falls back to the branch-path manifest.
 */
export function orphanDeliverableCheck(o: {
  readonly repo: string
  readonly stream: string
  readonly sha: string
  readonly processes: () => readonly ProcessRow[]
  readonly say: Say
}): string {
  if (!isCutoverStream(o.stream)) return ''
  for (const b of liveDispatchBriefs(o.processes(), o.stream)) {
    const where = `stream=${o.stream} pid=${b.pid}`
    if (b.kind === 'unreadable') {
      o.say(`merge-train: ORPHAN_REPAIR_BRIEF_UNREADABLE ${where} error=${JSON.stringify(b.error)}`)
      continue
    }
    let text: string
    try {
      text = readFileSync(b.promptFile, 'utf8')
    } catch (err) {
      const why = (err as NodeJS.ErrnoException).code ?? String(err)
      o.say(`merge-train: ORPHAN_REPAIR_BRIEF_UNREADABLE ${where} error=${JSON.stringify(why)}`)
      continue
    }
    const section = deliverableSection(text)
    if (section) {
      const from = basename(b.promptFile)
      return `\n\nDeliverable Check copied verbatim from the original brief (${from}).\n\n${section}\n`
    }
  }
  const manifest = branchPathsManifest(o.repo, o.sha)
  return [
    '',
    '',
    'No original brief Deliverable Check was found: this conflict-repair manifest requires that the',
    "branch's own changed paths still exist (and its deleted paths stay deleted) after the repair.",
    '',
    DELIVERABLE_CHECK_HEADING,
    '',
    '```json',
    JSON.stringify(manifest, null, 2),
    '```',
    '',
  ].join('\n')
}
