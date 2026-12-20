/**
 * The ONE `## Deliverable Check` section of every host-generated repair brief (orphan repair, post-merge P0
 * fix-forward, kovo-dispatch auto-repair). The dispatch brief lint (check-worker-brief.mjs
 * `deliverable-check-required`, never waivable) rejects a cutover-shaped stream's brief (`isCutoverStream`) without one,
 * so a generator that omitted it was rejected on every retry and its stream was never repaired.
 *
 *   original       a candidate original brief (the stream's own dispatched brief, a live dispatcher's job-list
 *                  `promptFile`, the landed branch's brief) carries a schema-valid Deliverable Check: its section is
 *                  copied verbatim (first one wins).
 *   branch_paths   otherwise a repair manifest over the caller's `base...head` diff: every path it adds or modifies
 *                  `must_exist`, every path it deletes `must_not_exist` (typed `file` rules, cutover-manifest-check.mts).
 *                  An unreadable diff (transient git failure) throws: the caller surfaces it and retries. An empty
 *                  diff is deterministic: it escalates `empty_branch_diff`, never yielding a brief the lint rejects.
 *
 * Any other stream gets '' (the lint never demands a section there). Static invariant:
 * scripts/static-invariants/repair-brief-deliverable-check.mts.
 */
import { readFileSync } from 'node:fs'
import { basename } from 'node:path'
import {
  DELIVERABLE_CHECK_HEADING,
  type DeliverableManifest,
  isCutoverStream,
  parseDeliverableCheck,
} from './cutover-manifest-check.mts'
import type { EscalateDecision } from './kovo-dispatch-gate-repair.mts'
import { liveDispatchBriefs, type ProcessRow } from './merge-train-dispatch-owners.mts'
import { git } from './merge-train-orphan-lock.mts'

type Say = (line: string) => void
const SECTION_END_RE = /^#{1,2}\s/

/** One candidate original brief: its text (labelled by where it came from) or why it could not be read. */
export type OriginalBrief =
  | { readonly kind: 'brief'; readonly from: string; readonly text: string }
  | { readonly kind: 'unreadable'; readonly where: string; readonly error: string }

export type RepairDeliverable =
  | { readonly kind: 'section'; readonly text: string }
  | EscalateDecision

export interface RepairDeliverableInput {
  /** The repair stream the brief is dispatched on (the lint keys `deliverable-check-required` on it). */
  readonly stream: string
  /** Candidate original briefs, read only for a cutover-shaped stream. */
  readonly originals: () => Iterable<OriginalBrief>
  /** The diff the branch-path manifest is built over (`base...head`, the head's changes since its fork point). */
  readonly diff: { readonly repo: string; readonly base: string; readonly head: string }
  /** `<tag>_BRIEF_UNREADABLE` log prefix of the caller (e.g. `merge-train: ORPHAN_REPAIR`). */
  readonly tag: string
  readonly say: Say
}

/** The raw `## Deliverable Check` section of a brief whose block parses `present` (heading .. next h1/h2), or null. */
function deliverableSection(brief: string): string | null {
  if (parseDeliverableCheck(brief).kind !== 'present') return null
  const lines = brief.split(/\r?\n/)
  const head = lines.findIndex(l => l.trim() === DELIVERABLE_CHECK_HEADING)
  const rest = lines.slice(head + 1)
  const end = rest.findIndex(l => SECTION_END_RE.test(l))
  return [lines[head], ...(end < 0 ? rest : rest.slice(0, end))].join('\n').trimEnd()
}

/** A brief file as an original candidate (`unreadable` with its errno code when it cannot be read). */
export function briefFileOriginal(path: string, where: string): OriginalBrief {
  try {
    return { kind: 'brief', from: basename(path), text: readFileSync(path, 'utf8') }
  } catch (err) {
    return { kind: 'unreadable', where, error: (err as NodeJS.ErrnoException).code ?? String(err) }
  }
}

/** The briefs of `stream`'s job in every live `kovo-dispatch` `--dag` / `--batch` job list. */
export function liveDispatchOriginals(
  table: readonly ProcessRow[],
  stream: string,
): OriginalBrief[] {
  return liveDispatchBriefs(table, stream).map(b => {
    const where = `stream=${stream} pid=${b.pid}`
    return b.kind === 'unreadable'
      ? { kind: 'unreadable', where, error: b.error }
      : briefFileOriginal(b.promptFile, where)
  })
}

/** Paths `head` changed against its fork point with `base`, split by `--diff-filter` (null: unreadable). */
function diffPaths(d: RepairDeliverableInput['diff'], filter: 'd' | 'D'): string[] | null {
  const args = ['diff', '--name-only', '-z', '--no-renames', `--diff-filter=${filter}`]
  const out = git(d.repo, [...args, `${d.base}...${d.head}`])
  return out === null ? null : out.split('\0').filter(Boolean).sort()
}

/** The repair manifest over the `base...head` diff (throws when unreadable; escalates when empty). */
function branchPathsManifest(
  d: RepairDeliverableInput['diff'],
): DeliverableManifest | EscalateDecision {
  const kept = diffPaths(d, 'd')
  const deleted = diffPaths(d, 'D')
  const at = d.head.slice(0, 12)
  if (kept === null || deleted === null)
    throw new Error(`deliverable_check_unbuildable: branch diff unreadable at ${at}`)
  if (kept.length + deleted.length === 0)
    return {
      kind: 'escalate',
      reason: 'empty_branch_diff',
      detail: `deliverable_check_unbuildable: empty branch diff against ${d.base} at ${at}`,
    }
  return {
    must_exist: kept.map(path => ({ kind: 'file', path }) as const),
    must_not_exist: deleted.map(path => ({ kind: 'file', path }) as const),
    exit_commands: [],
  }
}

/**
 * The Deliverable Check section to append to a repair brief ('' for a stream that is not cutover-shaped), or the
 * escalation when no section can be built. An unreadable original is surfaced on `say` and skipped.
 */
export function repairDeliverableCheck(i: RepairDeliverableInput): RepairDeliverable {
  if (!isCutoverStream(i.stream)) return { kind: 'section', text: '' }
  for (const o of i.originals()) {
    if (o.kind === 'unreadable') {
      i.say(`${i.tag}_BRIEF_UNREADABLE ${o.where} error=${JSON.stringify(o.error)}`)
      continue
    }
    const section = deliverableSection(o.text)
    if (section) {
      const text = `\n\nDeliverable Check copied verbatim from the original brief (${o.from}).\n\n${section}\n`
      return { kind: 'section', text }
    }
  }
  const manifest = branchPathsManifest(i.diff)
  if ('kind' in manifest) return manifest
  const text = [
    '',
    '',
    'No original brief Deliverable Check was found: this repair manifest requires that the branch',
    "diff's changed paths still exist (and its deleted paths stay deleted) after the repair.",
    '',
    DELIVERABLE_CHECK_HEADING,
    '',
    '```json',
    JSON.stringify(manifest, null, 2),
    '```',
    '',
  ].join('\n')
  return { kind: 'section', text }
}
