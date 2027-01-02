/**
 * The merge train's conflict messages: the ONE place that words them and the ONE parser that reads the conflicting
 * files back (perf digest `conflictHotspots`, strategic-meta-pulse contention hubs). A leaf module (no imports).
 *
 *   mainConflictMessage      sibling rebase   `conflicts with main <sha>: a.ts b.ts`
 *                            pre-enqueue      the same, closing the refusal line of a head that conflicts
 *   recheckConflictMessage   queued recheck   `conflicts with <sha> in a.ts, b.ts`
 *   batchConflictMessage     batch preflight  `conflicts with <onto> (<reason>); re-queue after this batch`
 *   composeConflictMessage   batch compose    `conflicts on <sha>: <reason>`
 *   regenRejectedLine        resolver log     `MANIFEST_AUTO_REGEN_REJECTED <branch> (<reason>)`
 *
 * A batch / compose / resolver `<reason>` names its files through `beyondRegistryReason` or a failed `resolveStepName` step; any
 * other reason (e.g. `non-manifest conflict`) names none and parses as `unnamed`, never as "no conflict".
 */

/** Log-line tags of the two producers that print one line per re-checked branch. */
export const SIBLING_REBASE_TAG = 'TRAIN_SIBLING_REBASE'
export const QUEUED_RECHECK_TAG = 'QUEUED_RECHECK'

const REGEN_REJECTED_TAG = 'MANIFEST_AUTO_REGEN_REJECTED'
const BEYOND_REGISTRY = 'conflicts beyond the generated-JSON registry: '
const RESOLUTION_NOTE = ' (generated-JSON resolution '
const BATCH_TAIL = '); re-queue after this batch'

export const mainConflictMessage = (main: string, files: readonly string[]): string =>
  `conflicts with main ${main}: ${files.join(' ')}`

/** A main conflict whose generated-JSON resolution did not settle it (`outcome`: `failed` / `named no verdict`). */
export const unresolvedConflictMessage = (
  conflict: string,
  outcome: 'failed' | 'named no verdict',
  reason: string,
): string => `${conflict}${RESOLUTION_NOTE}${outcome}: ${reason})`

export const recheckConflictMessage = (main: string, files: readonly string[]): string =>
  `conflicts with ${main} in ${files.join(', ')}`

export const batchConflictMessage = (onto: string, reason: string): string =>
  `conflicts with ${onto} (${reason}${BATCH_TAIL}`

export const composeConflictMessage = (base: string, reason: string): string =>
  `conflicts on ${base}: ${reason}`

export const beyondRegistryReason = (files: readonly string[]): string =>
  `${BEYOND_REGISTRY}${files.join(', ')}`

/** The resolution step of one conflicted generated-JSON file; a failing step prefixes the reason with its name. */
export const resolveStepName = (path: string): string => `resolve ${path}`

/**
 * The generated-JSON resolver's rejection line. `clean`: the row was regenerated on a CLEAN merge, so its rejection is no
 * conflict; `fault`: a step named no verdict (the train retries it).
 */
export const regenRejectedLine = (o: {
  readonly branch: string
  readonly reason: string
  readonly merge: 'conflicted' | 'clean'
  readonly fault: string | null
}): string =>
  `${REGEN_REJECTED_TAG} ${o.branch} (${o.reason})` +
  (o.fault === null ? '' : ` infra_fault=${o.fault}`) +
  (o.merge === 'clean' ? ' clean_merge' : '')

export type ConflictMessage =
  | { readonly kind: 'named'; readonly files: readonly string[] }
  /** A conflict message that names no file. */
  | { readonly kind: 'unnamed' }
  /** Not a train conflict message. */
  | { readonly kind: 'none' }

const HEAD_RE = /\bconflicts (?:with|on) (?:main\b|an earlier batch branch|[0-9a-f]{7,40}\b)/
const MAIN_RE = /\bconflicts with main [0-9a-f]{7,40}: ([^\n]+)/
const RECHECK_RE = /\bconflicts with [0-9a-f]{7,40} in ([^\n]+)/
const REASON_START_RE = /^(?: [0-9a-f]{7,40}| or an earlier batch branch)?(?: \(|: )/
const RESOLVE_RE = /^resolve (\S+): /
const REGEN_REJECTED_RE = new RegExp(
  `(?:^|\\W)${REGEN_REJECTED_TAG} (\\S+) \\((.*?)\\)?((?: infra_fault=\\S+)?(?: clean_merge)?)$`,
)

const before = (text: string, stop: string): string => {
  const at = text.indexOf(stop)
  return at < 0 ? text : text.slice(0, at)
}

const named = (files: readonly string[]): ConflictMessage => {
  const paths = [...new Set(files.map(f => f.trim()).filter(Boolean))].sort()
  return paths.length ? { kind: 'named', files: paths } : { kind: 'unnamed' }
}

/** The files a batch / compose / resolver reason names (`beyondRegistryReason`, a failed `resolveStepName` step). */
function parseReason(reason: string): ConflictMessage {
  if (reason.startsWith(BEYOND_REGISTRY))
    return named(before(reason.slice(BEYOND_REGISTRY.length), BATCH_TAIL).split(', '))
  const step = RESOLVE_RE.exec(reason)
  return step ? named([step[1] ?? '']) : { kind: 'unnamed' }
}

/** The branch and conflict of a `regenRejectedLine`; null for any other line, a clean merge's or a faulted one. */
export function parseRegenRejectedLine(
  line: string,
): { readonly branch: string; readonly reason: string; readonly conflict: ConflictMessage } | null {
  const m = REGEN_REJECTED_RE.exec(line)
  if (!m || m[3]) return null
  const [, branch = '', reason = ''] = m
  return { branch, reason, conflict: parseReason(reason) }
}

/** Reads the train's conflict message in `text` (a ticket reason / failure summary, or a producer's log line). */
export function parseConflictMessage(text: string): ConflictMessage {
  const head = HEAD_RE.exec(text)
  if (!head) return { kind: 'none' }
  const main = MAIN_RE.exec(text)
  if (main) {
    const list = before(main[1] ?? '', RESOLUTION_NOTE)
    // Quoted in parentheses by a kept kernel-lane rebase: the closing one is not part of the last path.
    const quoted = text[main.index - 1] === '(' && list.endsWith(')')
    return named((quoted ? list.slice(0, -1) : list).split(' '))
  }
  const recheck = RECHECK_RE.exec(text)
  if (recheck) return named((recheck[1] ?? '').split(', '))
  const rest = text.slice(head.index + head[0].length)
  const start = REASON_START_RE.exec(rest)
  return start ? parseReason(rest.slice(start[0].length)) : { kind: 'unnamed' }
}
