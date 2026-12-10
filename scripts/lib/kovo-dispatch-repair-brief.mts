/**
 * kovo-dispatch auto-repair briefs: the mechanical-bounce repair prompt (`buildRepairPrompt`) and the
 * model escalation after a repeated identical merge bounce.
 *
 * Every merge bounce gets a failure fingerprint: row status + the sorted failing check names
 * (worker-gate FAILED_PHASES labels and `check-*` scripts), failing test files and conflict files of the
 * structured merge result. When a repair attempt ends with the SAME fingerprint as the bounce it was
 * dispatched for, the next attempt climbs one tier of the routing ladder (Codex `sol`/`sol-fast`/... ->
 * Opus at effort `high`; a Claude model below effort `high` -> the same model at `high`) and its brief
 * carries the previous attempt's diff summary plus the unchanged failure lines. The ladder tops out at
 * Claude effort `high`: no further escalation. No new budget: attempts stay bounded by `--auto-repair`.
 */
import { createHash } from 'node:crypto'
import { parseFailedPhases } from './merge-gate-phases.mts'

/** Base ref every auto-repair rebases `agents/<stream>` onto. */
export const REPAIR_BASE_REF = 'main'

export interface RepairPromptArgs {
  readonly stream: string
  readonly branch: string
  readonly reason: string
  readonly summary: string
  readonly phaseTails: string
  readonly rebase: { readonly conflict: boolean; readonly note: string }
  readonly attempt: number
  readonly attempts: number
}

/** Repair-worker prompt for one mechanical merge bounce (attempt `attempt` of `attempts`). */
export function buildRepairPrompt({
  stream,
  branch,
  reason,
  summary,
  phaseTails,
  rebase,
  attempt,
  attempts,
}: RepairPromptArgs): string {
  const rebaseLine = rebase.conflict
    ? `Rebasing onto ${REPAIR_BASE_REF} hit conflicts and was aborted (${rebase.note}). ` +
      `Run \`git merge ${REPAIR_BASE_REF}\` in this worktree and resolve the conflicts first.`
    : `Branch state: ${rebase.note}.`
  return [
    `# Auto-repair ${attempt}/${attempts}: merge gate bounce on ${branch} (stream ${stream})`,
    '',
    `\`scripts/merge-stream.sh ${branch}\` failed with a mechanical bounce (reason: ${reason}).`,
    rebaseLine,
    '',
    ...(phaseTails
      ? [
          'Failing worker-gate phases (FAILED_PHASES, root causes only):',
          '```',
          phaseTails,
          '```',
          '',
        ]
      : []),
    'Structured failure summary (secret-free excerpt of the merge log):',
    '```',
    summary || '(no summary lines captured)',
    '```',
    '',
    'Fix ONLY what this failure needs (formatting, wiring, ratchets, types, the failing test); keep the',
    "original stream's intent and file lease. Edit only files this branch already changes (including",
    "conflict/failure files it changes); never edit other tests' timeouts, quarantine entries or assertions.",
    'Re-run the targeted check locally (e.g.',
    '`node scripts/check-oxfmt-changed.mjs --write --base main`, `npx tsc --noEmit`, the failing test),',
    `then commit on ${branch}. Do not push or merge.`,
  ].join('\n')
}

/** Model + Claude effort a repair attempt dispatches with (`effort: null` = dispatch-worker per-mode default). */
export interface RepairTier {
  readonly model: string | null
  readonly effort: string | null
}
export interface FailureFingerprint {
  readonly hash: string
  readonly status: string
  readonly checks: readonly string[]
  readonly tests: readonly string[]
  readonly conflicts: readonly string[]
}
export interface RepairEscalation {
  readonly from: RepairTier
  readonly to: RepairTier
  readonly fingerprint: FailureFingerprint
  readonly attemptDiff: string | null
}
interface MergeLike {
  readonly line?: string
  readonly summary?: string
}
export interface BouncedRow {
  readonly detail?: string | null
  readonly merge?: MergeLike | null
}

/** Escalation target model: the ladder's Opus alias (`--model opus` -> claude-opus-5-5). */
export const ESCALATION_MODEL = 'opus'
/** Escalation target effort; also the ladder's top (dispatch-worker's implement default). */
export const ESCALATION_EFFORT = 'high'
const BELOW_TOP_EFFORTS: ReadonlySet<string> = new Set(['low', 'medium'])

const CHECK_RE = /\bcheck-[a-z0-9]+(?:-[a-z0-9]+)*\b/g
const TEST_FILE_RE = /\btests\/[\w./-]+?\.test\.(?:ts|mts|mjs|js)\b/g
const CONFLICT_RE = /(?:Merge conflict in|conflicts in:) ([^\n]+)/g
const NOISE_RE = /\b[0-9a-f]{7,64}\b|\d+(?:\.\d+)?/g

const sortedUnique = (xs: Iterable<string>): string[] => [...new Set(xs)].filter(Boolean).sort()

/** Fingerprint of one merge bounce (status + sorted failing checks / test files / conflict files). */
export function repairFailureFingerprint(row: BouncedRow): FailureFingerprint {
  const text = `${row.merge?.line ?? ''}\n${row.merge?.summary ?? ''}`
  const status = String(row.detail ?? '')
  const checks = sortedUnique([
    ...parseFailedPhases(text).map(p => p.label),
    ...[...text.matchAll(CHECK_RE)].map(m => m[0]),
  ])
  const tests = sortedUnique([...text.matchAll(TEST_FILE_RE)].map(m => m[0]))
  const conflicts = sortedUnique(
    [...text.matchAll(CONFLICT_RE)].flatMap(m => m[1].split(',').map(f => f.trim())),
  )
  // A bounce with no structured signal still fingerprints on its digit/sha-normalized text.
  const unstructured = checks.length + tests.length + conflicts.length === 0
  const residue = unstructured ? text.replace(NOISE_RE, '#').trim() : ''
  const hash = createHash('sha256')
    .update(JSON.stringify({ status, checks, tests, conflicts, residue }))
    .digest('hex')
    .slice(0, 12)
  return { hash, status, checks, tests, conflicts }
}

/** One tier up the repair ladder, or null at the top / for an unknown model. */
export function escalateRepairTier(
  tier: RepairTier,
  isCodexModel: (model: string) => boolean,
): RepairTier | null {
  if (!tier.model) return null
  if (isCodexModel(tier.model)) return { model: ESCALATION_MODEL, effort: ESCALATION_EFFORT }
  if (tier.effort !== null && BELOW_TOP_EFFORTS.has(tier.effort)) {
    return { model: tier.model, effort: ESCALATION_EFFORT }
  }
  return null
}

export const formatRepairTier = (t: RepairTier): string =>
  t.effort ? `${t.model}:${t.effort}` : String(t.model)

/**
 * Post-attempt escalation step: compares the attempt's bounce with the bounce it repaired. Returns the
 * tier for the next attempt, the escalation (null = none) and its `REPAIR_ESCALATE` log line.
 */
export function nextRepairTier(args: {
  readonly stream: string
  readonly tier: RepairTier
  readonly previous: FailureFingerprint
  readonly current: FailureFingerprint
  readonly attemptDiff: string | null
  readonly isCodexModel: (model: string) => boolean
}): { tier: RepairTier; escalation: RepairEscalation | null; log: string | null } {
  const { stream, tier, previous, current, attemptDiff, isCodexModel } = args
  const to = current.hash === previous.hash ? escalateRepairTier(tier, isCodexModel) : null
  if (!to) return { tier, escalation: null, log: null }
  const log =
    `[kovo-dispatch] REPAIR_ESCALATE stream=${stream} from=${formatRepairTier(tier)} ` +
    `to=${formatRepairTier(to)} fingerprint=${current.hash}`
  return { tier: to, escalation: { from: tier, to, fingerprint: current, attemptDiff }, log }
}

/** Escalated-brief section appended to the repair prompt. */
export function buildEscalationBrief(e: RepairEscalation): string {
  const f = e.fingerprint
  const failing = [
    ...f.checks.map(c => `- failing check: ${c}`),
    ...f.tests.map(t => `- failing test: ${t}`),
    ...f.conflicts.map(c => `- conflict: ${c}`),
  ]
  return [
    `## Escalated repair (${formatRepairTier(e.from)} -> ${formatRepairTier(e.to)})`,
    '',
    `The previous repair attempt (${formatRepairTier(e.from)}) did NOT fix this bounce: the merge gate`,
    `failed again with the identical failure fingerprint ${f.hash} (status ${f.status || '-'}).`,
    'Do not repeat that approach. Unchanged failure lines:',
    '```',
    failing.length
      ? failing.join('\n')
      : '(no structured check/test/conflict lines; see summary above)',
    '```',
    '',
    "Previous attempt's diff summary:",
    '```',
    e.attemptDiff?.trim() || '(previous attempt diff unavailable: no recorded pre-attempt tip)',
    '```',
  ].join('\n')
}
