/**
 * ci-auto-heal worker briefs (scripts/ci-auto-heal.mjs): the heal / owned-fix prompt built from the bounded failure
 * dossier, and the fresh-session R3-05 kernel review prompt. Pure string builders.
 */
import { MAX_FAILING_TESTS } from './ci-heal-dossier.mts'
import { isAggregatorJob } from './ci-heal-local-verify.mts'
import { failingFilesOf, uncoveredJobs } from './ci-heal-train-fate.mts'
import { ALREADY_ON_MAIN_PREFIX } from './no-commits-outcome.mts'
import { generatedRawFactsLine } from './raw-facts-justification.mts'

const { neutralizeSecurityBriefText } = (await import(
  new URL('../check-worker-brief.mjs', import.meta.url).href
)) as { neutralizeSecurityBriefText(text: string): string }

export const HEAL_MODEL_ID = 'claude-opus-5-6'

/** The bounded failure dossier (ci-heal-dossier.mts buildDossier) as these briefs read it. */
interface HealDossier {
  readonly runId: string
  readonly headSha: string
  readonly url: string
  readonly failedJobs: readonly {
    readonly jobName: string
    readonly failedSteps: readonly string[]
    readonly failingTests: readonly string[]
    readonly errorSnippet: readonly string[]
  }[]
  readonly suspectCommits: readonly { readonly sha: string; readonly subject: string }[]
  readonly newerInProgress?: { readonly runId: string; readonly headSha: string } | null
  /** Set when the failed log was read incompletely: its test list may miss failures. */
  readonly logUnreadable?: string
}

/** A bounded heal attempt, or the ONE owned fix after `maxAttempts` failed attempts (its history inlined). */
interface HealPromptInput {
  readonly dossier: HealDossier
  readonly attempt: number | 'owned'
  readonly maxAttempts?: number
  readonly branch: string
  readonly stream: string
  readonly ciOnly?: boolean
  readonly owned?: {
    readonly maxAttempts: number
    readonly attempts: readonly {
      readonly n: number
      readonly outcome: string
      readonly reason?: unknown
    }[]
  } | null
}

/**
 * Defensive heal prompt: structured dossier with bounded CI log excerpts and strict guardrails. Machine-generated, so
 * its prose (quoted CI output included) is auto-neutralized (neutralizeSecurityBriefText); only verbatim paths/code
 * spans can still trip the brief lint.
 */
export function buildHealPrompt(input: HealPromptInput): string {
  return neutralizeSecurityBriefText(rawHealPrompt(input))
}

/**
 * The heal's `## Deliverable Check`: the failed run's test files pass. Declared only when those files are the whole
 * failure (every failed job names its test files, the log was read in full) and reproduce off GitHub; otherwise the
 * brief has none and an already-on-main claim stays unverified.
 */
function healDeliverableCheck(dossier: HealDossier, ciOnly: boolean): string[] {
  const files = failingFilesOf(dossier.failedJobs)
  const unnamed = uncoveredJobs(dossier.failedJobs, new Set(files), {
    aggregates: isAggregatorJob,
    maxTests: MAX_FAILING_TESTS,
  })
  if (ciOnly || dossier.logUnreadable || files.length === 0 || unnamed.length > 0) return []
  const cmd = ['npx', 'tsx', '--test', ...files]
  return [
    '## Already fixed on main',
    `If these tests already pass on your base because a commit after \`${dossier.headSha}\` fixed them, commit nothing and end with`,
    `\`${ALREADY_ON_MAIN_PREFIX} <sha>\` naming that one main commit (it may be your base or older, never the failed head or its history).`,
    'If a merge landed the fix, name the merge commit on main, not a commit of the merged branch.',
    'The host re-runs the check below: it must fail on the first parent of that commit, and pass on that commit and on main.',
    '',
    '## Deliverable Check',
    '```json',
    JSON.stringify({ exit_commands: [{ id: 'ci-failing-tests', cmd }] }, null, 2),
    '```',
    '',
  ]
}

function rawHealPrompt({
  dossier,
  attempt,
  maxAttempts,
  branch,
  stream,
  ciOnly = false,
  owned = null,
}: HealPromptInput): string {
  const jobs = dossier.failedJobs.map(j =>
    [
      `### Job: ${j.jobName}`,
      `- Failed steps: ${j.failedSteps.join('; ') || '(none reported)'}`,
      `- Failing tests: ${j.failingTests.join('; ') || '(none parsed)'}`,
      '- Error snippet (bounded, redacted):',
      '```text',
      ...j.errorSnippet,
      '```',
    ].join('\n'),
  )
  const pendingRun = dossier.newerInProgress
  return [
    owned
      ? `# CI auto-heal: verify.yml run ${dossier.runId} on ${branch} (owned fix after ${owned.maxAttempts} failed heal attempts)`
      : `# CI auto-heal: verify.yml run ${dossier.runId} on ${branch} (attempt ${attempt}/${maxAttempts})`,
    '',
    ...(owned
      ? [
          'You own this red main until your fix lands: escalation waits on your result. Earlier heal attempts:',
          ...owned.attempts.map(
            a => `- attempt ${a.n}: ${a.outcome}${a.reason ? ` (${a.reason})` : ''}`,
          ),
          '',
        ]
      : []),
    `Defensive CI repair for the Kovo security scanner. The \`verify.yml\` run ${dossier.url || dossier.runId} failed at \`${dossier.headSha}\`.`,
    ...(pendingRun
      ? [
          `Newer run ${pendingRun.runId} at \`${pendingRun.headSha}\` is still pending; fix current main.`,
        ]
      : []),
    ...(ciOnly
      ? [
          'CI_ONLY: these files passed 3 merge-gate re-runs on our workers; find the GitHub-runner-only cause.',
        ]
      : []),
    `Work on branch \`agents/${stream}\` (your worktree) and commit a clean, minimal fix there.`,
    '',
    generatedRawFactsLine('repair'),
    '',
    '## Structured failure dossier',
    ...jobs,
    '',
    '## Suspect commits (since last green)',
    ...(dossier.suspectCommits.length
      ? dossier.suspectCommits.map(c => `- ${c.sha.slice(0, 12)} ${c.subject}`)
      : ['- (unknown)']),
    '',
    '## Guardrails (binding)',
    '1. Reproduce first with the exact failing test file(s) (`node --test <file>`) before editing; start from the dossier above, never from raw logs.',
    '2. Fix the root cause in product or test code. NEVER skip, delete, `.todo`, quarantine, or weaken a test or assertion; NEVER raise a ratchet baseline, budget, or cap to get green.',
    '3. NEVER flip a `confirmed`/verdict assertion and never edit TP/FP parity fixtures. If the only fix requires that, stop and explain in your final message (the coordinator will take over).',
    "4. Do not revert other streams' commits; do not touch `main`, push, or merge. Commit cleanly on your branch with a conventional `fix(ci): ...` subject.",
    '5. Validate with targeted `node --test` runs, `npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo`, and `bash scripts/sim-gate.sh`.',
    '6. Never print secrets, tokens, or raw probe strings.',
    '',
    ...healDeliverableCheck(dossier, ciOnly),
  ].join('\n')
}

/** Fresh-session R3-05 review prompt for a heal branch that touched confirmation-kernel files. */
export function buildKernelReviewPrompt({
  dossier,
  stream,
  kernelFiles,
  branch,
}: {
  dossier: Pick<HealDossier, 'runId'>
  stream: string
  kernelFiles: readonly string[]
  branch: string
}): string {
  return [
    `# Independent R3-05 kernel review: agents/${stream} (CI heal for run ${dossier.runId})`,
    '',
    `You are an independent, fresh Claude Opus 5.6 (\`${HEAL_MODEL_ID}\`) reviewer; you did not author this diff.`,
    `Kernel files touched: ${kernelFiles.join(', ')}.`,
    '',
    `1. Read the raw diff (\`git diff ${branch}...HEAD\`) and the binding spec of each affected oracle. Zero secrets, zero raw probe strings.`,
    '2. If the change is unsound or weakens the confirmation kernel, make NO commit and say so in your final message.',
    '3. Otherwise author at least one rejecting bypass-variant case under `tests/parity/corpus/*.json` with `"expected": { "confirmed": false }` and `"side": "fp"`, make sure the parity tests pass, and commit it.',
    `4. The commit message must end with \`Reviewed-by: ${HEAL_MODEL_ID} <bypass-case-id>\` (concrete corpus id) and \`Author-model: ${HEAL_MODEL_ID}\`.`,
    '5. Validate with `node scripts/check-kernel-review.ts --base ' +
      branch +
      ' --json` from your worktree. Do not push or merge.',
    '',
  ].join('\n')
}
